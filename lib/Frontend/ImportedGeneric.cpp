// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Frontend/ImportedGeneric.h"

#include "lions/CodeGen/ProductionBackend.h"
#include "lions/Frontend/ExportMetadata.h"
#include "lions/Frontend/PortableGenericBody.h"
#include "lions/MIR/Analysis.h"
#include "lions/MIR/Core.h"
#include "lions/Sema/SemanticCore.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace lions::frontend {
namespace {

ImportedGenericResult failure(ImportedGenericErrorCode code, std::string message) {
  return ImportedGenericResult::failure(ImportedGenericError{code, std::move(message)});
}

std::uint64_t ownerFromInstanceKey(std::string_view key) {
  const std::size_t colon = key.find(':');
  if (colon == std::string_view::npos || key.size() < colon + 17) {
    return 0;
  }
  std::uint64_t result = 0;
  const std::string_view prefix = key.substr(colon + 1, 16);
  const auto parsed = std::from_chars(prefix.data(), prefix.data() + prefix.size(), result, 16);
  return parsed.ec == std::errc{} && parsed.ptr == prefix.data() + prefix.size() && result != 0
             ? result
             : 0;
}

} // namespace

ImportedGenericResult ImportedGenericCompiler::compile(ImportedGenericRequest request) {
  if (request.metadata.empty() || request.generic_definition_key.empty() ||
      request.type_argument_keys.empty() || request.expected_target_fingerprint.empty() ||
      request.expected_runtime_fingerprint.empty() || request.target_triple.empty() ||
      request.output_path.empty()) {
    return failure(ImportedGenericErrorCode::InvalidRequest,
                   "imported generic compilation request is incomplete");
  }
  ExportReadOptions read_options;
  read_options.expected_target_fingerprint = request.expected_target_fingerprint;
  read_options.expected_runtime_fingerprint = request.expected_runtime_fingerprint;
  auto decoded = ExportMetadataCodec::decode(request.metadata, std::move(read_options));
  if (!decoded) {
    return failure(ImportedGenericErrorCode::InvalidMetadata, decoded.error().message);
  }
  const auto generic =
      std::find_if(decoded.value().model.generics.begin(), decoded.value().model.generics.end(),
                   [&](const ExportGenericRecord &candidate) {
                     return candidate.definition_key == request.generic_definition_key;
                   });
  if (generic == decoded.value().model.generics.end()) {
    return failure(ImportedGenericErrorCode::MissingGeneric,
                   "requested generic definition is absent from export metadata");
  }
  if (generic->parameter_type_keys.size() != request.type_argument_keys.size() ||
      generic->parameter_type_keys.size() != 1) {
    return failure(ImportedGenericErrorCode::UnsupportedBody,
                   "imported generic requires one checked type parameter and concrete argument");
  }
  const bool portable_v0 =
      generic->portable_body == "portable-hir-v0 return(local binder=0 argument=0)";
  std::optional<portable::v1::Body> portable_v1;
  std::optional<portable::v2::Body> portable_v2;
  if (!portable_v0 && generic->portable_body.rfind("portable-hir-v1:", 0) == 0) {
    auto body = portable::v1::Codec::decode(generic->portable_body);
    if (!body) {
      return failure(ImportedGenericErrorCode::InvalidMetadata,
                     "portable generic body v1 failed canonical decoding");
    }
    portable_v1 = std::move(body).value();
  } else if (!portable_v0 && generic->portable_body.rfind("portable-hir-v2:", 0) == 0) {
    auto body = portable::v2::Codec::decode(generic->portable_body);
    if (!body) {
      return failure(ImportedGenericErrorCode::InvalidMetadata,
                     "portable generic body v2 failed canonical decoding");
    }
    portable_v2 = std::move(body).value();
  } else if (!portable_v0) {
    return failure(ImportedGenericErrorCode::UnsupportedBody,
                   "importer only lowers portable-hir-v0 identity or portable-hir-v1/v2 CFG");
  }
  const auto argument = std::find_if(
      decoded.value().model.types.begin(), decoded.value().model.types.end(),
      [&](const ExportTypeRecord &type) { return type.key == request.type_argument_keys.front(); });
  if (argument == decoded.value().model.types.end() || argument->kind != ExportTypeKind::Basic) {
    return failure(ImportedGenericErrorCode::UnsupportedType,
                   "imported generic requires one exported basic type argument");
  }

  sema::TypeContext types;
  sema::TypeID semantic_type;
  mir::core::TypeShape shape = mir::core::TypeShape::Invalid;
  if (argument->basic_code == static_cast<std::uint16_t>(sema::BasicKind::Bool) + 1U) {
    semantic_type = types.basic(sema::BasicKind::Bool);
    shape = mir::core::TypeShape::Bool;
  } else if (argument->basic_code == static_cast<std::uint16_t>(sema::BasicKind::Int) + 1U) {
    semantic_type = types.basic(sema::BasicKind::Int);
    shape = mir::core::TypeShape::Int;
  } else {
    return failure(ImportedGenericErrorCode::UnsupportedType,
                   "imported generic backend supports bool and int type arguments");
  }
  const std::string instance_key = ExportMetadataCodec::instanceKey(
      generic->definition_key, decoded.value().abi_digest, {},
      ArrayRef<std::string>(request.type_argument_keys.data(), request.type_argument_keys.size()));
  const std::uint64_t owner_value = ownerFromInstanceKey(instance_key);
  if (instance_key.empty() || owner_value == 0) {
    return failure(ImportedGenericErrorCode::InvalidMetadata,
                   "persistent instance identity could not form a MIR owner");
  }
  const std::string stable_name = "generic-instance." + instance_key;
  const hir::typed::PackageOwner owner(owner_value);
  mir::core::BodyBuilder builder(hir::typed::BodyID(hir::typed::DefID(owner, 1), 1), stable_name);
  const auto source =
      builder.addSource({}, mir::core::SourceOrigin::Synthetic, "imported checked generic body");
  const mir::core::TypeRef type{semantic_type, shape};
  mir::core::TypeRef body_result_type = type;
  sema::TypeID v2_result_named;
  if (portable_v2) {
    const auto type_record = [&](std::string_view key) -> const ExportTypeRecord * {
      const auto found = std::find_if(decoded.value().model.types.begin(),
                                      decoded.value().model.types.end(),
                                      [&](const ExportTypeRecord &candidate) {
                                        return candidate.key == key;
                                      });
      return found == decoded.value().model.types.end() ? nullptr : &*found;
    };
    const ExportTypeRecord *result =
        portable_v2->result_type.kind == portable::v2::TypeKind::Exported
            ? type_record(portable_v2->result_type.type_key)
            : nullptr;
    const ExportTypeRecord *named =
        result != nullptr && result->kind == ExportTypeKind::Pointer &&
                result->element_type_keys.size() == 1U
            ? type_record(result->element_type_keys.front())
            : nullptr;
    const auto object = named == nullptr
                            ? decoded.value().model.objects.end()
                            : std::find_if(decoded.value().model.objects.begin(),
                                           decoded.value().model.objects.end(),
                                           [&](const ExportObjectRecord &candidate) {
                                             return candidate.definition_key ==
                                                        named->definition_key &&
                                                    candidate.kind == ExportObjectKind::Type &&
                                                    candidate.exported;
                                           });
    if (result == nullptr || named == nullptr || named->kind != ExportTypeKind::Named ||
        object == decoded.value().model.objects.end()) {
      return failure(ImportedGenericErrorCode::UnsupportedType,
                     "portable generic v2 result must be a pointer to an exported named type");
    }
    v2_result_named = types.named(decoded.value().model.package_path, object->name);
    body_result_type =
        {types.pointerTo(v2_result_named), mir::core::TypeShape::Pointer};
  }
  static_cast<void>(
      builder.addLocal(body_result_type, mir::core::LocalRole::Return, "$return", source,
                       body_result_type.shape == mir::core::TypeShape::Pointer
                           ? mir::core::PointerShape::Managed
                           : mir::core::PointerShape::None));
  mir::core::LocalID parameter;
  if (!portable_v2) {
    parameter = builder.addLocal(type, mir::core::LocalRole::Parameter, "value", source);
  }
  std::vector<std::string> private_global_keys;
  std::vector<std::string> referenced_callee_keys;
  bool has_interface_global_store = false;
  bool has_interface_local_box = false;
  if (portable_v0) {
    const auto entry = builder.addBlock(source);
    builder.terminate(
        entry,
        mir::core::Terminator::returnValue(
            {mir::core::Operand::copy(mir::core::Place::localPlace(parameter, type))}, source));
  } else if (portable_v1) {
    if (portable_v1->argument_count != 1U ||
        portable::v1::Codec::privateDefinitionKeys(*portable_v1) !=
            generic->private_definition_keys) {
      return failure(ImportedGenericErrorCode::InvalidMetadata,
                     "portable generic body v1 closure/argument table is inconsistent");
    }
    const sema::TypeID interface_semantic_type = types.interfaceType();
    const mir::core::TypeRef interface_type{interface_semantic_type,
                                            mir::core::TypeShape::Interface};
    const mir::core::TypeRef bool_type{types.basic(sema::BasicKind::Bool),
                                       mir::core::TypeShape::Bool};
    struct ImportedGlobal final {
      mir::core::GlobalID id;
      mir::core::TypeRef type;
    };
    std::map<std::string, ImportedGlobal, std::less<>> globals;
    const auto type_record = [&](std::string_view key) -> const ExportTypeRecord * {
      const auto found = std::find_if(decoded.value().model.types.begin(),
                                      decoded.value().model.types.end(),
                                      [&](const ExportTypeRecord &candidate) {
                                        return candidate.key == key;
                                      });
      return found == decoded.value().model.types.end() ? nullptr : &*found;
    };
    const auto underlying = [&](const ExportTypeRecord *record) -> const ExportTypeRecord * {
      for (std::size_t depth = 0; record != nullptr && depth != 256U; ++depth) {
        if (record->kind != ExportTypeKind::Alias && record->kind != ExportTypeKind::Named)
          return record;
        if (record->element_type_keys.size() != 1U)
          return nullptr;
        record = type_record(record->element_type_keys.front());
      }
      return nullptr;
    };
    for (const std::string &definition_key : generic->private_definition_keys) {
      const auto object = std::find_if(
          decoded.value().model.objects.begin(), decoded.value().model.objects.end(),
          [&](const ExportObjectRecord &candidate) {
            return candidate.definition_key == definition_key;
          });
      if (object == decoded.value().model.objects.end() || object->exported ||
          object->kind != ExportObjectKind::Variable || !object->constant_value.empty()) {
        return failure(ImportedGenericErrorCode::InvalidMetadata,
                       "portable generic private closure is not a zero-initialized variable");
      }
      const ExportTypeRecord *storage_type = underlying(type_record(object->type_key));
      mir::core::TypeRef imported_type;
      if (storage_type != nullptr && storage_type->kind == ExportTypeKind::Basic &&
          storage_type->basic_code == static_cast<std::uint16_t>(sema::BasicKind::Bool) + 1U) {
        imported_type = bool_type;
      } else if (storage_type != nullptr && storage_type->kind == ExportTypeKind::Interface &&
                 storage_type->methods.empty()) {
        imported_type = interface_type;
      } else {
        return failure(ImportedGenericErrorCode::UnsupportedType,
                       "portable generic private closure requires bool or empty-interface globals");
      }
      const std::string native_identity =
          decoded.value().model.package_path + "." + object->name;
      const mir::core::GlobalID global =
          builder.addImportedGlobal(imported_type, native_identity, source);
      globals.emplace(definition_key, ImportedGlobal{global, imported_type});
      private_global_keys.push_back(definition_key);
    }

    struct BlockPlan final {
      std::vector<mir::core::BasicBlockID> chain;
    };
    std::vector<BlockPlan> plans(portable_v1->blocks.size());
    for (std::size_t index = 0; index < portable_v1->blocks.size(); ++index) {
      plans[index].chain.reserve(portable_v1->blocks[index].instructions.size() + 1U);
      for (std::size_t slot = 0; slot <= portable_v1->blocks[index].instructions.size(); ++slot)
        plans[index].chain.push_back(builder.addBlock(source));
    }
    const mir::core::BasicBlockID panic_block = builder.addBlock(source);
    for (std::size_t index = 0; index < portable_v1->blocks.size(); ++index) {
      const portable::v1::Block &portable_block = portable_v1->blocks[index];
      for (std::size_t slot = 0; slot < portable_block.instructions.size(); ++slot) {
        const portable::v1::Instruction &instruction = portable_block.instructions[slot];
        const auto destination = globals.find(instruction.destination.definition_key);
        if (instruction.kind != portable::v1::InstructionKind::StoreInterfaceGlobal ||
            instruction.source.kind != portable::v1::ValueKind::Argument ||
            instruction.source.argument_index != 0U || destination == globals.end() ||
            destination->second.type.shape != mir::core::TypeShape::Interface) {
          return failure(ImportedGenericErrorCode::UnsupportedBody,
                         "portable generic v1 interface store has incompatible references");
        }
        mir::core::Terminator operation;
        operation.kind = mir::core::TerminatorKind::Runtime;
        operation.source = source;
        operation.runtime_op = mir::core::RuntimeOp::InterfaceBox;
        operation.runtime_version = 1;
        operation.arguments = {
            mir::core::Operand::copy(mir::core::Place::localPlace(parameter, type))};
        operation.destinations = {mir::core::Place::globalPlace(destination->second.id,
                                                                destination->second.type)};
        operation.edges = {
            {mir::core::EdgeKind::Normal, plans[index].chain[slot + 1U], 0},
            {mir::core::EdgeKind::Panic, panic_block, 0},
        };
        operation.effects = mir::core::requiredEffects(mir::core::RuntimeOp::InterfaceBox);
        builder.terminate(plans[index].chain[slot], std::move(operation));
        has_interface_global_store = true;
      }
      mir::core::Terminator terminator;
      terminator.source = source;
      switch (portable_block.terminator.kind) {
      case portable::v1::TerminatorKind::Goto:
        terminator = mir::core::Terminator::goTo(
            plans[portable_block.terminator.first_target].chain.front(), source);
        break;
      case portable::v1::TerminatorKind::Branch: {
        const auto condition = globals.find(portable_block.terminator.value.definition_key);
        if (condition == globals.end() ||
            condition->second.type.shape != mir::core::TypeShape::Bool) {
          return failure(ImportedGenericErrorCode::UnsupportedBody,
                         "portable generic v1 branch requires a private bool global");
        }
        terminator.kind = mir::core::TerminatorKind::SwitchInt;
        terminator.condition = mir::core::Operand::copy(
            mir::core::Place::globalPlace(condition->second.id, condition->second.type));
        terminator.switch_values = {1};
        terminator.edges = {
            {mir::core::EdgeKind::True,
             plans[portable_block.terminator.first_target].chain.front(), 0},
            {mir::core::EdgeKind::False,
             plans[portable_block.terminator.second_target].chain.front(), 0},
        };
        break;
      }
      case portable::v1::TerminatorKind::Return:
        if (portable_block.terminator.value.kind != portable::v1::ValueKind::Argument ||
            portable_block.terminator.value.argument_index != 0U) {
          return failure(ImportedGenericErrorCode::UnsupportedBody,
                         "portable generic v1 return requires the concrete argument");
        }
        terminator = mir::core::Terminator::returnValue(
            {mir::core::Operand::copy(mir::core::Place::localPlace(parameter, type))}, source);
        break;
      }
      builder.terminate(plans[index].chain.back(), std::move(terminator));
    }
    mir::core::Terminator panic;
    panic.kind = mir::core::TerminatorKind::Panic;
    panic.source = source;
    panic.effects.insert(mir::core::Effect::MayPanic);
    builder.terminate(panic_block, std::move(panic));
  } else {
    if (!portable_v2 || portable_v2->type_parameter_count != 1U ||
        !generic->private_definition_keys.empty()) {
      return failure(ImportedGenericErrorCode::InvalidMetadata,
                     "portable generic body v2 parameter/private closure is inconsistent");
    }
    const auto type_record = [&](std::string_view key) -> const ExportTypeRecord * {
      const auto found = std::find_if(decoded.value().model.types.begin(),
                                      decoded.value().model.types.end(),
                                      [&](const ExportTypeRecord &candidate) {
                                        return candidate.key == key;
                                      });
      return found == decoded.value().model.types.end() ? nullptr : &*found;
    };
    const ExportTypeRecord *result_pointer = type_record(portable_v2->result_type.type_key);
    const ExportTypeRecord *result_named =
        result_pointer != nullptr && result_pointer->kind == ExportTypeKind::Pointer &&
                result_pointer->element_type_keys.size() == 1U
            ? type_record(result_pointer->element_type_keys.front())
            : nullptr;
    const auto result_object =
        result_named == nullptr
            ? decoded.value().model.objects.end()
            : std::find_if(decoded.value().model.objects.begin(),
                           decoded.value().model.objects.end(),
                           [&](const ExportObjectRecord &candidate) {
                             return candidate.definition_key == result_named->definition_key &&
                                    candidate.kind == ExportObjectKind::Type && candidate.exported;
                           });
    if (result_named == nullptr || result_named->kind != ExportTypeKind::Named ||
        result_object == decoded.value().model.objects.end()) {
      return failure(ImportedGenericErrorCode::UnsupportedType,
                     "portable generic v2 named result identity is unavailable");
    }
    const mir::core::TypeRef pointer_to_argument{types.pointerTo(semantic_type),
                                                 mir::core::TypeShape::Pointer};
    const mir::core::TypeRef interface_type{types.interfaceType(),
                                            mir::core::TypeShape::Interface};
    const mir::core::TypeRef bool_type{types.basic(sema::BasicKind::Bool),
                                       mir::core::TypeShape::Bool};
    const auto lower_type = [&](const portable::v2::Type &portable_type)
        -> std::optional<mir::core::TypeRef> {
      switch (portable_type.kind) {
      case portable::v2::TypeKind::TypeParameter:
        return portable_type.binder_index == 0U ? std::optional<mir::core::TypeRef>(type)
                                                 : std::nullopt;
      case portable::v2::TypeKind::PointerToTypeParameter:
        return portable_type.binder_index == 0U
                   ? std::optional<mir::core::TypeRef>(pointer_to_argument)
                   : std::nullopt;
      case portable::v2::TypeKind::EmptyInterface:
        return interface_type;
      case portable::v2::TypeKind::Exported:
        return portable_type.type_key == portable_v2->result_type.type_key
                   ? std::optional<mir::core::TypeRef>(body_result_type)
                   : std::nullopt;
      }
      return std::nullopt;
    };
    std::vector<mir::core::LocalID> locals;
    std::vector<mir::core::TypeRef> local_types;
    locals.reserve(portable_v2->locals.size());
    local_types.reserve(portable_v2->locals.size());
    for (std::size_t index = 0; index < portable_v2->locals.size(); ++index) {
      auto lowered = lower_type(portable_v2->locals[index].type);
      if (!lowered) {
        return failure(ImportedGenericErrorCode::UnsupportedType,
                       "portable generic v2 local type cannot be substituted");
      }
      const bool initialized =
          portable_v2->locals[index].initializer != portable::v2::LocalInitializer::None;
      locals.push_back(builder.addLocal(
          *lowered,
          initialized ? mir::core::LocalRole::User : mir::core::LocalRole::Temporary,
          "v2.local." + std::to_string(index), source,
          lowered->shape == mir::core::TypeShape::Pointer ? mir::core::PointerShape::Managed
                                                          : mir::core::PointerShape::None));
      local_types.push_back(*lowered);
    }
    std::vector<mir::core::BasicBlockID> blocks;
    blocks.reserve(portable_v2->blocks.size());
    for (std::size_t index = 0; index < portable_v2->blocks.size(); ++index)
      blocks.push_back(builder.addBlock(source));
    for (std::size_t index = 0; index < portable_v2->locals.size(); ++index) {
      const portable::v2::LocalInitializer initializer = portable_v2->locals[index].initializer;
      if (initializer == portable::v2::LocalInitializer::None)
        continue;
      mir::core::Constant constant;
      if (initializer == portable::v2::LocalInitializer::Nil) {
        constant = mir::core::Constant::nilValue(local_types[index]);
      } else if (local_types[index].shape == mir::core::TypeShape::Bool) {
        constant = mir::core::Constant::booleanValue(local_types[index], false);
      } else if (local_types[index].shape == mir::core::TypeShape::Int) {
        constant = mir::core::Constant::integerValue(local_types[index], 0);
      } else {
        return failure(ImportedGenericErrorCode::UnsupportedType,
                       "portable generic v2 zero initializer requires bool or int substitution");
      }
      builder.append(
          blocks.front(),
          mir::core::Statement::assign(
              mir::core::Place::localPlace(locals[index], local_types[index]),
              mir::core::Rvalue::use(mir::core::Operand::fromConstant(constant)), source));
    }
    ExportTypeRecord pointer_argument_record;
    pointer_argument_record.kind = ExportTypeKind::Pointer;
    pointer_argument_record.element_type_keys = {request.type_argument_keys.front()};
    const std::string pointer_argument_key =
        ExportMetadataCodec::typeKey(pointer_argument_record);

    const auto resolve_callee = [&](const portable::v2::Callee &callee)
        -> std::optional<std::string> {
      if (callee.kind == portable::v2::CalleeKind::Function) {
        const auto object = std::find_if(
            decoded.value().model.objects.begin(), decoded.value().model.objects.end(),
            [&](const ExportObjectRecord &candidate) {
              return candidate.definition_key == callee.definition_key && candidate.exported &&
                     candidate.kind == ExportObjectKind::Function;
            });
        if (object == decoded.value().model.objects.end())
          return std::nullopt;
        return decoded.value().model.package_path + "." + object->name;
      }
      if (callee.receiver_type_key != portable_v2->result_type.type_key)
        return std::nullopt;
      const ExportMethodRecord *selected = nullptr;
      for (const ExportMethodRecord &method : result_named->methods) {
        if (ExportMetadataCodec::definitionKey(
                method.package_identity, ExportObjectKind::Function, method.name,
                callee.receiver_type_key) == callee.definition_key) {
          if (selected != nullptr)
            return std::nullopt;
          selected = &method;
        }
      }
      if (selected == nullptr ||
          selected->package_identity != decoded.value().model.package_identity)
        return std::nullopt;
      return decoded.value().model.package_path + ".(*" + result_object->name + ")." +
             selected->name;
    };

    for (std::size_t index = 0; index < portable_v2->blocks.size(); ++index) {
      const portable::v2::Terminator &portable_terminator =
          portable_v2->blocks[index].terminator;
      mir::core::Terminator terminator;
      terminator.source = source;
      switch (portable_terminator.kind) {
      case portable::v2::TerminatorKind::InterfaceBox: {
        terminator.kind = mir::core::TerminatorKind::Runtime;
        terminator.runtime_op = mir::core::RuntimeOp::InterfaceBox;
        terminator.runtime_version = 1;
        terminator.runtime_type_identity =
            portable_v2->locals[portable_terminator.source_local].type.kind ==
                    portable::v2::TypeKind::PointerToTypeParameter
                ? pointer_argument_key
                : request.type_argument_keys.front();
        terminator.arguments = {mir::core::Operand::copy(mir::core::Place::localPlace(
            locals[portable_terminator.source_local],
            local_types[portable_terminator.source_local]))};
        terminator.destinations = {mir::core::Place::localPlace(
            locals[portable_terminator.destination_local],
            local_types[portable_terminator.destination_local])};
        terminator.edges = {
            {mir::core::EdgeKind::Normal, blocks[portable_terminator.first_target], 0},
            {mir::core::EdgeKind::Panic, blocks[portable_terminator.second_target], 0},
        };
        terminator.effects = mir::core::requiredEffects(mir::core::RuntimeOp::InterfaceBox);
        has_interface_local_box = true;
        break;
      }
      case portable::v2::TerminatorKind::Call: {
        auto callee = resolve_callee(portable_terminator.callee);
        if (!callee) {
          return failure(ImportedGenericErrorCode::InvalidMetadata,
                         "portable generic v2 callee identity cannot be resolved");
        }
        terminator.kind = mir::core::TerminatorKind::Call;
        terminator.callee = std::move(*callee);
        for (const std::uint32_t argument_index : portable_terminator.arguments) {
          terminator.arguments.push_back(mir::core::Operand::copy(mir::core::Place::localPlace(
              locals[argument_index], local_types[argument_index])));
        }
        terminator.destinations = {mir::core::Place::localPlace(
            locals[portable_terminator.destination_local],
            local_types[portable_terminator.destination_local])};
        terminator.edges = {
            {mir::core::EdgeKind::Normal, blocks[portable_terminator.first_target], 0}};
        referenced_callee_keys.push_back(portable_terminator.callee.definition_key);
        break;
      }
      case portable::v2::TerminatorKind::BranchNonNil: {
        const std::uint32_t local_index = portable_terminator.source_local;
        const mir::core::LocalID condition = builder.addLocal(
            bool_type, mir::core::LocalRole::Temporary,
            "v2.non-nil." + std::to_string(index), source);
        builder.append(
            blocks[index],
            mir::core::Statement::assign(
                mir::core::Place::localPlace(condition, bool_type),
                mir::core::Rvalue::binaryValue(
                    mir::core::BinaryOperator::NotEqual, bool_type,
                    mir::core::Operand::copy(
                        mir::core::Place::localPlace(locals[local_index], local_types[local_index])),
                    mir::core::Operand::fromConstant(
                        mir::core::Constant::nilValue(local_types[local_index]))),
                source));
        terminator.kind = mir::core::TerminatorKind::SwitchInt;
        terminator.condition = mir::core::Operand::copy(
            mir::core::Place::localPlace(condition, bool_type));
        terminator.switch_values = {1};
        terminator.edges = {
            {mir::core::EdgeKind::True, blocks[portable_terminator.first_target], 0},
            {mir::core::EdgeKind::False, blocks[portable_terminator.second_target], 0},
        };
        break;
      }
      case portable::v2::TerminatorKind::Return:
        terminator = mir::core::Terminator::returnValue(
            {mir::core::Operand::copy(mir::core::Place::localPlace(
                locals[portable_terminator.source_local],
                local_types[portable_terminator.source_local]))},
            source);
        break;
      case portable::v2::TerminatorKind::Panic:
        terminator.kind = mir::core::TerminatorKind::Panic;
        terminator.effects.insert(mir::core::Effect::MayPanic);
        break;
      }
      builder.terminate(blocks[index], std::move(terminator));
    }
    std::sort(referenced_callee_keys.begin(), referenced_callee_keys.end());
    referenced_callee_keys.erase(
        std::unique(referenced_callee_keys.begin(), referenced_callee_keys.end()),
        referenced_callee_keys.end());
  }
  auto built = builder.finish();
  if (!built) {
    return failure(ImportedGenericErrorCode::MIRFailure, built.error().message);
  }
  mir::core::Body body = std::move(built).value();
  body.package_body = true;
  body.source_name = generic->source_path.empty() ? "<exported-generic>" : generic->source_path;
  body.linkonce_odr = true;
  if (auto verified = mir::core::Verifier::verify(body); !verified) {
    return failure(ImportedGenericErrorCode::MIRFailure, verified.error().message);
  }
  const mir::core::EscapeResult escape = mir::core::EscapeAnalysis::run(body);
  std::vector<std::uint32_t> escaping_parameters;
  if (const mir::core::EscapeDecision *decision = escape.decision(parameter);
      decision != nullptr &&
      std::any_of(decision->reasons.begin(), decision->reasons.end(),
                  [](const mir::core::EscapeReason &reason) {
                    return reason.kind == mir::core::EscapeReasonKind::InterfaceBox;
                  })) {
    escaping_parameters.push_back(0);
  }
  for (const mir::core::BasicBlock &block : body.blocks) {
    const mir::core::Terminator &terminator = block.terminator;
    if (terminator.kind == mir::core::TerminatorKind::Runtime &&
        terminator.runtime_op == mir::core::RuntimeOp::InterfaceBox &&
        terminator.arguments.size() == 1U &&
        terminator.arguments.front().kind != mir::core::OperandKind::Constant &&
        terminator.arguments.front().place.kind == mir::core::PlaceKind::Local &&
        terminator.arguments.front().place.local == parameter && escaping_parameters.empty()) {
      // This is the interprocedural effect consumed by the caller. Local allocation
      // escape analysis only marks pointees, so a scalar instantiation still has to
      // retain the generic parameter's may-escape contract for pointer instantiations.
      escaping_parameters.push_back(0);
    }
  }
  codegen::production::BackendOptions options;
  options.target_triple = request.target_triple;
  options.optimization = codegen::production::BackendOptimization::O2;
  options.emit_debug_info = true;
  auto generated = codegen::production::ProductionBackend::generate(body, std::move(options));
  if (!generated) {
    return failure(ImportedGenericErrorCode::CodeGenFailure, generated.error().message);
  }
  if (auto emitted = generated.value().emitObject(request.output_path); !emitted) {
    return failure(ImportedGenericErrorCode::CodeGenFailure, emitted.error().message);
  }
  ImportedGenericOutput output;
  output.instance_key = instance_key;
  output.stable_name = stable_name;
  output.native_symbol = codegen::production::ProductionBackend::nativeSymbol(stable_name);
  output.output_path = request.output_path;
  output.mir_semantic_hash = mir::core::semanticHash(body);
  output.escaping_parameter_indices = std::move(escaping_parameters);
  output.private_global_definition_keys = std::move(private_global_keys);
  output.referenced_callee_definition_keys = std::move(referenced_callee_keys);
  output.has_interface_global_store = has_interface_global_store;
  output.has_interface_local_box = has_interface_local_box;
  return ImportedGenericResult::success(std::move(output));
}

} // namespace lions::frontend

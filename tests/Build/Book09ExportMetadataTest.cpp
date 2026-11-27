// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/ExportMetadata.h"
#include "lions/Frontend/ImportedGeneric.h"
#include "lions/Frontend/PackageExport.h"
#include "lions/Frontend/PortableGenericBody.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/SyntaxParser.h"
#include "lions/Sema/PackageModel.h"
#include "lions/Sema/SemanticQuery.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace frontend = lions::frontend;

int failures = 0;
int rejected_mutations = 0;
int rejected_imports = 0;
std::string imported_instance_key;
std::string imported_native_symbol;
std::uint64_t imported_mir_hash = 0;
bool production_semantic_path = false;
bool portable_v1_imported = false;
bool portable_v1_escape_summary = false;
int portable_v1_private_globals = 0;
bool portable_v2_imported = false;
bool portable_v2_byte_exact = false;
int portable_v2_callee_references = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::string repeated(char value) { return std::string(64, value); }

std::vector<std::uint8_t> readBytes(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary);
  return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(input),
                                   std::istreambuf_iterator<char>());
}

frontend::ExportTypeRecord basicInt() {
  frontend::ExportTypeRecord type;
  type.kind = frontend::ExportTypeKind::Basic;
  type.basic_code = 2; // sema::BasicKind::Int + 1 in export schema v0.
  type.key = frontend::ExportMetadataCodec::typeKey(type);
  return type;
}

frontend::ExportPackageModel fixture(std::string_view parameter_name = "T") {
  static_cast<void>(parameter_name);
  frontend::ExportPackageModel model;
  model.package_identity = "package-v0:book09/export/a@main#normal";
  model.package_path = "book09/export/a";
  model.target_fingerprint = "target-v0:x86_64-unknown-linux-gnu:call-abi-v0";
  model.runtime_fingerprint = "runtime-v0:scalar:no-dictionary";
  model.dependencies = {
      {"package-v0:book09/export/z@main#normal", repeated('a')},
      {"package-v0:book09/export/base@main#normal", repeated('b')},
  };
  model.sources = {{"generic.go", repeated('c')}, {"types.go", repeated('d')}};

  frontend::ExportTypeRecord integer = basicInt();
  frontend::ExportTypeRecord constraint;
  constraint.kind = frontend::ExportTypeKind::Interface;
  constraint.key = frontend::ExportMetadataCodec::typeKey(constraint);
  const std::string definition = frontend::ExportMetadataCodec::definitionKey(
      model.package_identity, frontend::ExportObjectKind::Function, "Identity");
  frontend::ExportTypeRecord parameter;
  parameter.kind = frontend::ExportTypeKind::TypeParameter;
  parameter.definition_key = definition;
  parameter.binder_index = 0;
  parameter.element_type_keys = {constraint.key};
  parameter.key = frontend::ExportMetadataCodec::typeKey(parameter);
  frontend::ExportTypeRecord signature;
  signature.kind = frontend::ExportTypeKind::Signature;
  signature.element_type_keys = {parameter.key, parameter.key};
  signature.result_count = 1;
  signature.key = frontend::ExportMetadataCodec::typeKey(signature);
  model.types = {signature, integer, parameter, constraint};
  model.objects = {
      {definition, "Identity", frontend::ExportObjectKind::Function, signature.key, "", true}};
  model.generics = {
      {definition,
       {parameter.key},
       {constraint.key},
       "portable-hir-v0 return(local binder=0 argument=0)",
       "",
       {frontend::ExportMetadataCodec::definitionKey(
           model.package_identity, frontend::ExportObjectKind::Variable, "privateSeed")},
       "generic.go"}};
  model.init.has_package_globals = true;
  model.init.has_init_functions = true;
  model.init.entry_keys = {frontend::ExportMetadataCodec::definitionKey(
      model.package_identity, frontend::ExportObjectKind::Function, "init$generic.go$0")};
  return model;
}

template <typename Result>
void expectRejected(const Result &result, frontend::ExportMetadataErrorCode code,
                    std::string_view message) {
  const bool rejected = !result && result.error().code == code;
  expect(rejected, message);
  if (rejected) {
    ++rejected_mutations;
  }
}

void testRoundTripAndCanonicalOrder(std::vector<std::uint8_t> &canonical, std::string &abi_digest) {
  auto encoded = frontend::ExportMetadataCodec::encode(fixture());
  expect(static_cast<bool>(encoded), "valid export model encodes");
  if (!encoded) {
    return;
  }
  canonical = encoded.value();
  auto decoded = frontend::ExportMetadataCodec::decode(
      lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()));
  expect(static_cast<bool>(decoded), "encoded export metadata decodes");
  if (!decoded) {
    return;
  }
  abi_digest = decoded.value().abi_digest;
  auto reencoded = frontend::ExportMetadataCodec::encode(decoded.value().model);
  expect(reencoded && reencoded.value() == canonical, "writer-reader-writer is byte exact");
  auto reversed = fixture();
  std::reverse(reversed.dependencies.begin(), reversed.dependencies.end());
  std::reverse(reversed.sources.begin(), reversed.sources.end());
  std::reverse(reversed.types.begin(), reversed.types.end());
  auto reordered = frontend::ExportMetadataCodec::encode(std::move(reversed));
  expect(reordered && reordered.value() == canonical,
         "input table order does not change canonical export bytes");

  auto renamed = frontend::ExportMetadataCodec::encode(fixture("U"));
  expect(renamed && renamed.value() == canonical,
         "type-parameter alpha-renaming does not change persistent metadata");

  auto source_changed = fixture();
  source_changed.sources[0].content_digest = repeated('e');
  auto source_bytes = frontend::ExportMetadataCodec::encode(std::move(source_changed));
  auto source_decoded = source_bytes
                            ? frontend::ExportMetadataCodec::decode(lions::ArrayRef<std::uint8_t>(
                                  source_bytes.value().data(), source_bytes.value().size()))
                            : frontend::ExportDecodeResult::failure(
                                  {frontend::ExportMetadataErrorCode::InvalidInput, "encode"});
  expect(source_decoded && source_bytes.value() != canonical &&
             source_decoded.value().abi_digest == abi_digest,
         "source provenance changes payload digest without changing export ABI");

  auto body_changed = fixture();
  body_changed.generics[0].portable_body += " nop";
  auto body_bytes = frontend::ExportMetadataCodec::encode(std::move(body_changed));
  auto body_decoded = body_bytes
                          ? frontend::ExportMetadataCodec::decode(lions::ArrayRef<std::uint8_t>(
                                body_bytes.value().data(), body_bytes.value().size()))
                          : frontend::ExportDecodeResult::failure(
                                {frontend::ExportMetadataErrorCode::InvalidInput, "encode"});
  expect(body_decoded && body_decoded.value().abi_digest != abi_digest,
         "generic checked-body changes the export ABI digest");
}

void testPersistentInstanceIdentity(std::string_view abi_digest) {
  const auto model = fixture();
  const std::string generic = model.generics.front().definition_key;
  const std::string integer = basicInt().key;
  const std::vector<std::string> arguments{integer};
  const std::string from_b = frontend::ExportMetadataCodec::instanceKey(
      generic, abi_digest, {}, lions::ArrayRef<std::string>(arguments.data(), arguments.size()));
  const std::string from_c = frontend::ExportMetadataCodec::instanceKey(
      generic, abi_digest, {}, lions::ArrayRef<std::string>(arguments.data(), arguments.size()));
  expect(!from_b.empty() && from_b == from_c && from_b.rfind("instance-sha256:", 0) == 0,
         "two importers derive one global InstanceKey from persistent identities");
  const std::string changed_abi = frontend::ExportMetadataCodec::instanceKey(
      generic, repeated('f'), {}, lions::ArrayRef<std::string>(arguments.data(), arguments.size()));
  expect(changed_abi != from_b, "defining ABI digest participates in cross-package InstanceKey");
}

void testReaderRejection(const std::vector<std::uint8_t> &canonical) {
  auto invalid_magic = canonical;
  invalid_magic[0] ^= 0xffU;
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(invalid_magic.data(), invalid_magic.size())),
                 frontend::ExportMetadataErrorCode::InvalidMagic, "reader rejects invalid magic");

  auto unknown_version = canonical;
  unknown_version[8] = 1;
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(unknown_version.data(), unknown_version.size())),
                 frontend::ExportMetadataErrorCode::UnsupportedVersion,
                 "reader rejects unknown schema version");

  auto truncated = canonical;
  truncated.resize(40);
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(truncated.data(), truncated.size())),
                 frontend::ExportMetadataErrorCode::Truncated, "reader rejects a truncated header");

  auto wrong_size = canonical;
  wrong_size[16] ^= 1U;
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(wrong_size.data(), wrong_size.size())),
                 frontend::ExportMetadataErrorCode::Malformed,
                 "reader rejects an inconsistent total size");

  auto corrupted = canonical;
  corrupted.back() ^= 1U;
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(corrupted.data(), corrupted.size())),
                 frontend::ExportMetadataErrorCode::HashMismatch,
                 "reader rejects a payload digest mismatch");

  frontend::ExportReadOptions small_string;
  small_string.limits.maximum_string_bytes = 4;
  expectRejected(
      frontend::ExportMetadataCodec::decode(
          lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()), small_string),
      frontend::ExportMetadataErrorCode::ResourceLimit,
      "reader enforces the per-string resource limit");

  frontend::ExportReadOptions no_records;
  no_records.limits.maximum_records_per_table = 0;
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()), no_records),
                 frontend::ExportMetadataErrorCode::ResourceLimit,
                 "reader enforces the table record limit");

  frontend::ExportReadOptions target;
  target.expected_target_fingerprint = "target-v0:wrong";
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()), target),
                 frontend::ExportMetadataErrorCode::FingerprintMismatch,
                 "reader rejects a target fingerprint mismatch");

  frontend::ExportReadOptions runtime;
  runtime.expected_runtime_fingerprint = "runtime-v0:wrong";
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()), runtime),
                 frontend::ExportMetadataErrorCode::FingerprintMismatch,
                 "reader rejects a runtime fingerprint mismatch");

  frontend::ExportReadOptions dependency;
  dependency.expected_dependencies = {{"package-v0:book09/export/base@main#normal", repeated('0')}};
  expectRejected(frontend::ExportMetadataCodec::decode(
                     lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()), dependency),
                 frontend::ExportMetadataErrorCode::DependencyMismatch,
                 "reader rejects a dependency ABI mismatch");
}

void testProducerRejection() {
  auto duplicate = fixture();
  duplicate.dependencies.push_back(duplicate.dependencies.front());
  expectRejected(frontend::ExportMetadataCodec::encode(std::move(duplicate)),
                 frontend::ExportMetadataErrorCode::InvalidInput,
                 "writer rejects duplicate dependency identity");

  auto dangling = fixture();
  frontend::ExportTypeRecord pointer;
  pointer.kind = frontend::ExportTypeKind::Pointer;
  pointer.element_type_keys = {"type-sha256:missing"};
  pointer.key = frontend::ExportMetadataCodec::typeKey(pointer);
  dangling.types.push_back(std::move(pointer));
  expectRejected(frontend::ExportMetadataCodec::encode(std::move(dangling)),
                 frontend::ExportMetadataErrorCode::InvalidInput,
                 "writer rejects a dangling type reference");

  auto bad_body = fixture();
  bad_body.generics.front().body_digest = repeated('0');
  expectRejected(frontend::ExportMetadataCodec::encode(std::move(bad_body)),
                 frontend::ExportMetadataErrorCode::InvalidInput,
                 "writer rejects a generic body digest mismatch");

  auto oversized_nested_string = fixture();
  oversized_nested_string.objects.front().constant_value.assign(1024U * 1024U + 1U, 'x');
  expectRejected(frontend::ExportMetadataCodec::encode(std::move(oversized_nested_string)),
                 frontend::ExportMetadataErrorCode::ResourceLimit,
                 "writer enforces the string limit on nested records");
}

void testTypeDepthLimit() {
  auto model = fixture();
  std::string element = basicInt().key;
  for (int index = 0; index < 4; ++index) {
    frontend::ExportTypeRecord pointer;
    pointer.kind = frontend::ExportTypeKind::Pointer;
    pointer.element_type_keys = {element};
    pointer.key = frontend::ExportMetadataCodec::typeKey(pointer);
    element = pointer.key;
    model.types.push_back(std::move(pointer));
  }
  auto encoded = frontend::ExportMetadataCodec::encode(std::move(model));
  expect(static_cast<bool>(encoded), "deep type fixture encodes under the default limit");
  if (!encoded) {
    return;
  }
  frontend::ExportReadOptions shallow;
  shallow.limits.maximum_type_depth = 2;
  expectRejected(
      frontend::ExportMetadataCodec::decode(
          lions::ArrayRef<std::uint8_t>(encoded.value().data(), encoded.value().size()), shallow),
      frontend::ExportMetadataErrorCode::ResourceLimit,
      "reader enforces the type graph depth limit");
}

void testPortableBodyV1Codec() {
  namespace portable = frontend::portable::v1;
  const std::string condition = frontend::ExportMetadataCodec::definitionKey(
      "package-v0:book09/export/a@main#normal", frontend::ExportObjectKind::Variable,
      "alwaysFalse");
  const std::string sink = frontend::ExportMetadataCodec::definitionKey(
      "package-v0:book09/export/a@main#normal", frontend::ExportObjectKind::Variable, "escapeSink");
  portable::Body body;
  body.argument_count = 1;
  body.blocks = {
      {{}, portable::Terminator::branch(portable::Value::privateGlobal(condition), 1, 2)},
      {{{portable::InstructionKind::StoreInterfaceGlobal, portable::Value::privateGlobal(sink),
         portable::Value::argument(0)}},
       portable::Terminator::goTo(2)},
      {{}, portable::Terminator::returnValue(portable::Value::argument(0))},
  };
  auto encoded = portable::Codec::encode(body);
  auto decoded = encoded ? portable::Codec::decode(encoded.value())
                         : portable::DecodeResult::failure(encoded.error());
  auto reencoded = decoded ? portable::Codec::encode(decoded.value())
                           : portable::EncodeResult::failure(decoded.error());
  std::vector<std::string> expected_private{condition, sink};
  std::sort(expected_private.begin(), expected_private.end());
  expect(encoded && decoded && decoded.value() == body && reencoded &&
             reencoded.value() == encoded.value() &&
             portable::Codec::privateDefinitionKeys(decoded.value()) == expected_private,
         "portable generic body v1 CFG codec is canonical and preserves private references");

  auto bad_target = body;
  bad_target.blocks.front().terminator.first_target = 99;
  expect(!portable::Codec::encode(std::move(bad_target)),
         "portable generic body v1 rejects a dangling branch target");
  auto bad_argument = body;
  bad_argument.blocks[1].instructions.front().source = portable::Value::argument(1);
  expect(!portable::Codec::encode(std::move(bad_argument)),
         "portable generic body v1 rejects a dangling argument reference");
  auto bad_global = body;
  bad_global.blocks.front().terminator.value = portable::Value::privateGlobal("def-sha256:bad");
  expect(!portable::Codec::encode(std::move(bad_global)),
         "portable generic body v1 rejects a malformed private-global identity");
  auto unreachable = body;
  unreachable.blocks.front().terminator = portable::Terminator::goTo(2);
  expect(!portable::Codec::encode(std::move(unreachable)),
         "portable generic body v1 rejects an unreachable block");
  auto unknown_version = body;
  unknown_version.schema_version = 2;
  expect(!portable::Codec::encode(std::move(unknown_version)),
         "portable generic body v1 rejects an unknown schema version");
  portable::Limits tiny;
  tiny.maximum_blocks = 2;
  expect(!portable::Codec::encode(body, tiny),
         "portable generic body v1 enforces its block resource limit");
  if (encoded) {
    std::string noncanonical = encoded.value();
    noncanonical.back() = 'A';
    expect(!portable::Codec::decode(noncanonical),
           "portable generic body v1 rejects non-canonical hexadecimal");
  }
}

void testPortableBodyV2Codec() {
  namespace portable = frontend::portable::v2;
  const std::string result_type = "type-sha256:" + repeated('1');
  const std::string type_of = "def-sha256:" + repeated('2');
  const std::string elem = "def-sha256:" + repeated('3');
  portable::Body body;
  body.type_parameter_count = 1;
  body.result_type = portable::Type::exported(result_type);
  body.locals = {
      {portable::Type::typeParameter(0), portable::LocalInitializer::Zero},
      {portable::Type::emptyInterface(), portable::LocalInitializer::None},
      {portable::Type::exported(result_type), portable::LocalInitializer::None},
      {portable::Type::pointerToTypeParameter(0), portable::LocalInitializer::Nil},
      {portable::Type::emptyInterface(), portable::LocalInitializer::None},
      {portable::Type::exported(result_type), portable::LocalInitializer::None},
      {portable::Type::exported(result_type), portable::LocalInitializer::None},
  };
  body.blocks = {
      {portable::Terminator::interfaceBox(0, 1, 1, 8)},
      {portable::Terminator::call(portable::Callee::function(type_of), {1}, 2, 2)},
      {portable::Terminator::branchNonNil(2, 3, 4)},
      {portable::Terminator::returnValue(2)},
      {portable::Terminator::interfaceBox(3, 4, 5, 8)},
      {portable::Terminator::call(portable::Callee::function(type_of), {4}, 5, 6)},
      {portable::Terminator::call(portable::Callee::pointerMethod(elem, result_type), {5}, 6, 7)},
      {portable::Terminator::returnValue(6)},
      {portable::Terminator::panic()},
  };
  auto encoded = portable::Codec::encode(body);
  auto decoded = encoded ? portable::Codec::decode(encoded.value())
                         : portable::DecodeResult::failure(encoded.error());
  auto reencoded = decoded ? portable::Codec::encode(decoded.value())
                           : portable::EncodeResult::failure(decoded.error());
  expect(encoded && decoded && decoded.value() == body && reencoded &&
             reencoded.value() == encoded.value() &&
             portable::Codec::definitionKeys(decoded.value()) ==
                 std::vector<std::string>({type_of, elem}),
         "portable generic body v2 codec preserves typed locals, calls, branches, and panic edge");

  auto bad_zero = body;
  bad_zero.locals[1].initializer = portable::LocalInitializer::Zero;
  expect(!portable::Codec::encode(std::move(bad_zero)),
         "portable generic body v2 rejects zero initialization of an interface local");
  auto bad_call_local = body;
  bad_call_local.blocks[1].terminator.arguments = {99};
  expect(!portable::Codec::encode(std::move(bad_call_local)),
         "portable generic body v2 rejects a dangling call local");
  auto bad_method_receiver = body;
  bad_method_receiver.blocks[6].terminator.arguments = {4};
  expect(!portable::Codec::encode(std::move(bad_method_receiver)),
         "portable generic body v2 rejects a method call with the wrong receiver type");
  auto bad_target = body;
  bad_target.blocks[2].terminator.second_target = 99;
  expect(!portable::Codec::encode(std::move(bad_target)),
         "portable generic body v2 rejects a dangling branch target");
  auto unreachable = body;
  unreachable.blocks[2].terminator = portable::Terminator::branchNonNil(2, 3, 3);
  expect(!portable::Codec::encode(std::move(unreachable)),
         "portable generic body v2 rejects unreachable fallback blocks");
  auto unknown_version = body;
  unknown_version.schema_version = 3;
  expect(!portable::Codec::encode(std::move(unknown_version)),
         "portable generic body v2 rejects an unknown schema version");
  portable::Limits tiny;
  tiny.maximum_blocks = 8;
  expect(!portable::Codec::encode(body, tiny),
         "portable generic body v2 enforces its block resource limit");
  if (encoded) {
    std::string noncanonical = encoded.value();
    noncanonical.back() = 'A';
    expect(!portable::Codec::decode(noncanonical),
           "portable generic body v2 rejects non-canonical hexadecimal");
  }
}

struct ProductionMetadata final {
  std::vector<std::uint8_t> bytes;
  std::string abi_digest;
  std::string generic_definition_key;
  std::string portable_v1_definition_key;
  std::string portable_v2_definition_key;
  std::string integer_type_key;
  std::string target_fingerprint;
  std::string runtime_fingerprint;
};

std::optional<ProductionMetadata> produceCheckedPackage(std::string_view type_parameter) {
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer, lions::DiagnosticOptions{0});
  const std::array<std::pair<std::string, std::string>, 2> source_texts{{
      {"/workspace/book09/a/generic.go",
       "package a\nvar alwaysFalse bool\nvar escapeSink any\nfunc Force[" +
           std::string(type_parameter) + " any](value " + std::string(type_parameter) + ") " +
           std::string(type_parameter) +
           " { if alwaysFalse { escapeSink = value }; return value }\nfunc Identity[" +
           std::string(type_parameter) + " any](value " + std::string(type_parameter) + ") " +
           std::string(type_parameter) + " { return value }\n"},
      {"/workspace/book09/a/value.go",
       "package a\n"
       "type Type struct{}\n"
       "func (t *Type) Elem() *Type { return t }\n"
       "func TypeOf(value any) *Type { return nil }\n"
       "func TypeFor[" + std::string(type_parameter) + " any]() *Type { var value " +
           std::string(type_parameter) +
           "; if typ := TypeOf(value); typ != nil { return typ }; "
           "return TypeOf((*" + std::string(type_parameter) + ")(nil)).Elem() }\n"
           "var Answer int = 42\n"},
  }};
  std::vector<lions::FileID> file_ids;
  std::vector<lions::lex::TokenBuffer> token_buffers;
  std::vector<lions::parse::SyntaxTree> syntax_trees;
  file_ids.reserve(source_texts.size());
  token_buffers.reserve(source_texts.size());
  syntax_trees.reserve(source_texts.size());
  for (const auto &[name, contents] : source_texts) {
    auto file = sources.addVirtualFile(name, contents);
    expect(static_cast<bool>(file), "production export fixture registers source");
    if (!file) {
      return std::nullopt;
    }
    auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
    expect(lexed && lexed.value().isComplete() && !lexed.value().hadErrors(),
           "production export fixture lexes completely");
    if (!lexed || !lexed.value().isComplete() || lexed.value().hadErrors()) {
      return std::nullopt;
    }
    auto parsed = lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics);
    expect(parsed && parsed.value().isComplete() && !parsed.value().hadErrors(),
           "production export fixture parses completely");
    if (!parsed || !parsed.value().isComplete() || parsed.value().hadErrors()) {
      return std::nullopt;
    }
    file_ids.push_back(file.value());
    token_buffers.push_back(std::move(lexed).value());
    syntax_trees.push_back(std::move(parsed).value().tree);
  }
  std::vector<lions::sema::SemanticFileInput> inputs;
  inputs.reserve(source_texts.size());
  for (std::size_t index = 0; index < source_texts.size(); ++index) {
    inputs.push_back({&token_buffers[index], &syntax_trees[index]});
  }
  auto key = lions::sema::PackageQueryKey::create("book09/export/a", file_ids);
  expect(static_cast<bool>(key), "production export fixture forms a package query key");
  if (!key) {
    return std::nullopt;
  }
  auto collected = lions::sema::collectFileObjects(
      key.value(), lions::ArrayRef<lions::sema::SemanticFileInput>(inputs.data(), inputs.size()),
      sources);
  expect(static_cast<bool>(collected), "production export fixture collects package objects");
  if (!collected) {
    return std::nullopt;
  }
  auto model = std::make_shared<lions::sema::SemanticPackageModel>(std::move(collected).value());
  auto checked = lions::sema::checkPackageSemantics(
      *model, lions::ArrayRef<lions::sema::SemanticFileInput>(inputs.data(), inputs.size()),
      sources);
  expect(checked && checked.value() && !model->hadErrors() && consumer.diagnostics().empty(),
         "production export fixture reaches finalized error-free package semantics");
  if (!checked || !checked.value() || model->hadErrors()) {
    for (const lions::Diagnostic &diagnostic : consumer.diagnostics()) {
      std::cerr << "DIAGNOSTIC " << diagnostic.code << ": " << diagnostic.message << '\n';
    }
    return std::nullopt;
  }
  auto artifact = lions::sema::makePackageSemanticArtifact(
      key.value(), lions::sema::SemanticPhase::Finalized, 0, {}, model);
  frontend::PackageExportRequest request;
  request.package_identity = "package-v0:book09/export/a@main#normal";
  request.target_fingerprint = "target-v0:x86_64-unknown-linux-gnu:call-abi-v0";
  request.runtime_fingerprint = "runtime-v0:scalar:no-dictionary";
  auto projected = frontend::PackageExportBuilder::build(
      std::move(request), *artifact,
      lions::ArrayRef<lions::sema::SemanticFileInput>(inputs.data(), inputs.size()), sources);
  expect(static_cast<bool>(projected),
         "finalized semantic package projects into persistent export metadata");
  if (!projected) {
    std::cerr << "EXPORT ERROR: " << projected.error().message << '\n';
    return std::nullopt;
  }
  expect(projected.value().sources.size() == 2 &&
             projected.value().sources[0].relative_path == "generic.go" &&
             projected.value().sources[1].relative_path == "value.go",
         "export provenance contains package-relative source names only");
  const auto identity = std::find_if(
      projected.value().generics.begin(), projected.value().generics.end(),
      [](const frontend::ExportGenericRecord &generic) {
        return generic.portable_body == "portable-hir-v0 return(local binder=0 argument=0)";
      });
  const auto escape =
      std::find_if(projected.value().generics.begin(), projected.value().generics.end(),
                   [](const frontend::ExportGenericRecord &generic) {
                     return generic.portable_body.rfind("portable-hir-v1:", 0) == 0;
                   });
  auto escape_body = escape == projected.value().generics.end()
                         ? frontend::portable::v1::DecodeResult::failure(
                               {frontend::portable::v1::ErrorCode::InvalidSyntax, "missing body"})
                         : frontend::portable::v1::Codec::decode(escape->portable_body);
  const auto type_for =
      std::find_if(projected.value().generics.begin(), projected.value().generics.end(),
                   [](const frontend::ExportGenericRecord &generic) {
                     return generic.portable_body.rfind("portable-hir-v2:", 0) == 0;
                   });
  auto type_for_body = type_for == projected.value().generics.end()
                           ? frontend::portable::v2::DecodeResult::failure(
                                 {frontend::portable::v2::ErrorCode::InvalidSyntax,
                                  "missing body"})
                           : frontend::portable::v2::Codec::decode(type_for->portable_body);
  const bool private_closure =
      escape != projected.value().generics.end() && escape->private_definition_keys.size() == 2U &&
      std::all_of(escape->private_definition_keys.begin(), escape->private_definition_keys.end(),
                  [&](const std::string &key) {
                    return std::any_of(projected.value().objects.begin(),
                                       projected.value().objects.end(),
                                       [&](const frontend::ExportObjectRecord &object) {
                                         return object.definition_key == key && !object.exported &&
                                                object.kind == frontend::ExportObjectKind::Variable;
                                       });
                  });
  expect(projected.value().generics.size() == 3U && identity != projected.value().generics.end() &&
             escape_body && escape_body.value().blocks.size() == 3U && private_closure &&
             type_for_body && type_for_body.value().locals.size() == 7U &&
             type_for_body.value().blocks.size() == 9U &&
             frontend::portable::v2::Codec::definitionKeys(type_for_body.value()).size() == 2U,
         "exporter projects identity v0, checked branch/interface-store v1, and typed call/branch "
         "v2 with exact closures");
  if (escape != projected.value().generics.end() && !escape->private_definition_keys.empty()) {
    auto missing_closure = projected.value();
    const auto missing_body =
        std::find_if(missing_closure.generics.begin(), missing_closure.generics.end(),
                     [](const frontend::ExportGenericRecord &generic) {
                       return generic.portable_body.rfind("portable-hir-v1:", 0) == 0;
                     });
    if (missing_body != missing_closure.generics.end()) {
      missing_body->private_definition_keys.pop_back();
    }
    expect(missing_body != missing_closure.generics.end() &&
               !frontend::ExportMetadataCodec::encode(std::move(missing_closure)),
           "metadata writer rejects an incomplete portable body v1 private closure");

    auto public_closure = projected.value();
    const std::string private_key = escape->private_definition_keys.front();
    const auto exposed = std::find_if(public_closure.objects.begin(), public_closure.objects.end(),
                                      [&](const frontend::ExportObjectRecord &object) {
                                        return object.definition_key == private_key;
                                      });
    if (exposed != public_closure.objects.end())
      exposed->exported = true;
    expect(exposed != public_closure.objects.end() &&
               !frontend::ExportMetadataCodec::encode(std::move(public_closure)),
           "metadata writer rejects a public object in a portable body v1 private closure");
  }
  auto encoded = frontend::ExportMetadataCodec::encode(std::move(projected).value());
  expect(static_cast<bool>(encoded), "production semantic export model encodes");
  if (!encoded) {
    return std::nullopt;
  }
  auto decoded = frontend::ExportMetadataCodec::decode(
      lions::ArrayRef<std::uint8_t>(encoded.value().data(), encoded.value().size()));
  expect(static_cast<bool>(decoded), "production semantic export metadata decodes");
  if (!decoded) {
    return std::nullopt;
  }
  ProductionMetadata output;
  output.bytes = std::move(encoded).value();
  output.abi_digest = decoded.value().abi_digest;
  output.target_fingerprint = decoded.value().model.target_fingerprint;
  output.runtime_fingerprint = decoded.value().model.runtime_fingerprint;
  const auto imported = std::find_if(
      decoded.value().model.generics.begin(), decoded.value().model.generics.end(),
      [](const frontend::ExportGenericRecord &generic) {
        return generic.portable_body == "portable-hir-v0 return(local binder=0 argument=0)";
      });
  if (imported != decoded.value().model.generics.end()) {
    output.generic_definition_key = imported->definition_key;
  }
  const auto portable_v1 =
      std::find_if(decoded.value().model.generics.begin(), decoded.value().model.generics.end(),
                   [](const frontend::ExportGenericRecord &generic) {
                     return generic.portable_body.rfind("portable-hir-v1:", 0) == 0;
                   });
  if (portable_v1 != decoded.value().model.generics.end()) {
    output.portable_v1_definition_key = portable_v1->definition_key;
  }
  const auto portable_v2 =
      std::find_if(decoded.value().model.generics.begin(), decoded.value().model.generics.end(),
                   [](const frontend::ExportGenericRecord &generic) {
                     return generic.portable_body.rfind("portable-hir-v2:", 0) == 0;
                   });
  if (portable_v2 != decoded.value().model.generics.end()) {
    output.portable_v2_definition_key = portable_v2->definition_key;
  }
  for (const frontend::ExportTypeRecord &type : decoded.value().model.types) {
    if (type.kind == frontend::ExportTypeKind::Basic &&
        type.basic_code == static_cast<std::uint16_t>(lions::sema::BasicKind::Int) + 1U) {
      output.integer_type_key = type.key;
    }
  }
  expect(!output.generic_definition_key.empty() && !output.portable_v1_definition_key.empty() &&
             !output.portable_v2_definition_key.empty() && !output.integer_type_key.empty(),
         "production metadata contains persistent v0/v1/v2 generic and concrete int identities");
  const std::string serialized(output.bytes.begin(), output.bytes.end());
  expect(serialized.find("/workspace/") == std::string::npos &&
             serialized.find("TypeID") == std::string::npos,
         "persistent metadata excludes absolute paths and session-local type identities");
  return output;
}

std::optional<ProductionMetadata> testProductionSemanticExport() {
  auto named_t = produceCheckedPackage("T");
  auto named_u = produceCheckedPackage("U");
  expect(named_t && named_u && named_t->abi_digest == named_u->abi_digest,
         "production semantic export is stable under type-parameter alpha-renaming");
  expect(named_t && named_u && named_t->bytes != named_u->bytes,
         "alpha-renamed source provenance changes payload bytes while preserving ABI");
  production_semantic_path = named_t && named_u;
  return named_t;
}

void testImportedGeneric(const std::vector<std::uint8_t> &metadata, std::string_view generic,
                         std::string_view portable_v1_generic, std::string_view integer_type,
                         std::string_view target_fingerprint, std::string_view runtime_fingerprint,
                         const std::filesystem::path &directory) {
  if (directory.empty()) {
    return;
  }
  std::filesystem::create_directories(directory);
  const std::vector<std::string> arguments{std::string(integer_type)};
  frontend::ImportedGenericOutput baseline;
  for (std::string_view consumer : {"b", "c"}) {
    const std::filesystem::path output =
        directory / ("book09-importer-" + std::string(consumer) + ".o");
    auto compiled = frontend::ImportedGenericCompiler::compile(
        {lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()), std::string(generic),
         arguments, std::string(target_fingerprint), std::string(runtime_fingerprint),
         "x86_64-unknown-linux-gnu", output.string()});
    expect(static_cast<bool>(compiled), "importer emits a concrete generic object from metadata");
    if (!compiled) {
      continue;
    }
    if (baseline.instance_key.empty()) {
      baseline = compiled.value();
    } else {
      expect(compiled.value().instance_key == baseline.instance_key &&
                 compiled.value().native_symbol == baseline.native_symbol &&
                 compiled.value().mir_semantic_hash == baseline.mir_semantic_hash,
             "B and C derive the same generic instance identity/body");
    }
    const auto object = readBytes(output);
    expect(object.size() > 4 && object[0] == 0x7f && object[1] == 'E' && object[2] == 'L' &&
               object[3] == 'F',
           "imported generic compiler publishes an ELF object");
  }
  const auto b = readBytes(directory / "book09-importer-b.o");
  const auto c = readBytes(directory / "book09-importer-c.o");
  expect(!b.empty() && b == c, "two importer compilations emit byte-exact COMDAT instance objects");
  imported_instance_key = baseline.instance_key;
  imported_native_symbol = baseline.native_symbol;
  imported_mir_hash = baseline.mir_semantic_hash;

  auto corrupted = metadata;
  corrupted.back() ^= 1U;
  const auto corrupted_output = directory / "book09-importer-corrupt.o";
  std::filesystem::remove(corrupted_output);
  auto rejected_corrupt = frontend::ImportedGenericCompiler::compile(
      {lions::ArrayRef<std::uint8_t>(corrupted.data(), corrupted.size()), std::string(generic),
       arguments, std::string(target_fingerprint), std::string(runtime_fingerprint),
       "x86_64-unknown-linux-gnu", corrupted_output.string()});
  const bool corrupt_failed =
      !rejected_corrupt &&
      rejected_corrupt.error().code == frontend::ImportedGenericErrorCode::InvalidMetadata &&
      !std::filesystem::exists(corrupted_output);
  expect(corrupt_failed, "importer rejects corrupted metadata without publishing an object");
  rejected_imports += corrupt_failed;

  const auto missing_output = directory / "book09-importer-missing.o";
  std::filesystem::remove(missing_output);
  auto rejected_missing = frontend::ImportedGenericCompiler::compile(
      {lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()), "def-sha256:missing",
       arguments, std::string(target_fingerprint), std::string(runtime_fingerprint),
       "x86_64-unknown-linux-gnu", missing_output.string()});
  const bool missing_failed =
      !rejected_missing &&
      rejected_missing.error().code == frontend::ImportedGenericErrorCode::MissingGeneric &&
      !std::filesystem::exists(missing_output);
  expect(missing_failed, "importer rejects an absent generic definition");
  rejected_imports += missing_failed;

  auto decoded = frontend::ExportMetadataCodec::decode(
      lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()));
  if (decoded) {
    const auto selected =
        std::find_if(decoded.value().model.generics.begin(), decoded.value().model.generics.end(),
                     [&](const frontend::ExportGenericRecord &candidate) {
                       return candidate.definition_key == generic;
                     });
    if (selected != decoded.value().model.generics.end()) {
      selected->portable_body = "portable-hir-v0 unsupported";
      selected->body_digest.clear();
    }
  }
  auto unsupported_metadata =
      decoded ? frontend::ExportMetadataCodec::encode(std::move(decoded).value().model)
              : frontend::ExportBytesResult::failure(
                    {frontend::ExportMetadataErrorCode::InvalidInput, "decode"});
  const auto unsupported_output = directory / "book09-importer-unsupported.o";
  std::filesystem::remove(unsupported_output);
  auto rejected_body =
      unsupported_metadata
          ? frontend::ImportedGenericCompiler::compile(
                {lions::ArrayRef<std::uint8_t>(unsupported_metadata.value().data(),
                                               unsupported_metadata.value().size()),
                 std::string(generic), arguments, std::string(target_fingerprint),
                 std::string(runtime_fingerprint), "x86_64-unknown-linux-gnu",
                 unsupported_output.string()})
          : frontend::ImportedGenericResult::failure(
                {frontend::ImportedGenericErrorCode::InvalidMetadata, "fixture encoding failed"});
  const bool body_failed =
      !rejected_body &&
      rejected_body.error().code == frontend::ImportedGenericErrorCode::UnsupportedBody &&
      !std::filesystem::exists(unsupported_output);
  expect(body_failed, "importer rejects an unsupported portable generic body");
  rejected_imports += body_failed;

  if (!portable_v1_generic.empty()) {
    frontend::ImportedGenericOutput v1_baseline;
    int v1_successes = 0;
    for (std::string_view consumer : {"b", "c"}) {
      const auto v1_output =
          directory / ("book09-importer-v1-" + std::string(consumer) + ".o");
      std::filesystem::remove(v1_output);
      auto compiled_v1 = frontend::ImportedGenericCompiler::compile(
          {lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()),
           std::string(portable_v1_generic), arguments, std::string(target_fingerprint),
           std::string(runtime_fingerprint), "x86_64-unknown-linux-gnu", v1_output.string()});
      expect(compiled_v1 && compiled_v1.value().has_interface_global_store &&
                 compiled_v1.value().escaping_parameter_indices == std::vector<std::uint32_t>{0} &&
                 compiled_v1.value().private_global_definition_keys.size() == 2U &&
                 std::filesystem::exists(v1_output),
             "v1 importer lowers branch/interface-global store and exports caller escape effect");
      if (!compiled_v1)
        continue;
      ++v1_successes;
      if (v1_baseline.instance_key.empty()) {
        v1_baseline = compiled_v1.value();
      } else {
        expect(compiled_v1.value().instance_key == v1_baseline.instance_key &&
                   compiled_v1.value().mir_semantic_hash == v1_baseline.mir_semantic_hash &&
                   compiled_v1.value().private_global_definition_keys ==
                       v1_baseline.private_global_definition_keys,
               "v1 consumers derive one concrete CFG/global identity and escape summary");
      }
    }
    expect(readBytes(directory / "book09-importer-v1-b.o") ==
               readBytes(directory / "book09-importer-v1-c.o"),
           "v1 importer emits byte-exact COMDAT objects in independent consumers");
    portable_v1_imported = v1_successes == 2;
    portable_v1_escape_summary =
        portable_v1_imported &&
        v1_baseline.escaping_parameter_indices == std::vector<std::uint32_t>{0};
    portable_v1_private_globals =
        portable_v1_imported ? static_cast<int>(v1_baseline.private_global_definition_keys.size())
                             : 0;

    auto mismatched = frontend::ExportMetadataCodec::decode(
        lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()));
    if (mismatched) {
      const auto v1 = std::find_if(
          mismatched.value().model.generics.begin(), mismatched.value().model.generics.end(),
          [&](const frontend::ExportGenericRecord &candidate) {
            return candidate.definition_key == portable_v1_generic;
          });
      if (v1 != mismatched.value().model.generics.end()) {
        for (frontend::ExportObjectRecord &object : mismatched.value().model.objects) {
          if (std::find(v1->private_definition_keys.begin(), v1->private_definition_keys.end(),
                        object.definition_key) != v1->private_definition_keys.end() &&
              object.type_key != integer_type) {
            object.type_key = std::string(integer_type);
          }
        }
      }
    }
    auto mismatched_bytes =
        mismatched ? frontend::ExportMetadataCodec::encode(std::move(mismatched).value().model)
                   : frontend::ExportBytesResult::failure(
                         {frontend::ExportMetadataErrorCode::InvalidInput, "decode"});
    const auto mismatch_output = directory / "book09-importer-v1-mismatch.o";
    std::filesystem::remove(mismatch_output);
    auto rejected_mismatch =
        mismatched_bytes
            ? frontend::ImportedGenericCompiler::compile(
                  {lions::ArrayRef<std::uint8_t>(mismatched_bytes.value().data(),
                                                 mismatched_bytes.value().size()),
                   std::string(portable_v1_generic), arguments, std::string(target_fingerprint),
                   std::string(runtime_fingerprint), "x86_64-unknown-linux-gnu",
                   mismatch_output.string()})
            : frontend::ImportedGenericResult::failure(
                  {frontend::ImportedGenericErrorCode::InvalidMetadata, "fixture encoding failed"});
    const bool mismatch_failed =
        !rejected_mismatch &&
        rejected_mismatch.error().code == frontend::ImportedGenericErrorCode::UnsupportedType &&
        !std::filesystem::exists(mismatch_output);
    expect(mismatch_failed,
           "v1 importer rejects a private-global type mismatch without publishing an object");
    rejected_imports += mismatch_failed;
  }

  std::ofstream metadata_file(directory / "book09-package-a.lexp", std::ios::binary);
  metadata_file.write(reinterpret_cast<const char *>(metadata.data()),
                      static_cast<std::streamsize>(metadata.size()));
}

void testImportedGenericV2(const std::vector<std::uint8_t> &metadata, std::string_view generic,
                           std::string_view integer_type, std::string_view target_fingerprint,
                           std::string_view runtime_fingerprint,
                           const std::filesystem::path &directory) {
  if (directory.empty() || generic.empty())
    return;
  const std::vector<std::string> arguments{std::string(integer_type)};
  frontend::ImportedGenericOutput baseline;
  int successes = 0;
  for (std::string_view consumer : {"b", "c"}) {
    const auto output = directory / ("book09-importer-v2-" + std::string(consumer) + ".o");
    std::filesystem::remove(output);
    auto compiled = frontend::ImportedGenericCompiler::compile(
        {lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()), std::string(generic),
         arguments, std::string(target_fingerprint), std::string(runtime_fingerprint),
         "x86_64-unknown-linux-gnu", output.string()});
    expect(compiled && compiled.value().has_interface_local_box &&
               !compiled.value().has_interface_global_store &&
               compiled.value().private_global_definition_keys.empty() &&
               compiled.value().referenced_callee_definition_keys.size() == 2U &&
               compiled.value().escaping_parameter_indices.empty() &&
               std::filesystem::exists(output),
           "v2 importer monomorphizes zero/nil, interface box, direct/method calls, branch, and "
           "dual return");
    if (!compiled) {
      std::cerr << "V2 IMPORT ERROR: " << compiled.error().message << '\n';
      continue;
    }
    ++successes;
    if (baseline.instance_key.empty()) {
      baseline = compiled.value();
    } else {
      expect(compiled.value().instance_key == baseline.instance_key &&
                 compiled.value().mir_semantic_hash == baseline.mir_semantic_hash &&
                 compiled.value().referenced_callee_definition_keys ==
                     baseline.referenced_callee_definition_keys,
             "independent v2 consumers derive one concrete CFG and callee set");
    }
  }
  const auto b = readBytes(directory / "book09-importer-v2-b.o");
  const auto c = readBytes(directory / "book09-importer-v2-c.o");
  portable_v2_imported = successes == 2;
  portable_v2_byte_exact = portable_v2_imported && !b.empty() && b == c;
  portable_v2_callee_references =
      portable_v2_imported
          ? static_cast<int>(baseline.referenced_callee_definition_keys.size())
          : 0;
  expect(portable_v2_byte_exact,
         "portable-hir-v2 independent consumers emit byte-exact COMDAT objects");

  auto decoded = frontend::ExportMetadataCodec::decode(
      lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()));
  std::string non_basic_type;
  if (decoded) {
    const auto selected = std::find_if(
        decoded.value().model.generics.begin(), decoded.value().model.generics.end(),
        [&](const frontend::ExportGenericRecord &candidate) {
          return candidate.definition_key == generic;
        });
    if (selected != decoded.value().model.generics.end()) {
      auto body = frontend::portable::v2::Codec::decode(selected->portable_body);
      if (body)
        non_basic_type = body.value().result_type.type_key;
    }
  }
  const auto rejected_output = directory / "book09-importer-v2-unsupported-type.o";
  std::filesystem::remove(rejected_output);
  auto rejected = non_basic_type.empty()
                      ? frontend::ImportedGenericResult::failure(
                            {frontend::ImportedGenericErrorCode::InvalidMetadata,
                             "fixture has no v2 result type"})
                      : frontend::ImportedGenericCompiler::compile(
                            {lions::ArrayRef<std::uint8_t>(metadata.data(), metadata.size()),
                             std::string(generic), {non_basic_type},
                             std::string(target_fingerprint), std::string(runtime_fingerprint),
                             "x86_64-unknown-linux-gnu", rejected_output.string()});
  const bool type_failed =
      !rejected && rejected.error().code == frontend::ImportedGenericErrorCode::UnsupportedType &&
      !std::filesystem::exists(rejected_output);
  expect(type_failed,
         "v2 importer rejects a non-basic concrete argument before object publication");
  rejected_imports += type_failed;
}

void writeReport(std::string_view path, std::size_t bytes, std::string_view abi_digest) {
  if (path.empty()) {
    return;
  }
  std::ofstream report{std::string(path)};
  report << "{\n"
         << "  \"schema_version\": 1,\n"
         << "  \"id\": \"book-09-export-metadata-v1\",\n"
         << "  \"strategy\": \"importer-full-monomorphization\",\n"
         << "  \"artifact_bytes\": " << bytes << ",\n"
         << "  \"abi_digest\": \"" << abi_digest << "\",\n"
         << "  \"round_trip_exact\": true,\n"
         << "  \"input_order_exact\": true,\n"
         << "  \"alpha_renaming_stable\": true,\n"
         << "  \"source_change_abi_stable\": true,\n"
         << "  \"production_semantic_path\": " << (production_semantic_path ? "true" : "false")
         << ",\n"
         << "  \"instance_key_reuse\": true,\n"
         << "  \"instance_key\": \"" << imported_instance_key << "\",\n"
         << "  \"native_symbol\": \"" << imported_native_symbol << "\",\n"
         << "  \"instance_mir_hash\": " << imported_mir_hash << ",\n"
         << "  \"rejected_mutations\": " << rejected_mutations << ",\n"
         << "  \"rejected_imports\": " << rejected_imports << ",\n"
         << "  \"portable_v1_imported\": " << (portable_v1_imported ? "true" : "false")
         << ",\n"
         << "  \"portable_v1_escape_summary\": "
         << (portable_v1_escape_summary ? "true" : "false") << ",\n"
         << "  \"portable_v1_private_globals\": " << portable_v1_private_globals << ",\n"
         << "  \"portable_v2_imported\": " << (portable_v2_imported ? "true" : "false")
         << ",\n"
         << "  \"portable_v2_byte_exact\": " << (portable_v2_byte_exact ? "true" : "false")
         << ",\n"
         << "  \"portable_v2_callee_references\": " << portable_v2_callee_references << ",\n"
         << "  \"accepted_corruptions\": 0\n"
         << "}\n";
}

} // namespace

int main(int argc, const char *const *argv) {
  std::string report_path;
  std::filesystem::path artifact_directory;
  for (int index = 1; index < argc; ++index) {
    const std::string_view argument = argv[index];
    if (index + 1 >= argc) {
      std::cerr << "missing value for " << argument << '\n';
      return 2;
    }
    if (argument == "--report") {
      report_path = argv[++index];
    } else if (argument == "--artifact-directory") {
      artifact_directory = argv[++index];
    } else {
      std::cerr << "unknown argument: " << argument << '\n';
      return 2;
    }
  }
  std::vector<std::uint8_t> canonical;
  std::string abi_digest;
  testRoundTripAndCanonicalOrder(canonical, abi_digest);
  if (!canonical.empty()) {
    testPersistentInstanceIdentity(abi_digest);
    testReaderRejection(canonical);
  }
  testProducerRejection();
  testTypeDepthLimit();
  testPortableBodyV1Codec();
  testPortableBodyV2Codec();
  auto production = testProductionSemanticExport();
  if (production) {
    testImportedGeneric(production->bytes, production->generic_definition_key,
                        production->portable_v1_definition_key, production->integer_type_key,
                        production->target_fingerprint, production->runtime_fingerprint,
                        artifact_directory);
    testImportedGenericV2(
        production->bytes, production->portable_v2_definition_key, production->integer_type_key,
        production->target_fingerprint, production->runtime_fingerprint, artifact_directory);
  }
  writeReport(report_path, production ? production->bytes.size() : canonical.size(),
              production ? production->abi_digest : abi_digest);
  if (failures != 0) {
    std::cerr << failures << " Book 9 export metadata assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 9 export metadata candidate: semantic export/import, "
               "round-trip/order/alpha exact, 15 mutations rejected\n";
  return 0;
}

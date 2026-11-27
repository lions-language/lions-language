// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/LionsArchive.h"
#include "lions/Frontend/ExportMetadata.h"
#include "lions/Sema/SemanticCore.h"

#include <algorithm>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace build = lions::build;
namespace frontend = lions::frontend;

const frontend::ExportTypeRecord *typeByKey(const frontend::ExportPackageModel &model,
                                            std::string_view key) {
  const auto found = std::find_if(model.types.begin(), model.types.end(),
                                  [&](const frontend::ExportTypeRecord &type) {
                                    return type.key == key;
                                  });
  return found == model.types.end() ? nullptr : &*found;
}

bool isByteSlice(const frontend::ExportPackageModel &model, std::string_view key) {
  const frontend::ExportTypeRecord *slice = typeByKey(model, key);
  if (slice == nullptr || slice->kind != frontend::ExportTypeKind::Slice ||
      slice->element_type_keys.size() != 1U)
    return false;
  const frontend::ExportTypeRecord *element =
      typeByKey(model, slice->element_type_keys.front());
  return element != nullptr && element->kind == frontend::ExportTypeKind::Basic &&
         element->basic_code ==
             static_cast<std::uint16_t>(lions::sema::BasicKind::Uint8) + 1U;
}

bool isError(const frontend::ExportPackageModel &model, std::string_view key) {
  const frontend::ExportTypeRecord *named = typeByKey(model, key);
  if (named == nullptr || named->kind != frontend::ExportTypeKind::Named ||
      named->element_type_keys.size() != 1U)
    return false;
  const frontend::ExportTypeRecord *interface =
      typeByKey(model, named->element_type_keys.front());
  return interface != nullptr && interface->kind == frontend::ExportTypeKind::Interface &&
         interface->methods.size() == 1U && interface->methods.front().name == "Error";
}

struct MethodShape final {
  std::string name;
  std::size_t parameters = 0;
  std::size_t results = 0;
  bool first_parameter_bytes = false;
  bool first_result_bytes = false;
};

bool validateSurface(const frontend::ExportPackageModel &model) {
  static const std::map<std::string, MethodShape, std::less<>> expected{
      {"BinaryAppender", {"AppendBinary", 1, 2, true, true}},
      {"BinaryMarshaler", {"MarshalBinary", 0, 2, false, true}},
      {"BinaryUnmarshaler", {"UnmarshalBinary", 1, 1, true, false}},
      {"TextAppender", {"AppendText", 1, 2, true, true}},
      {"TextMarshaler", {"MarshalText", 0, 2, false, true}},
      {"TextUnmarshaler", {"UnmarshalText", 1, 1, true, false}},
  };
  if (model.package_path != "encoding" || !model.dependencies.empty() ||
      model.sources.size() != 1U || model.sources.front().relative_path != "encoding.go" ||
      !model.generics.empty() || model.init.has_package_globals || model.init.has_init_functions ||
      !model.init.entry_keys.empty() || model.objects.size() != expected.size())
    return false;

  std::set<std::string, std::less<>> observed;
  for (const frontend::ExportObjectRecord &object : model.objects) {
    if (!object.exported || object.kind != frontend::ExportObjectKind::Type)
      return false;
    const auto wanted = expected.find(object.name);
    if (wanted == expected.end() || !observed.insert(object.name).second)
      return false;
    const frontend::ExportTypeRecord *named = typeByKey(model, object.type_key);
    if (named == nullptr || named->kind != frontend::ExportTypeKind::Named ||
        named->definition_key != object.definition_key || named->element_type_keys.size() != 1U ||
        named->methods.size() != 1U)
      return false;
    const frontend::ExportMethodRecord &method = named->methods.front();
    const frontend::ExportTypeRecord *interface =
        typeByKey(model, named->element_type_keys.front());
    if (method.name != wanted->second.name ||
        method.package_identity != model.package_identity || interface == nullptr ||
        interface->kind != frontend::ExportTypeKind::Interface ||
        interface->methods.size() != 1U ||
        interface->methods.front().name != method.name ||
        interface->methods.front().package_identity != method.package_identity ||
        interface->methods.front().signature_type_key != method.signature_type_key)
      return false;
    const frontend::ExportTypeRecord *signature = typeByKey(model, method.signature_type_key);
    if (signature == nullptr || signature->kind != frontend::ExportTypeKind::Signature ||
        signature->variadic || signature->result_count != wanted->second.results ||
        signature->element_type_keys.size() !=
            wanted->second.parameters + wanted->second.results)
      return false;
    if (wanted->second.first_parameter_bytes &&
        !isByteSlice(model, signature->element_type_keys.front()))
      return false;
    const std::size_t first_result = wanted->second.parameters;
    if (wanted->second.first_result_bytes &&
        !isByteSlice(model, signature->element_type_keys[first_result]))
      return false;
    if (!isError(model, signature->element_type_keys.back()))
      return false;
  }
  return observed.size() == expected.size();
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::cerr << "usage: encoding-surface-test <archive>\n";
    return 2;
  }
  auto archive = build::LionsArchiveCodec::readFile(argv[1]);
  if (!archive) {
    std::cerr << "archive decode failed: " << archive.error().message << '\n';
    return 1;
  }
  const auto member = std::find_if(
      archive.value().model.members.begin(), archive.value().model.members.end(),
      [](const build::ArchiveMember &candidate) {
        return candidate.kind == build::ArchiveMemberKind::ExportMetadata;
      });
  if (member == archive.value().model.members.end()) {
    std::cerr << "archive has no export metadata\n";
    return 1;
  }
  auto decoded = frontend::ExportMetadataCodec::decode(
      {member->bytes.data(), member->bytes.size()});
  if (!decoded || !validateSurface(decoded.value().model)) {
    std::cerr << "encoding export surface is incomplete or has a wrong signature\n";
    return 1;
  }
  auto reencoded = frontend::ExportMetadataCodec::encode(decoded.value().model);
  if (!reencoded || reencoded.value() != member->bytes) {
    std::cerr << "encoding export metadata is not canonical\n";
    return 1;
  }

  std::size_t rejected = 0;
  const auto findNamed = [](frontend::ExportPackageModel &model, std::string_view name) {
    const auto object = std::find_if(model.objects.begin(), model.objects.end(),
                                     [&](const frontend::ExportObjectRecord &candidate) {
                                       return candidate.name == name;
                                     });
    return std::find_if(model.types.begin(), model.types.end(),
                        [&](const frontend::ExportTypeRecord &candidate) {
                          return object != model.objects.end() && candidate.key == object->type_key;
                        });
  };
  auto missing = decoded.value().model;
  auto missing_named = findNamed(missing, "BinaryMarshaler");
  if (missing_named != missing.types.end())
    missing_named->methods.clear();
  rejected += !validateSurface(missing);

  auto duplicate = decoded.value().model;
  auto duplicate_named = findNamed(duplicate, "BinaryMarshaler");
  if (duplicate_named != duplicate.types.end())
    duplicate_named->methods.push_back(duplicate_named->methods.front());
  rejected += !validateSurface(duplicate);

  auto wrong = decoded.value().model;
  auto wrong_named = findNamed(wrong, "BinaryMarshaler");
  auto donor = findNamed(wrong, "BinaryUnmarshaler");
  if (wrong_named != wrong.types.end() && donor != wrong.types.end())
    wrong_named->methods.front().signature_type_key = donor->methods.front().signature_type_key;
  rejected += !validateSurface(wrong);

  if (rejected != 3U) {
    std::cerr << "encoding surface mutation checks did not fail closed\n";
    return 1;
  }
  std::cout << "PASS Book 10 encoding export surface: 6 interfaces, 6 methods, 12 API records, 3 invalid mutations\n";
  return 0;
}

// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/LionsArchive.h"
#include "lions/Frontend/ExportMetadata.h"

#include <algorithm>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <string_view>

namespace {

namespace build = lions::build;
namespace frontend = lions::frontend;

const frontend::ExportTypeRecord *typeByKey(const frontend::ExportPackageModel &model,
                                            std::string_view key) {
  const auto found =
      std::find_if(model.types.begin(), model.types.end(),
                   [&](const frontend::ExportTypeRecord &type) { return type.key == key; });
  return found == model.types.end() ? nullptr : &*found;
}

const frontend::ExportObjectRecord *objectByName(const frontend::ExportPackageModel &model,
                                                 std::string_view name) {
  const auto found =
      std::find_if(model.objects.begin(), model.objects.end(),
                   [&](const frontend::ExportObjectRecord &object) { return object.name == name; });
  return found == model.objects.end() ? nullptr : &*found;
}

const frontend::ExportTypeRecord *namedByName(const frontend::ExportPackageModel &model,
                                              std::string_view name) {
  const frontend::ExportObjectRecord *object = objectByName(model, name);
  if (object == nullptr || object->kind != frontend::ExportObjectKind::Type || !object->exported)
    return nullptr;
  const frontend::ExportTypeRecord *named = typeByKey(model, object->type_key);
  return named != nullptr && named->kind == frontend::ExportTypeKind::Named ? named : nullptr;
}

struct MethodShape final {
  std::size_t parameters = 0;
  std::size_t results = 0;
};

bool validateMethods(const frontend::ExportPackageModel &model,
                     const frontend::ExportTypeRecord &named,
                     const std::map<std::string, MethodShape, std::less<>> &expected) {
  if (named.methods.size() != expected.size())
    return false;
  std::set<std::string, std::less<>> observed;
  for (const frontend::ExportMethodRecord &method : named.methods) {
    const auto wanted = expected.find(method.name);
    const frontend::ExportTypeRecord *signature = typeByKey(model, method.signature_type_key);
    if (wanted == expected.end() || !observed.insert(method.name).second ||
        method.package_identity != model.package_identity || signature == nullptr ||
        signature->kind != frontend::ExportTypeKind::Signature || signature->variadic ||
        signature->result_count != wanted->second.results ||
        signature->element_type_keys.size() != wanted->second.parameters + wanted->second.results)
      return false;
  }
  return observed.size() == expected.size();
}

bool validateSurface(const frontend::ExportPackageModel &model) {
  static const std::map<std::string, MethodShape, std::less<>> element_methods{
      {"Next", {0, 1}},
      {"Prev", {0, 1}},
  };
  static const std::map<std::string, MethodShape, std::less<>> list_methods{
      {"Back", {0, 1}},        {"Front", {0, 1}},         {"Init", {0, 1}},
      {"InsertAfter", {2, 1}}, {"InsertBefore", {2, 1}},  {"Len", {0, 1}},
      {"MoveAfter", {2, 0}},   {"MoveBefore", {2, 0}},    {"MoveToBack", {1, 0}},
      {"MoveToFront", {1, 0}}, {"PushBack", {1, 1}},      {"PushBackList", {1, 0}},
      {"PushFront", {1, 1}},   {"PushFrontList", {1, 0}}, {"Remove", {1, 1}},
      {"insert", {2, 1}},      {"insertValue", {2, 1}},   {"lazyInit", {0, 0}},
      {"move", {2, 0}},        {"remove", {1, 0}},
  };
  if (model.package_path != "container/list" || !model.dependencies.empty() ||
      model.sources.size() != 1U || model.sources.front().relative_path != "list.go" ||
      !model.generics.empty() || model.init.has_package_globals || model.init.has_init_functions ||
      !model.init.entry_keys.empty() || model.objects.size() != 3U)
    return false;

  const frontend::ExportTypeRecord *element = namedByName(model, "Element");
  const frontend::ExportTypeRecord *list = namedByName(model, "List");
  const frontend::ExportObjectRecord *new_object = objectByName(model, "New");
  if (element == nullptr || list == nullptr || new_object == nullptr || !new_object->exported ||
      new_object->kind != frontend::ExportObjectKind::Function ||
      element->element_type_keys.size() != 1U || list->element_type_keys.size() != 1U ||
      !validateMethods(model, *element, element_methods) ||
      !validateMethods(model, *list, list_methods))
    return false;

  const frontend::ExportTypeRecord *element_struct =
      typeByKey(model, element->element_type_keys.front());
  const frontend::ExportTypeRecord *list_struct = typeByKey(model, list->element_type_keys.front());
  if (element_struct == nullptr || element_struct->kind != frontend::ExportTypeKind::Structure ||
      list_struct == nullptr || list_struct->kind != frontend::ExportTypeKind::Structure ||
      element_struct->fields.size() != 4U || list_struct->fields.size() != 2U)
    return false;
  const std::set<std::string, std::less<>> element_fields = [&] {
    std::set<std::string, std::less<>> names;
    for (const frontend::ExportFieldRecord &field : element_struct->fields)
      names.insert(field.name);
    return names;
  }();
  const std::set<std::string, std::less<>> list_fields = [&] {
    std::set<std::string, std::less<>> names;
    for (const frontend::ExportFieldRecord &field : list_struct->fields)
      names.insert(field.name);
    return names;
  }();
  if (element_fields != std::set<std::string, std::less<>>{"Value", "list", "next", "prev"} ||
      list_fields != std::set<std::string, std::less<>>{"len", "root"})
    return false;

  const frontend::ExportTypeRecord *new_signature = typeByKey(model, new_object->type_key);
  if (new_signature == nullptr || new_signature->kind != frontend::ExportTypeKind::Signature ||
      new_signature->variadic || new_signature->result_count != 1U ||
      new_signature->element_type_keys.size() != 1U)
    return false;
  const frontend::ExportTypeRecord *new_result =
      typeByKey(model, new_signature->element_type_keys.front());
  return new_result != nullptr && new_result->kind == frontend::ExportTypeKind::Pointer &&
         new_result->element_type_keys.size() == 1U &&
         new_result->element_type_keys.front() == list->key;
}

void dumpSurface(const frontend::ExportPackageModel &model) {
  std::cerr << "package=" << model.package_path << " sources=" << model.sources.size()
            << " objects=" << model.objects.size() << " types=" << model.types.size() << '\n';
  for (const frontend::ExportObjectRecord &object : model.objects)
    std::cerr << "object " << object.name << " kind=" << static_cast<unsigned>(object.kind)
              << " exported=" << object.exported << " type=" << object.type_key << '\n';
  for (const frontend::ExportTypeRecord &type : model.types) {
    if (type.kind != frontend::ExportTypeKind::Named &&
        type.kind != frontend::ExportTypeKind::Signature &&
        type.kind != frontend::ExportTypeKind::Structure)
      continue;
    std::cerr << "type " << type.key << " kind=" << static_cast<unsigned>(type.kind)
              << " elems=" << type.element_type_keys.size() << " fields=" << type.fields.size()
              << " methods=" << type.methods.size() << " results=" << type.result_count << '\n';
    for (const auto &field : type.fields)
      std::cerr << "  field " << field.name << " package=" << field.package_identity << '\n';
    for (const auto &method : type.methods)
      std::cerr << "  method " << method.name << " package=" << method.package_identity
                << " signature=" << method.signature_type_key << '\n';
  }
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::cerr << "usage: container-list-surface-test <archive>\n";
    return 2;
  }
  auto archive = build::LionsArchiveCodec::readFile(argv[1]);
  if (!archive) {
    std::cerr << "archive decode failed: " << archive.error().message << '\n';
    return 1;
  }
  const auto member =
      std::find_if(archive.value().model.members.begin(), archive.value().model.members.end(),
                   [](const build::ArchiveMember &candidate) {
                     return candidate.kind == build::ArchiveMemberKind::ExportMetadata;
                   });
  if (member == archive.value().model.members.end()) {
    std::cerr << "archive has no export metadata\n";
    return 1;
  }
  auto decoded =
      frontend::ExportMetadataCodec::decode({member->bytes.data(), member->bytes.size()});
  if (!decoded || !validateSurface(decoded.value().model)) {
    std::cerr << "container/list export surface is incomplete or has a wrong signature\n";
    if (decoded)
      dumpSurface(decoded.value().model);
    return 1;
  }
  auto reencoded = frontend::ExportMetadataCodec::encode(decoded.value().model);
  if (!reencoded || reencoded.value() != member->bytes) {
    std::cerr << "container/list export metadata is not canonical\n";
    return 1;
  }

  std::size_t rejected = 0;
  auto missing_method = decoded.value().model;
  const frontend::ExportTypeRecord *original_list = namedByName(missing_method, "List");
  if (original_list != nullptr) {
    const auto index = static_cast<std::size_t>(original_list - missing_method.types.data());
    missing_method.types[index].methods.pop_back();
  }
  rejected += !validateSurface(missing_method);

  auto duplicate_method = decoded.value().model;
  const frontend::ExportTypeRecord *duplicate_list = namedByName(duplicate_method, "List");
  if (duplicate_list != nullptr) {
    const auto index = static_cast<std::size_t>(duplicate_list - duplicate_method.types.data());
    duplicate_method.types[index].methods.push_back(duplicate_method.types[index].methods.front());
  }
  rejected += !validateSurface(duplicate_method);

  auto missing_value = decoded.value().model;
  const frontend::ExportTypeRecord *missing_element = namedByName(missing_value, "Element");
  if (missing_element != nullptr) {
    const frontend::ExportTypeRecord *underlying =
        typeByKey(missing_value, missing_element->element_type_keys.front());
    if (underlying != nullptr) {
      const auto index = static_cast<std::size_t>(underlying - missing_value.types.data());
      auto &fields = missing_value.types[index].fields;
      fields.erase(std::remove_if(fields.begin(), fields.end(),
                                  [](const auto &field) { return field.name == "Value"; }),
                   fields.end());
    }
  }
  rejected += !validateSurface(missing_value);

  auto wrong_new = decoded.value().model;
  const frontend::ExportObjectRecord *new_object = objectByName(wrong_new, "New");
  if (new_object != nullptr) {
    const auto object_index = static_cast<std::size_t>(new_object - wrong_new.objects.data());
    wrong_new.objects[object_index].type_key = namedByName(wrong_new, "List")->key;
  }
  rejected += !validateSurface(wrong_new);

  if (rejected != 4U) {
    std::cerr << "container/list surface mutation checks did not fail closed\n";
    return 1;
  }
  std::cout << "PASS Book 10 container/list export surface: 2 types, 1 field, "
               "18 functions/methods, 21 API records, 4 invalid mutations\n";
  return 0;
}

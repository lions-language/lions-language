// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/SourceSelection.h"

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace build = lions::build;

int failures = 0;
int invalid_mutations = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

build::ModuleIdentity module() {
  auto result = build::ModuleIdentity::create({0, "example.com/source", "", "", true});
  return result.value();
}

build::PackageIdentity package() {
  auto result = build::PackageIdentity::create({0, module(), ".", build::PackageVariant::Normal});
  return result.value();
}

build::BuildContext context(std::string goos = "linux", std::string goarch = "amd64",
                            bool cgo = false, std::vector<std::string> tags = {"integration"}) {
  auto result =
      build::BuildContext::create({0, std::move(goos), std::move(goarch), "go1.24", "gc",
                                   std::move(tags), cgo, "x86_64-unknown-linux-gnu", "debug"});
  return result.value();
}

build::SourceSelection select(std::vector<build::SourceEntry> entries,
                              build::BuildContext build_context = context()) {
  auto result =
      build::SourceSelection::create({0, package(), std::move(build_context), std::move(entries)});
  expect(static_cast<bool>(result), "source selection contract input is valid");
  return std::move(result).value();
}

std::vector<std::string> paths(const auto &values) {
  std::vector<std::string> result;
  for (const auto &value : values) {
    result.push_back(value.relative_path);
  }
  return result;
}

std::string jsonEscape(std::string_view value) {
  std::ostringstream output;
  for (const unsigned char byte : value) {
    switch (byte) {
    case '"':
      output << "\\\"";
      break;
    case '\\':
      output << "\\\\";
      break;
    case '\n':
      output << "\\n";
      break;
    case '\r':
      output << "\\r";
      break;
    case '\t':
      output << "\\t";
      break;
    default:
      output << static_cast<char>(byte);
      break;
    }
  }
  return output.str();
}

void printArray(std::ostream &output, std::string_view name, const std::vector<std::string> &values,
                bool &first_field) {
  if (!first_field) {
    output << ',';
  }
  first_field = false;
  output << '\n' << "  \"" << name << "\": [";
  for (std::size_t index = 0; index < values.size(); ++index) {
    if (index != 0) {
      output << ", ";
    }
    output << '"' << jsonEscape(values[index]) << '"';
  }
  output << ']';
}

bool goExtension(std::string_view path) {
  return path.size() >= 3 && path.substr(path.size() - 3) == ".go";
}

int probe(const std::filesystem::path &directory, std::string goos, std::string goarch, bool cgo,
          std::vector<std::string> tags) {
  auto inventory = build::readSourceDirectory(directory);
  if (!inventory) {
    std::cerr << "source inventory failed: " << inventory.error().message << '\n';
    return 1;
  }
  auto result = build::SourceSelection::create(
      {0, package(), context(std::move(goos), std::move(goarch), cgo, std::move(tags)),
       std::move(inventory).value()});
  if (!result) {
    std::cerr << "source selection failed: " << result.error().message << '\n';
    return 1;
  }
  const auto &selection = result.value();
  std::vector<std::string> go_files;
  std::vector<std::string> cgo_files;
  for (const auto &file : selection.normalFiles()) {
    (file.source_class == build::SourceClass::CgoGo ? cgo_files : go_files)
        .push_back(file.relative_path);
  }
  std::vector<std::string> ignored_go;
  for (const auto &file : selection.ignoredFiles()) {
    if (goExtension(file.relative_path) && file.reason != "hidden-or-underscore") {
      ignored_go.push_back(file.relative_path);
    }
  }
  std::vector<std::string> invalid_go;
  for (const auto &file : selection.invalidFiles()) {
    if (goExtension(file.relative_path)) {
      invalid_go.push_back(file.relative_path);
    }
  }
  std::sort(invalid_go.begin(), invalid_go.end());
  invalid_go.erase(std::unique(invalid_go.begin(), invalid_go.end()), invalid_go.end());
  std::vector<std::string> embeds;
  for (const auto &match : selection.embedMatches()) {
    for (const auto &asset : match.assets) {
      embeds.push_back(asset.relative_path);
    }
  }
  std::sort(embeds.begin(), embeds.end());
  embeds.erase(std::unique(embeds.begin(), embeds.end()), embeds.end());
  std::vector<std::string> assembly;
  for (const auto &file : selection.providerInputs()) {
    if (file.source_class == build::SourceClass::Assembly) {
      assembly.push_back(file.relative_path);
    }
  }
  bool first = true;
  std::cout << '{';
  printArray(std::cout, "GoFiles", go_files, first);
  printArray(std::cout, "CgoFiles", cgo_files, first);
  printArray(std::cout, "TestGoFiles", paths(selection.internalTestFiles()), first);
  printArray(std::cout, "XTestGoFiles", paths(selection.externalTestFiles()), first);
  printArray(std::cout, "IgnoredGoFiles", ignored_go, first);
  printArray(std::cout, "InvalidGoFiles", invalid_go, first);
  printArray(std::cout, "EmbedFiles", embeds, first);
  printArray(std::cout, "SFiles", assembly, first);
  std::cout << "\n}\n";
  return selection.invalidFiles().empty() ? 0 : 2;
}

int selfTest() {
  std::vector<build::SourceEntry> entries = {
      {"main.go", build::SourceEntryKind::RegularFile,
       "package sample\nimport _ \"embed\"\n//go:embed assets/*.txt\nvar asset string\n"},
      {"generated.go", build::SourceEntryKind::RegularFile,
       "// Code generated by fixture. DO NOT EDIT.\npackage sample\n"},
      {"pick_linux_amd64.go", build::SourceEntryKind::RegularFile, "package sample\n"},
      {"drop_windows.go", build::SourceEntryKind::RegularFile, "package sample\n"},
      {"tag.go", build::SourceEntryKind::RegularFile,
       "//go:build linux && integration\n// +build linux,integration\n\npackage sample\n"},
      {"cgo.go", build::SourceEntryKind::RegularFile, "package sample\nimport \"C\"\n"},
      {"internal_test.go", build::SourceEntryKind::RegularFile, "package sample\n"},
      {"external_test.go", build::SourceEntryKind::RegularFile, "package sample_test\n"},
      {"asm_linux.s", build::SourceEntryKind::RegularFile, "abc"},
      {"helper.c", build::SourceEntryKind::RegularFile, "int helper(void) { return 1; }\n"},
      {"_hidden.go", build::SourceEntryKind::RegularFile, "package hidden\n"},
      {"notes.txt", build::SourceEntryKind::RegularFile, "notes\n"},
      {"assets", build::SourceEntryKind::Directory},
      {"assets/data.txt", build::SourceEntryKind::RegularFile, "hello\n"},
      {"assets/.secret.txt", build::SourceEntryKind::RegularFile, "secret\n"},
      {"nested/unmatched.dat", build::SourceEntryKind::RegularFile, "unused\n"},
  };
  const auto selection = select(entries);
  expect(selection.valid() && !selection.buildable() && selection.packageName() == "sample",
         "selected package is valid while unavailable provider inputs block a build");
  expect(paths(selection.normalFiles()) ==
             std::vector<std::string>({"generated.go", "main.go", "pick_linux_amd64.go", "tag.go"}),
         "normal source selection honors generated, suffix and build tags");
  expect(paths(selection.internalTestFiles()) == std::vector<std::string>({"internal_test.go"}) &&
             paths(selection.externalTestFiles()) == std::vector<std::string>({"external_test.go"}),
         "internal and external test variants remain separate");
  expect(paths(selection.providerInputs()) ==
                 std::vector<std::string>({"asm_linux.s", "helper.c"}) &&
             selection.providerInputs()[0].unavailable_code == "provider-unavailable/book-12" &&
             selection.providerInputs()[1].unavailable_code == "provider-unavailable/book-11",
         "assembly and cgo-family inputs retain future provider owner");
  expect(selection.providerInputs()[0].content_digest.hexadecimal() ==
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
         "content identity uses SHA-256 rather than mtime or path");
  expect(selection.embedMatches().size() == 1 && paths(selection.embedMatches()[0].assets) ==
                                                     std::vector<std::string>({"assets/data.txt"}),
         "embed expansion is sorted and excludes hidden assets without all prefix");
  std::reverse(entries.begin(), entries.end());
  const auto reversed = select(entries);
  expect(reversed.canonicalDump() == selection.canonicalDump(),
         "randomized directory enumeration produces byte-identical output");

  const auto cgo_selection =
      select({{"cgo.go", build::SourceEntryKind::RegularFile, "package sample\nimport \"C\"\n"}},
             context("linux", "amd64", true, {}));
  expect(cgo_selection.normalFiles().size() == 1 &&
             cgo_selection.normalFiles()[0].source_class == build::SourceClass::CgoGo &&
             cgo_selection.providerInputs().size() == 1 && !cgo_selection.buildable(),
         "cgo input is selected, classified and blocked by its unavailable provider");

  std::string nul_source = "package sample\n";
  nul_source.push_back('\0');
  const auto invalid = select({
      {"main.go", build::SourceEntryKind::RegularFile,
       "package sample\n//go:embed ../escape missing/*.txt\nvar x string\n"},
      {"other.go", build::SourceEntryKind::RegularFile, "package other\n"},
      {"nul.go", build::SourceEntryKind::RegularFile, nul_source},
      {"Bad.go", build::SourceEntryKind::RegularFile, "package sample\n"},
      {"bad.go", build::SourceEntryKind::RegularFile, "package sample\n"},
      {"link.go", build::SourceEntryKind::Symlink, "package sample\n", "../../outside.go"},
      {"mismatch.go", build::SourceEntryKind::RegularFile,
       "//go:build linux\n// +build windows\n\npackage sample\n"},
      {"multiple.go", build::SourceEntryKind::RegularFile,
       "//go:build linux\n//go:build amd64\n\npackage sample\n"},
      {"invalid.go", build::SourceEntryKind::RegularFile,
       "//go:build linux &&\n\npackage sample\n"},
      {"../escape.go", build::SourceEntryKind::RegularFile, "package sample\n"},
  });
  const std::set<std::string> expected_codes = {
      "binary-source",
      "case-collision",
      "symlink-escape",
      "multiple-package",
      "build-constraint-mismatch",
      "multiple-go-build",
      "invalid-go-build-expression",
      "invalid-path",
      "invalid-embed-pattern",
  };
  std::set<std::string> observed_codes;
  for (const auto &item : invalid.invalidFiles()) {
    observed_codes.insert(item.code);
  }
  for (const auto &code : expected_codes) {
    ++invalid_mutations;
    expect(observed_codes.count(code) == 1, "invalid source mutation is classified");
  }
  auto unknown_schema = build::SourceSelection::create({1, package(), context(), {}});
  ++invalid_mutations;
  expect(!unknown_schema &&
             unknown_schema.error().code == build::ContractErrorCode::UnsupportedSchema,
         "unknown source-selection schema fails closed");
  const auto ios =
      select({{"base.go", build::SourceEntryKind::RegularFile, "package sample\n"},
              {"alias_darwin_arm64.go", build::SourceEntryKind::RegularFile, "package sample\n"}},
             context("ios", "arm64", false, {}));
  expect(ios.normalFiles().size() == 2, "GOOS compatibility alias matches Go suffix rules");

  if (invalid_mutations != 10) {
    std::cerr << "FAIL: expected 10 invalid mutations, saw " << invalid_mutations << '\n';
    ++failures;
  }
  if (failures != 0) {
    return 1;
  }
  std::cout << "PASS Book 9 source selection self-test: suffix/tags/tests/embed/providers, "
            << invalid_mutations << " invalid mutations rejected\n";
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--self-test") {
    return selfTest();
  }
  if (argc >= 6 && std::string_view(argv[1]) == "--probe") {
    std::vector<std::string> tags;
    for (int index = 6; index < argc; ++index) {
      tags.emplace_back(argv[index]);
    }
    return probe(argv[2], argv[3], argv[4], std::string_view(argv[5]) == "1", std::move(tags));
  }
  std::cerr << "usage: " << argv[0] << " --self-test | --probe DIR GOOS GOARCH CGO [TAG...]\n";
  return 2;
}

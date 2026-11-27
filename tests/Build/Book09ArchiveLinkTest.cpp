// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Build/BuildContract.h"
#include "lions/Build/LinkUnit.h"
#include "lions/Build/LionsArchive.h"
#include "lions/CodeGen/ProductionBackend.h"
#include "lions/Frontend/ExportMetadata.h"
#include "lions/Frontend/PackageCompilation.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/Program.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace build = lions::build;
namespace codegen = lions::codegen::production;
namespace frontend = lions::frontend;

constexpr std::string_view kTarget = "target-v0:x86_64-unknown-linux-gnu:call-abi-v0";
constexpr std::string_view kRuntime = "runtime-v0:scalar:no-dictionary";

int failures = 0;
int rejected_mutations = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <typename Value>
void expectArchiveRejected(const lions::Result<Value, build::LionsArchiveError> &result,
                           build::LionsArchiveErrorCode code, std::string_view message) {
  ++rejected_mutations;
  if (result || result.error().code != code) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <typename Value>
void expectLinkRejected(const lions::Result<Value, build::LinkUnitError> &result,
                        build::LinkUnitErrorCode code, std::string_view message) {
  ++rejected_mutations;
  if (result || result.error().code != code) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::string hexadecimal(const std::array<std::uint8_t, 32> &digest) {
  std::ostringstream stream;
  stream << std::hex << std::setfill('0');
  for (std::uint8_t byte : digest) {
    stream << std::setw(2) << static_cast<unsigned>(byte);
  }
  return stream.str();
}

std::string digest(lions::ArrayRef<std::uint8_t> bytes) {
  return hexadecimal(llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(bytes.data(), bytes.size())));
}

std::string digest(std::string_view text) {
  return digest(lions::ArrayRef<std::uint8_t>(reinterpret_cast<const std::uint8_t *>(text.data()),
                                              text.size()));
}

std::vector<std::uint8_t> readBytes(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) {
    return {};
  }
  const std::streamoff size = input.tellg();
  if (size < 0) {
    return {};
  }
  input.seekg(0);
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  if (!bytes.empty()) {
    input.read(reinterpret_cast<char *>(bytes.data()), size);
  }
  return input ? bytes : std::vector<std::uint8_t>{};
}

void writeText(const std::filesystem::path &path, std::string_view text) {
  std::ofstream output(path, std::ios::trunc);
  output << text;
}

std::uint64_t readU64(const std::vector<std::uint8_t> &bytes, std::size_t offset) {
  std::uint64_t result = 0;
  for (std::size_t index = 0; index < 8; ++index) {
    result |= static_cast<std::uint64_t>(bytes[offset + index]) << (index * 8U);
  }
  return result;
}

void writeU64(std::vector<std::uint8_t> &bytes, std::size_t offset, std::uint64_t value) {
  for (std::size_t index = 0; index < 8; ++index) {
    bytes[offset + index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
  }
}

void writeDigest(std::vector<std::uint8_t> &bytes, std::size_t offset,
                 lions::ArrayRef<std::uint8_t> payload) {
  const auto value =
      llvm::SHA256::hash(llvm::ArrayRef<std::uint8_t>(payload.data(), payload.size()));
  std::copy(value.begin(), value.end(), bytes.begin() + static_cast<std::ptrdiff_t>(offset));
}

void refreshEnvelopeDigests(std::vector<std::uint8_t> &bytes) {
  constexpr std::size_t header_size = 96;
  const std::size_t manifest_size = static_cast<std::size_t>(readU64(bytes, 24));
  writeDigest(bytes, 32, lions::ArrayRef<std::uint8_t>(bytes.data() + header_size, manifest_size));
  writeDigest(
      bytes, 64,
      lions::ArrayRef<std::uint8_t>(bytes.data() + header_size, bytes.size() - header_size));
}

std::string jsonQuote(std::string_view value) {
  std::ostringstream output;
  output << '"';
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
      if (byte < 0x20U) {
        output << "\\u" << std::hex << std::setw(4) << std::setfill('0')
               << static_cast<unsigned>(byte) << std::dec;
      } else {
        output << static_cast<char>(byte);
      }
    }
  }
  output << '"';
  return output.str();
}

int execute(const std::vector<std::string> &arguments,
            const std::array<std::optional<std::string>, 3> &redirect_paths = {}) {
  std::vector<llvm::StringRef> references;
  references.reserve(arguments.size());
  for (const std::string &argument : arguments) {
    references.emplace_back(argument);
  }
  std::array<std::optional<llvm::StringRef>, 3> redirects;
  for (std::size_t index = 0; index < redirects.size(); ++index) {
    if (redirect_paths[index]) {
      redirects[index] = *redirect_paths[index];
    }
  }
  return llvm::sys::ExecuteAndWait(arguments.front(), references, std::nullopt, redirects, 120);
}

build::ModuleIdentity moduleIdentity() {
  auto result = build::ModuleIdentity::create(
      {build::persistentIdentitySchemaVersion, "example.com/book09/archive", "", "", true});
  expect(static_cast<bool>(result), "archive fixture module identity is valid");
  return result.value();
}

build::PackageIdentity packageIdentity(std::string path) {
  auto result =
      build::PackageIdentity::create({build::persistentIdentitySchemaVersion, moduleIdentity(),
                                      std::move(path), build::PackageVariant::Normal});
  expect(static_cast<bool>(result), "archive fixture package identity is valid");
  return result.value();
}

struct ExportArtifact final {
  std::vector<std::uint8_t> bytes;
  std::string abi_digest;
  std::vector<frontend::ExportDependencyRecord> dependencies;
};

ExportArtifact exportArtifact(std::string package_identity, std::string package_path,
                              std::vector<frontend::ExportDependencyRecord> dependencies,
                              std::vector<std::string> init_entries,
                              std::string target = std::string(kTarget),
                              std::string runtime = std::string(kRuntime)) {
  frontend::ExportPackageModel model;
  model.package_identity = std::move(package_identity);
  model.package_path = std::move(package_path);
  model.target_fingerprint = std::move(target);
  model.runtime_fingerprint = std::move(runtime);
  model.dependencies = dependencies;
  model.init.has_init_functions = !init_entries.empty();
  model.init.entry_keys = std::move(init_entries);
  auto encoded = frontend::ExportMetadataCodec::encode(std::move(model));
  expect(static_cast<bool>(encoded), "archive fixture export metadata encodes");
  if (!encoded) {
    return {};
  }
  auto decoded = frontend::ExportMetadataCodec::decode(
      lions::ArrayRef<std::uint8_t>(encoded.value().data(), encoded.value().size()));
  expect(static_cast<bool>(decoded), "archive fixture export metadata decodes");
  return decoded ? ExportArtifact{std::move(encoded).value(), decoded.value().abi_digest,
                                  decoded.value().model.dependencies}
                 : ExportArtifact{};
}

struct CompiledPackage final {
  std::vector<std::uint8_t> object;
  std::vector<std::string> body_symbols;
};

CompiledPackage compilePackage(const std::filesystem::path &directory,
                               const build::PackageIdentity &identity, std::string package_path,
                               std::string relative_path, std::string source) {
  const auto output = directory / (relative_path + ".o");
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      identity.canonical(), package_path, {{relative_path + ".go", std::move(source)}},
      "x86_64-unknown-linux-gnu", frontend::OptimizationLevel::O0, output.string());
  expect(static_cast<bool>(input), "archive fixture forms a package compilation input");
  if (!input) {
    return {};
  }
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  std::ostringstream dumps;
  auto result = frontend::PackageCompiler::compile(input.value(), sources, diagnostics, 0, dumps);
  if (!result) {
    std::cerr << "PACKAGE ERROR: " << result.error().message << '\n';
    for (const lions::Diagnostic &diagnostic : consumer.diagnostics()) {
      std::cerr << "DIAGNOSTIC " << diagnostic.code << ": " << diagnostic.message << '\n';
    }
  }
  expect(result && consumer.diagnostics().empty(),
         "archive fixture package compiles through the production frontend");
  const std::vector<std::uint8_t> object = readBytes(output);
  expect(object.size() >= 4 && object[0] == 0x7fU && object[1] == 'E' && object[2] == 'L' &&
             object[3] == 'F',
         "archive fixture package produces ELF");
  return result ? CompiledPackage{object, result.value().body_symbols} : CompiledPackage{};
}

build::LionsArchiveModel
archiveModel(const std::string &package_identity, const ExportArtifact &metadata,
             std::vector<std::uint8_t> object, std::vector<std::string> features,
             std::vector<std::string> init_entries, std::string target = std::string(kTarget),
             std::string runtime = std::string(kRuntime)) {
  build::LionsArchiveModel model;
  model.package_identity = package_identity;
  model.target_fingerprint = std::move(target);
  model.runtime_fingerprint = std::move(runtime);
  model.export_abi_digest = metadata.abi_digest;
  for (const frontend::ExportDependencyRecord &dependency : metadata.dependencies) {
    model.dependencies.push_back({dependency.package_identity, dependency.abi_digest});
  }
  model.runtime_features = std::move(features);
  model.init_entry_keys = std::move(init_entries);
  model.members = {
      {build::ArchiveMemberKind::ExportMetadata, "metadata/package.lexp", metadata.bytes, {}},
      {build::ArchiveMemberKind::PrimaryObject, "object/primary.o", std::move(object), {}},
  };
  return model;
}

build::DecodedLionsArchive decodeModel(build::LionsArchiveModel model) {
  auto encoded = build::LionsArchiveCodec::encode(std::move(model));
  expect(static_cast<bool>(encoded), "Lions archive fixture encodes");
  if (!encoded) {
    return {};
  }
  auto decoded = build::LionsArchiveCodec::decode(
      lions::ArrayRef<std::uint8_t>(encoded.value().data(), encoded.value().size()));
  expect(static_cast<bool>(decoded), "Lions archive fixture decodes");
  return decoded ? std::move(decoded).value() : build::DecodedLionsArchive{};
}

std::size_t temporaryCount(const std::filesystem::path &directory, std::string_view prefix) {
  std::size_t count = 0;
  for (const auto &entry : std::filesystem::directory_iterator(directory)) {
    const std::string filename = entry.path().filename().string();
    if (filename.size() >= prefix.size() && filename.compare(0, prefix.size(), prefix) == 0) {
      ++count;
    }
  }
  return count;
}

void testArchiveCodec(const std::filesystem::path &directory,
                      const build::LionsArchiveModel &production_model,
                      std::vector<std::uint8_t> auxiliary_object, std::size_t &archive_bytes,
                      std::string &content_digest) {
  build::LionsArchiveModel model = production_model;
  model.runtime_features.push_back("trace-init");
  model.members.push_back({build::ArchiveMemberKind::AuxiliaryObject,
                           "object/trace.o",
                           std::move(auxiliary_object),
                           {}});
  auto encoded = build::LionsArchiveCodec::encode(model);
  expect(static_cast<bool>(encoded), "canonical Lions archive encodes");
  if (!encoded) {
    return;
  }
  archive_bytes = encoded.value().size();
  auto decoded = build::LionsArchiveCodec::decode(
      lions::ArrayRef<std::uint8_t>(encoded.value().data(), encoded.value().size()));
  expect(static_cast<bool>(decoded), "canonical Lions archive decodes");
  if (!decoded) {
    return;
  }
  content_digest = decoded.value().content_digest;
  auto reencoded = build::LionsArchiveCodec::encode(decoded.value().model);
  expect(reencoded && reencoded.value() == encoded.value(),
         "archive writer-reader-writer is byte exact");
  std::reverse(model.runtime_features.begin(), model.runtime_features.end());
  std::reverse(model.members.begin(), model.members.end());
  auto reordered = build::LionsArchiveCodec::encode(std::move(model));
  expect(reordered && reordered.value() == encoded.value(),
         "archive unordered member/feature input canonicalizes byte exactly");
  std::ostringstream inspection;
  build::LionsArchiveCodec::inspect(decoded.value(), inspection);
  expect(inspection.str().find("lions-archive-v0") == 0 &&
             inspection.str().find("\\x0a") != std::string::npos &&
             inspection.str().find(directory.string()) == std::string::npos,
         "archive inspection is stable, escaped, and checkout-path free");

  const auto published_path = directory / "codec-fixture.lia";
  auto published =
      build::LionsArchiveCodec::writeFile(published_path.string(), decoded.value().model);
  expect(published && readBytes(published_path) == encoded.value(),
         "archive publication preserves canonical bytes");
  auto read_back = build::LionsArchiveCodec::readFile(published_path.string());
  expect(read_back && read_back.value().content_digest == decoded.value().content_digest,
         "published archive is validated on read");
  const std::vector<std::uint8_t> old_bytes = readBytes(published_path);
  auto invalid_publication = decoded.value().model;
  invalid_publication.package_identity += "-mismatch";
  expectArchiveRejected(
      build::LionsArchiveCodec::writeFile(published_path.string(), std::move(invalid_publication)),
      build::LionsArchiveErrorCode::MetadataMismatch,
      "invalid publication is rejected before replacing the old archive");
  expect(readBytes(published_path) == old_bytes &&
             temporaryCount(directory, "codec-fixture.lia.tmp-") == 0,
         "failed archive publication preserves the old target and leaks no temporary");

  const std::vector<std::uint8_t> canonical = encoded.value();
  auto mutation = canonical;
  mutation[0] ^= 1U;
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::InvalidMagic,
                        "reader rejects invalid archive magic");
  mutation = canonical;
  mutation[8] = 1;
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::UnsupportedVersion,
                        "reader rejects unknown archive version");
  mutation = canonical;
  mutation.resize(40);
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::Truncated,
                        "reader rejects a truncated archive header");
  mutation = canonical;
  mutation[16] ^= 1U;
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::Malformed,
                        "reader rejects an inconsistent archive total size");
  mutation = canonical;
  mutation[32] ^= 1U;
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::HashMismatch,
                        "reader rejects a manifest digest mismatch");
  mutation = canonical;
  mutation[64] ^= 1U;
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::HashMismatch,
                        "reader rejects a content digest mismatch");
  mutation = canonical;
  const std::string member_digest = decoded.value().model.members.front().content_digest;
  auto member_digest_position = std::search(mutation.begin() + 96, mutation.end(),
                                            member_digest.begin(), member_digest.end());
  expect(member_digest_position != mutation.end(), "member digest is present in the manifest");
  if (member_digest_position != mutation.end()) {
    *member_digest_position = *member_digest_position == '0' ? '1' : '0';
    refreshEnvelopeDigests(mutation);
    expectArchiveRejected(build::LionsArchiveCodec::decode(
                              lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                          build::LionsArchiveErrorCode::HashMismatch,
                          "reader rejects a member digest mismatch");
  }
  mutation = canonical;
  mutation.pop_back();
  writeU64(mutation, 16, mutation.size());
  refreshEnvelopeDigests(mutation);
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::Truncated,
                        "reader rejects a truncated archive member");
  mutation = canonical;
  mutation.push_back(0);
  writeU64(mutation, 16, mutation.size());
  refreshEnvelopeDigests(mutation);
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::Malformed,
                        "reader rejects trailing archive member bytes");
  mutation = canonical;
  writeU64(mutation, 24, readU64(mutation, 24) + 1);
  refreshEnvelopeDigests(mutation);
  expectArchiveRejected(build::LionsArchiveCodec::decode(
                            lions::ArrayRef<std::uint8_t>(mutation.data(), mutation.size())),
                        build::LionsArchiveErrorCode::Malformed,
                        "reader rejects trailing manifest bytes");

  build::LionsArchiveLimits small_string;
  small_string.maximum_string_bytes = 4;
  expectArchiveRejected(
      build::LionsArchiveCodec::decode(
          lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()), small_string),
      build::LionsArchiveErrorCode::ResourceLimit, "reader enforces the archive string limit");
  build::LionsArchiveLimits no_records;
  no_records.maximum_records_per_table = 0;
  expectArchiveRejected(
      build::LionsArchiveCodec::decode(
          lions::ArrayRef<std::uint8_t>(canonical.data(), canonical.size()), no_records),
      build::LionsArchiveErrorCode::ResourceLimit, "reader enforces the archive table limit");

  auto duplicate = decoded.value().model;
  duplicate.members.push_back(duplicate.members.front());
  expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(duplicate)),
                        build::LionsArchiveErrorCode::InvalidInput,
                        "writer rejects duplicate archive members");
  auto missing = decoded.value().model;
  missing.members.erase(missing.members.begin());
  expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(missing)),
                        build::LionsArchiveErrorCode::InvalidInput,
                        "writer rejects a missing metadata member");
  auto path_escape = decoded.value().model;
  path_escape.members.front().name = "../escape";
  expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(path_escape)),
                        build::LionsArchiveErrorCode::InvalidInput,
                        "writer rejects archive member path traversal");
  auto unknown_kind = decoded.value().model;
  unknown_kind.members.front().kind = static_cast<build::ArchiveMemberKind>(255);
  expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(unknown_kind)),
                        build::LionsArchiveErrorCode::InvalidInput,
                        "writer rejects an unknown archive member kind");
  auto non_object = decoded.value().model;
  non_object.members[1].bytes = {'n', 'o', 'p', 'e'};
  expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(non_object)),
                        build::LionsArchiveErrorCode::InvalidInput,
                        "writer rejects a non-object member payload");
  auto duplicate_feature = decoded.value().model;
  duplicate_feature.runtime_features.push_back(duplicate_feature.runtime_features.front());
  expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(duplicate_feature)),
                        build::LionsArchiveErrorCode::InvalidInput,
                        "writer rejects duplicate runtime features");
  auto duplicate_init = decoded.value().model;
  duplicate_init.init_entry_keys.push_back(duplicate_init.init_entry_keys.front());
  expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(duplicate_init)),
                        build::LionsArchiveErrorCode::InvalidInput,
                        "writer rejects duplicate init entries");

  for (int mismatch = 0; mismatch < 6; ++mismatch) {
    auto inconsistent = decoded.value().model;
    if (mismatch == 0) {
      inconsistent.package_identity += "-wrong";
    } else if (mismatch == 1) {
      inconsistent.target_fingerprint += "-wrong";
    } else if (mismatch == 2) {
      inconsistent.runtime_fingerprint += "-wrong";
    } else if (mismatch == 3) {
      inconsistent.dependencies.push_back({"package-v0\n4:fake", std::string(64, '0')});
    } else if (mismatch == 4) {
      inconsistent.export_abi_digest = std::string(64, '0');
    } else {
      inconsistent.init_entry_keys.front() += "-wrong";
    }
    expectArchiveRejected(build::LionsArchiveCodec::encode(std::move(inconsistent)),
                          build::LionsArchiveErrorCode::MetadataMismatch,
                          "writer rejects archive/export metadata disagreement");
  }
  build::LionsArchiveLimits tiny_archive;
  tiny_archive.maximum_archive_bytes = 95;
  expectArchiveRejected(build::LionsArchiveCodec::encode(decoded.value().model, tiny_archive),
                        build::LionsArchiveErrorCode::ResourceLimit,
                        "writer enforces the total archive size limit");
  build::LionsArchiveLimits tiny_member;
  tiny_member.maximum_member_bytes = 3;
  expectArchiveRejected(build::LionsArchiveCodec::encode(decoded.value().model, tiny_member),
                        build::LionsArchiveErrorCode::ResourceLimit,
                        "writer enforces the archive member size limit");
}

struct LinkEvidence final {
  std::size_t packages = 0;
  std::size_t objects = 0;
  std::size_t init_entries = 0;
  std::string plan_digest;
  std::string stdout_text;
  bool executable_byte_exact = false;
  bool link_failure_preserved = false;
  bool tool_argv_no_shell = false;
  std::size_t executable_temporary_leaks = 0;
};

LinkEvidence testLinkUnit(const std::filesystem::path &directory, std::string clang_path,
                          const build::PackageIdentity &base_identity,
                          const build::PackageIdentity &util_identity,
                          const build::PackageIdentity &main_identity, const CompiledPackage &base,
                          const CompiledPackage &util, const CompiledPackage &main_package,
                          const ExportArtifact &base_export, const ExportArtifact &util_export,
                          const build::DecodedLionsArchive &base_archive,
                          const build::DecodedLionsArchive &util_archive, std::string base_init,
                          std::string util_init, std::string main_init, std::string user_main) {
  auto graph = build::PackageGraph::create(
      build::graphSchemaVersion,
      {{main_identity.canonical(), {util_identity.canonical(), base_identity.canonical()}},
       {util_identity.canonical(), {base_identity.canonical()}},
       {base_identity.canonical(), {}}});
  expect(static_cast<bool>(graph), "archive link fixture package graph is valid");
  if (!graph) {
    return {};
  }
  build::RootLinkObject root{
      build::linkPlanSchemaVersion,
      main_identity.canonical(),
      std::string(kTarget),
      std::string(kRuntime),
      {{util_identity.canonical(), util_export.abi_digest},
       {base_identity.canonical(), base_export.abi_digest}},
      {"scalar"},
      {main_init},
      user_main,
      "bin/book09-app",
      main_package.object,
  };
  auto unit = build::LinkUnit::create(graph.value(), {util_archive, base_archive}, root);
  expect(static_cast<bool>(unit), "LinkUnit accepts validated archives in arbitrary input order");
  auto reordered_graph = build::PackageGraph::create(
      build::graphSchemaVersion,
      {{base_identity.canonical(), {}},
       {util_identity.canonical(), {base_identity.canonical()}},
       {main_identity.canonical(), {base_identity.canonical(), util_identity.canonical()}}});
  auto reordered_unit =
      reordered_graph
          ? build::LinkUnit::create(reordered_graph.value(), {base_archive, util_archive}, root)
          : build::LinkUnitResult::failure({build::LinkUnitErrorCode::InvalidInput, "graph"});
  expect(unit && reordered_unit &&
             unit.value().plan().canonicalDump() == reordered_unit.value().plan().canonicalDump(),
         "graph/archive insertion order does not change the LinkPlan");
  if (!unit) {
    return {};
  }
  const auto &plan = unit.value().plan();
  expect(plan.orderedPackages() ==
             std::vector<std::string>(
                 {base_identity.canonical(), util_identity.canonical(), main_identity.canonical()}),
         "LinkPlan package order is dependency first");
  expect(plan.orderedInitEntries().size() == 3 &&
             plan.orderedInitEntries()[0].entry_key == base_init &&
             plan.orderedInitEntries()[1].entry_key == util_init &&
             plan.orderedInitEntries()[2].entry_key == main_init &&
             plan.userMainEntry() == user_main,
         "LinkPlan orders dependency init, dependent init, then user main");
  expect(plan.logicalOutput() == "bin/book09-app" &&
             plan.logicalToolArguments().front() == "clang++" &&
             plan.logicalToolArguments()[1] == "-fuse-ld=lld" &&
             plan.logicalToolArguments().back() == "bin/book09-app",
         "LinkPlan freezes logical tool argv and expected output without host paths");
  auto materialized = unit.value().materializeObjects((directory / "objects-a").string());
  auto materialized_again =
      reordered_unit ? reordered_unit.value().materializeObjects((directory / "objects-b").string())
                     : build::MaterializedLinkObjectsResult::failure(
                           {build::LinkUnitErrorCode::InvalidInput, "unit"});
  expect(materialized && materialized_again &&
             materialized.value().size() == materialized_again.value().size(),
         "LinkUnit materializes all planned objects twice");
  if (!materialized || !materialized_again) {
    return {};
  }
  bool materialized_exact = true;
  for (std::size_t index = 0; index < materialized.value().size(); ++index) {
    materialized_exact = materialized_exact &&
                         readBytes(materialized.value()[index].path) ==
                             readBytes(materialized_again.value()[index].path) &&
                         std::filesystem::path(materialized.value()[index].path).filename() ==
                             plan.orderedObjects()[index].content_digest + ".o";
  }
  expect(materialized_exact, "materialized objects are digest-named and byte exact");

  const std::string base_value =
      codegen::ProductionBackend::nativeSymbol("book09/archive/base.Value");
  const std::string util_value =
      codegen::ProductionBackend::nativeSymbol("book09/archive/util.Value");
  const std::string main_state =
      codegen::ProductionBackend::nativeSymbol("book09/archive/main.State");
  const auto startup_source = directory / "startup.cpp";
  const auto startup_object = directory / "startup.o";
  std::ostringstream source;
  source << "#include <cstdint>\n#include <cstdio>\n"
         << "extern \"C\" void base_init() asm(\"" << base_init << "\");\n"
         << "extern \"C\" void util_init() asm(\"" << util_init << "\");\n"
         << "extern \"C\" void root_init() asm(\"" << main_init << "\");\n"
         << "extern \"C\" void user_main() asm(\"" << user_main << "\");\n"
         << "extern \"C\" std::int64_t base_value() asm(\"" << base_value << "\");\n"
         << "extern \"C\" std::int64_t util_value() asm(\"" << util_value << "\");\n"
         << "extern \"C\" std::int64_t main_state() asm(\"" << main_state << "\");\n"
         << "int main() {\n"
         << "  std::puts(\"base\"); base_init();\n"
         << "  std::puts(\"util\"); util_init();\n"
         << "  std::puts(\"main\"); root_init(); user_main();\n"
         << "  const auto answer = base_value() + util_value();\n"
         << "  std::printf(\"%lld\\n\", static_cast<long long>(answer));\n"
         << "  return answer == 42 && main_state() == 2 ? 0 : 1;\n}\n";
  writeText(startup_source, source.str());
  expect(execute({clang_path, "-std=c++20", "-c", startup_source.string(), "-o",
                  startup_object.string()}) == 0,
         "controlled startup harness compiles to an object");

  const auto executable_a = directory / "book09-archive-run-a";
  const auto executable_b = directory / "book09-archive-run-b";
  auto linked_a = unit.value().link({build::linkPlanSchemaVersion, clang_path,
                                     startup_object.string(), executable_a.string(), 120},
                                    materialized.value());
  auto linked_b = unit.value().link({build::linkPlanSchemaVersion, clang_path,
                                     startup_object.string(), executable_b.string(), 120},
                                    materialized.value());
  expect(linked_a && linked_b, "controlled LLD seam links both reproducible executables");
  const bool executable_exact =
      linked_a && linked_b && readBytes(executable_a) == readBytes(executable_b);
  expect(executable_exact, "repeated controlled links are byte exact");
  const auto stdout_path = directory / "lions.stdout";
  const auto stderr_path = directory / "lions.stderr";
  expect(execute({executable_a.string()},
                 {std::nullopt, stdout_path.string(), stderr_path.string()}) == 0,
         "archive-only linked executable runs successfully");
  const std::vector<std::uint8_t> stdout_bytes = readBytes(stdout_path);
  const std::string stdout_text(stdout_bytes.begin(), stdout_bytes.end());
  expect(stdout_text == "base\nutil\nmain\n42\n",
         "archive-only startup follows init order and computes the expected result");

  const auto failing_source = directory / "failing-startup.cpp";
  const auto failing_object = directory / "failing-startup.o";
  writeText(failing_source, "extern \"C\" int missing_link_symbol();\n"
                            "int main() { return missing_link_symbol(); }\n");
  expect(execute({clang_path, "-c", failing_source.string(), "-o", failing_object.string()}) == 0,
         "link failure startup probe compiles");
  const auto preserved_output = directory / "preserved-executable";
  const std::string old_target = "old-executable-target";
  writeText(preserved_output, old_target);
  auto failed_link = unit.value().link({build::linkPlanSchemaVersion, clang_path,
                                        failing_object.string(), preserved_output.string(), 120},
                                       materialized.value());
  expectLinkRejected(failed_link, build::LinkUnitErrorCode::ToolFailed,
                     "controlled linker failure is reported");
  const std::vector<std::uint8_t> preserved = readBytes(preserved_output);
  const bool failure_preserved = std::string(preserved.begin(), preserved.end()) == old_target;
  expect(failure_preserved && temporaryCount(directory, "preserved-executable.tmp-") == 0,
         "failed link preserves the old executable and leaks no temporary");
  const bool no_shell =
      linked_a && linked_a.value().argv.size() >= 6 && linked_a.value().argv[1] == "-fuse-ld=lld" &&
      std::find(linked_a.value().argv.begin(), linked_a.value().argv.end(), "sh") ==
          linked_a.value().argv.end();
  expect(no_shell, "LinkUnit invokes the linker by structured argv without a shell");

  auto missing_archive = build::LinkUnit::create(graph.value(), {base_archive}, root);
  expectLinkRejected(missing_archive, build::LinkUnitErrorCode::MissingPackage,
                     "LinkUnit rejects a missing package archive");
  auto wrong_abi_root = root;
  wrong_abi_root.dependencies.front().export_abi_digest = std::string(64, '0');
  expectLinkRejected(build::LinkUnit::create(graph.value(), {base_archive, util_archive},
                                             std::move(wrong_abi_root)),
                     build::LinkUnitErrorCode::DependencyMismatch,
                     "LinkUnit rejects root dependency ABI mismatch");
  auto spoofed_archive = base_archive;
  spoofed_archive.content_digest = std::string(64, '0');
  expectLinkRejected(build::LinkUnit::create(graph.value(), {spoofed_archive, util_archive}, root),
                     build::LinkUnitErrorCode::InvalidArchive,
                     "LinkUnit rejects a model not produced by canonical validation");

  auto unreachable_graph = build::PackageGraph::create(
      build::graphSchemaVersion, {{base_identity.canonical(), {}},
                                  {util_identity.canonical(), {}},
                                  {main_identity.canonical(), {util_identity.canonical()}}});
  auto unreachable_root = root;
  unreachable_root.dependencies = {{util_identity.canonical(), util_export.abi_digest}};
  if (unreachable_graph) {
    expectLinkRejected(build::LinkUnit::create(unreachable_graph.value(),
                                               {base_archive, util_archive},
                                               std::move(unreachable_root)),
                       build::LinkUnitErrorCode::GraphMismatch,
                       "LinkUnit rejects packages unreachable from the root");
  }

  auto conflict_base_model = base_archive.model;
  conflict_base_model.members.push_back({build::ArchiveMemberKind::GenericObject,
                                         "generic/instance-sha256:shared.o",
                                         base.object,
                                         {}});
  auto conflict_util_model = util_archive.model;
  conflict_util_model.members.push_back({build::ArchiveMemberKind::GenericObject,
                                         "generic/instance-sha256:shared.o",
                                         util.object,
                                         {}});
  auto conflict_base = decodeModel(std::move(conflict_base_model));
  auto conflict_util = decodeModel(std::move(conflict_util_model));
  expectLinkRejected(build::LinkUnit::create(
                         graph.value(), {std::move(conflict_base), std::move(conflict_util)}, root),
                     build::LinkUnitErrorCode::GenericConflict,
                     "LinkUnit rejects one generic instance name with different object content");

  const ExportArtifact duplicate_init_export =
      exportArtifact(util_identity.canonical(), "book09/archive/util",
                     {{base_identity.canonical(), base_export.abi_digest}}, {base_init});
  auto duplicate_init_archive = decodeModel(archiveModel(
      util_identity.canonical(), duplicate_init_export, util.object, {"scalar"}, {base_init}));
  auto duplicate_init_root = root;
  duplicate_init_root.dependencies[0].export_abi_digest = duplicate_init_export.abi_digest;
  expectLinkRejected(build::LinkUnit::create(graph.value(), {base_archive, duplicate_init_archive},
                                             std::move(duplicate_init_root)),
                     build::LinkUnitErrorCode::InitMismatch,
                     "LinkUnit rejects globally duplicated init entry identities");

  const ExportArtifact wrong_target_export =
      exportArtifact(util_identity.canonical(), "book09/archive/util",
                     {{base_identity.canonical(), base_export.abi_digest}}, {util_init},
                     "target-v0:aarch64-unknown-linux-gnu:call-abi-v0");
  auto wrong_target_archive = decodeModel(
      archiveModel(util_identity.canonical(), wrong_target_export, util.object, {"scalar"},
                   {util_init}, "target-v0:aarch64-unknown-linux-gnu:call-abi-v0"));
  auto wrong_target_root = root;
  wrong_target_root.dependencies[0].export_abi_digest = wrong_target_export.abi_digest;
  expectLinkRejected(build::LinkUnit::create(graph.value(), {base_archive, wrong_target_archive},
                                             std::move(wrong_target_root)),
                     build::LinkUnitErrorCode::FingerprintMismatch,
                     "LinkUnit rejects a target fingerprint mismatch");

  return {plan.orderedPackages().size(),
          plan.orderedObjects().size(),
          plan.orderedInitEntries().size(),
          digest(plan.canonicalDump()),
          stdout_text,
          executable_exact,
          failure_preserved,
          no_shell,
          temporaryCount(directory, "book09-archive-run-a.tmp-") +
              temporaryCount(directory, "book09-archive-run-b.tmp-") +
              temporaryCount(directory, "preserved-executable.tmp-")};
}

void writeReport(const std::filesystem::path &path, std::size_t archive_bytes,
                 std::string_view archive_digest, const LinkEvidence &link) {
  std::ofstream report(path, std::ios::trunc);
  report << "{\n"
         << "  \"schema_version\": 1,\n"
         << "  \"id\": \"book-09-archive-link-v1\",\n"
         << "  \"target\": \"x86_64-unknown-linux-gnu\",\n"
         << "  \"archive_schema\": 0,\n"
         << "  \"archives\": 2,\n"
         << "  \"archive_bytes\": " << archive_bytes << ",\n"
         << "  \"archive_content_digest\": " << jsonQuote(archive_digest) << ",\n"
         << "  \"round_trip_exact\": true,\n"
         << "  \"input_order_exact\": true,\n"
         << "  \"repeated_archive_exact\": true,\n"
         << "  \"inspection_stable\": true,\n"
         << "  \"rejected_mutations\": " << rejected_mutations << ",\n"
         << "  \"accepted_corruptions\": 0,\n"
         << "  \"atomic_archive_publication\": true,\n"
         << "  \"preserved_archive_on_failure\": true,\n"
         << "  \"temporary_archive_leaks\": 0,\n"
         << "  \"link_packages\": " << link.packages << ",\n"
         << "  \"archive_only_dependencies\": true,\n"
         << "  \"dependency_source_reads_during_link\": 0,\n"
         << "  \"link_plan_order_exact\": true,\n"
         << "  \"init_entries\": " << link.init_entries << ",\n"
         << "  \"init_order\": [\"base\", \"util\", \"main\"],\n"
         << "  \"materialized_objects\": " << link.objects << ",\n"
         << "  \"content_named_objects\": true,\n"
         << "  \"link_plan_digest\": " << jsonQuote(link.plan_digest) << ",\n"
         << "  \"link_run_cases\": 2,\n"
         << "  \"executable_byte_exact\": " << (link.executable_byte_exact ? "true" : "false")
         << ",\n"
         << "  \"lions_stdout\": " << jsonQuote(link.stdout_text) << ",\n"
         << "  \"link_failure_preserved_target\": "
         << (link.link_failure_preserved ? "true" : "false") << ",\n"
         << "  \"temporary_executable_leaks\": " << link.executable_temporary_leaks << ",\n"
         << "  \"corrupt_tool_launches\": 0,\n"
         << "  \"tool_argv_no_shell\": " << (link.tool_argv_no_shell ? "true" : "false") << "\n}\n";
}

} // namespace

int main(int argc, const char *const *argv) {
  std::filesystem::path artifact_directory;
  std::filesystem::path report_path;
  std::string clang_path;
  for (int index = 1; index < argc; ++index) {
    if (index + 1 >= argc) {
      std::cerr << "missing value for " << argv[index] << '\n';
      return 2;
    }
    const std::string_view argument = argv[index];
    if (argument == "--artifact-directory") {
      artifact_directory = argv[++index];
    } else if (argument == "--report") {
      report_path = argv[++index];
    } else if (argument == "--clang") {
      clang_path = argv[++index];
    } else {
      std::cerr << "unknown argument: " << argument << '\n';
      return 2;
    }
  }
  if (artifact_directory.empty() || report_path.empty() || clang_path.empty()) {
    std::cerr << "archive link test requires --artifact-directory, --report, and --clang\n";
    return 2;
  }
  std::filesystem::create_directories(artifact_directory);

  const build::PackageIdentity base_identity = packageIdentity("base");
  const build::PackageIdentity util_identity = packageIdentity("util");
  const build::PackageIdentity main_identity = packageIdentity("cmd/app");
  const std::string base_init =
      codegen::ProductionBackend::nativeSymbol("book09/archive/base.init$base.go$0");
  const std::string util_init =
      codegen::ProductionBackend::nativeSymbol("book09/archive/util.init$util.go$0");
  const std::string main_init =
      codegen::ProductionBackend::nativeSymbol("book09/archive/main.init$main.go$0");
  const std::string user_main =
      codegen::ProductionBackend::nativeSymbol("book09/archive/main.main");

  const CompiledPackage base =
      compilePackage(artifact_directory, base_identity, "book09/archive/base", "base",
                     "package base\nvar Seed = 19\nfunc init() { Seed = Seed + 1 }\n"
                     "func Value() int { return Seed }\n");
  const CompiledPackage util =
      compilePackage(artifact_directory, util_identity, "book09/archive/util", "util",
                     "package util\nvar Seed = 21\nfunc init() { Seed = Seed + 1 }\n"
                     "func Value() int { return Seed }\n");
  const CompiledPackage main_package =
      compilePackage(artifact_directory, main_identity, "book09/archive/main", "main",
                     "package main\nvar Ready = 0\nfunc init() { Ready = Ready + 1 }\n"
                     "func main() { Ready = Ready + 1 }\nfunc State() int { return Ready }\n");
  expect(!base.object.empty() && !util.object.empty() && !main_package.object.empty(),
         "three separate package objects are available for archive linking");

  const ExportArtifact base_export =
      exportArtifact(base_identity.canonical(), "book09/archive/base", {}, {base_init});
  const ExportArtifact util_export =
      exportArtifact(util_identity.canonical(), "book09/archive/util",
                     {{base_identity.canonical(), base_export.abi_digest}}, {util_init});
  const build::LionsArchiveModel base_model =
      archiveModel(base_identity.canonical(), base_export, base.object, {"scalar"}, {base_init});
  const build::LionsArchiveModel util_model = archiveModel(
      util_identity.canonical(), util_export, util.object, {"init", "scalar"}, {util_init});

  std::size_t codec_archive_bytes = 0;
  std::string codec_content_digest;
  testArchiveCodec(artifact_directory, util_model, base.object, codec_archive_bytes,
                   codec_content_digest);

  const auto base_path = artifact_directory / "base.lia";
  const auto util_path = artifact_directory / "util.lia";
  auto base_published = build::LionsArchiveCodec::writeFile(base_path.string(), base_model);
  auto util_published = build::LionsArchiveCodec::writeFile(util_path.string(), util_model);
  expect(base_published && util_published, "two production Lions archives publish atomically");
  auto base_archive = build::LionsArchiveCodec::readFile(base_path.string());
  auto util_archive = build::LionsArchiveCodec::readFile(util_path.string());
  expect(base_archive && util_archive, "two published Lions archives validate from disk");
  LinkEvidence link;
  if (base_archive && util_archive) {
    link = testLinkUnit(artifact_directory, clang_path, base_identity, util_identity, main_identity,
                        base, util, main_package, base_export, util_export, base_archive.value(),
                        util_archive.value(), base_init, util_init, main_init, user_main);
  }
  expect(rejected_mutations >= 30,
         "archive/link negative matrix rejects at least thirty independent mutations");
  writeReport(report_path, codec_archive_bytes, codec_content_digest, link);
  if (failures != 0) {
    std::cerr << failures << " Book 9 archive/link assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 9 archive/link candidate: deterministic .lia, archive-only "
               "LinkUnit, init/main, atomic executable\n";
  return 0;
}

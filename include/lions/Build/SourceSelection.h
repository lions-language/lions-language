// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BUILD_SOURCESELECTION_H
#define LIONS_BUILD_SOURCESELECTION_H

#include "lions/Build/BuildContract.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace lions::build {

enum class SourceEntryKind : std::uint8_t {
  RegularFile,
  Directory,
  Symlink,
};

struct SourceEntry final {
  SourceEntry(std::string relative_path, SourceEntryKind kind = SourceEntryKind::RegularFile,
              std::string contents = {}, std::string symlink_target = {}, bool generated = false)
      : relative_path(std::move(relative_path)), kind(kind), contents(std::move(contents)),
        symlink_target(std::move(symlink_target)), generated(generated) {}

  std::string relative_path;
  SourceEntryKind kind = SourceEntryKind::RegularFile;
  std::string contents;
  std::string symlink_target;
  bool generated = false;
};

enum class SourceClass : std::uint8_t {
  Go,
  GeneratedGo,
  CgoGo,
  Assembly,
  C,
  CXX,
  ObjectiveC,
  Fortran,
  Header,
  Syso,
  EmbedAsset,
};

enum class ProviderOwner : std::uint8_t {
  Native,
  Book10Stdlib,
  Book11Cgo,
  Book12Assembly,
};

[[nodiscard]] std::string_view sourceClassName(SourceClass value) noexcept;
[[nodiscard]] std::string_view providerOwnerName(ProviderOwner value) noexcept;

struct SelectedSource final {
  std::string relative_path;
  SourceClass source_class = SourceClass::Go;
  Digest256 content_digest;
};

struct ProviderInput final {
  std::string relative_path;
  SourceClass source_class = SourceClass::Assembly;
  ProviderOwner owner = ProviderOwner::Book12Assembly;
  std::string unavailable_code;
  Digest256 content_digest;
};

struct IgnoredSource final {
  std::string relative_path;
  std::string reason;
};

struct InvalidSource final {
  std::string relative_path;
  std::string code;
  std::string message;
};

struct EmbedMatch final {
  std::string source_file;
  std::string pattern;
  std::vector<SelectedSource> assets;
};

struct SourceSelectionInput final {
  std::uint32_t schema_version = persistentIdentitySchemaVersion;
  PackageIdentity package;
  BuildContext context;
  std::vector<SourceEntry> entries;
};

class SourceSelection final {
public:
  [[nodiscard]] static Result<SourceSelection, ContractError> create(SourceSelectionInput input);

  [[nodiscard]] const PackageIdentity &package() const noexcept { return package_; }
  [[nodiscard]] const std::string &packageName() const noexcept { return package_name_; }
  [[nodiscard]] const std::vector<SelectedSource> &normalFiles() const noexcept {
    return normal_files_;
  }
  [[nodiscard]] const std::vector<SelectedSource> &internalTestFiles() const noexcept {
    return internal_test_files_;
  }
  [[nodiscard]] const std::vector<SelectedSource> &externalTestFiles() const noexcept {
    return external_test_files_;
  }
  [[nodiscard]] const std::vector<ProviderInput> &providerInputs() const noexcept {
    return provider_inputs_;
  }
  [[nodiscard]] const std::vector<IgnoredSource> &ignoredFiles() const noexcept {
    return ignored_files_;
  }
  [[nodiscard]] const std::vector<InvalidSource> &invalidFiles() const noexcept {
    return invalid_files_;
  }
  [[nodiscard]] const std::vector<EmbedMatch> &embedMatches() const noexcept {
    return embed_matches_;
  }
  [[nodiscard]] bool valid() const noexcept {
    return !normal_files_.empty() && invalid_files_.empty();
  }
  [[nodiscard]] bool providersAvailable() const noexcept;
  [[nodiscard]] bool buildable() const noexcept { return valid() && providersAvailable(); }
  [[nodiscard]] std::string canonicalDump() const;

private:
  SourceSelection(PackageIdentity package, std::string package_name,
                  std::vector<SelectedSource> normal_files,
                  std::vector<SelectedSource> internal_test_files,
                  std::vector<SelectedSource> external_test_files,
                  std::vector<ProviderInput> provider_inputs,
                  std::vector<IgnoredSource> ignored_files,
                  std::vector<InvalidSource> invalid_files, std::vector<EmbedMatch> embed_matches)
      : package_(std::move(package)), package_name_(std::move(package_name)),
        normal_files_(std::move(normal_files)),
        internal_test_files_(std::move(internal_test_files)),
        external_test_files_(std::move(external_test_files)),
        provider_inputs_(std::move(provider_inputs)), ignored_files_(std::move(ignored_files)),
        invalid_files_(std::move(invalid_files)), embed_matches_(std::move(embed_matches)) {}

  PackageIdentity package_;
  std::string package_name_;
  std::vector<SelectedSource> normal_files_;
  std::vector<SelectedSource> internal_test_files_;
  std::vector<SelectedSource> external_test_files_;
  std::vector<ProviderInput> provider_inputs_;
  std::vector<IgnoredSource> ignored_files_;
  std::vector<InvalidSource> invalid_files_;
  std::vector<EmbedMatch> embed_matches_;
};

[[nodiscard]] Result<std::vector<SourceEntry>, ContractError>
readSourceDirectory(const std::filesystem::path &directory);

} // namespace lions::build

#endif

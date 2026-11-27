// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/CommandWorkflow.h"

#include "lions/Build/ActionIdentity.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace lions::build {
namespace {

CommandWorkflowError workflowError(CommandWorkflowErrorCode code, std::string stable_code,
                                   std::string message) {
  return CommandWorkflowError{code, std::move(stable_code), std::move(message)};
}

template <typename Value>
Result<Value, CommandWorkflowError> failure(CommandWorkflowErrorCode code,
                                            std::string stable_code, std::string message) {
  return Result<Value, CommandWorkflowError>::failure(
      workflowError(code, std::move(stable_code), std::move(message)));
}

bool startsWith(std::string_view value, std::string_view prefix) {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

bool validToken(std::string_view value) {
  return !value.empty() && value.size() <= 1024U * 1024U &&
         value.find('\0') == std::string_view::npos &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return byte >= 0x20U && byte != 0x7fU;
         });
}

std::optional<std::string> readText(const std::filesystem::path &path,
                                    std::size_t maximum = 16U * 1024U * 1024U) {
  std::error_code error;
  const std::uintmax_t size = std::filesystem::file_size(path, error);
  if (error || size > maximum) {
    return std::nullopt;
  }
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  std::string result(static_cast<std::size_t>(size), '\0');
  if (!result.empty()) {
    input.read(&result[0], static_cast<std::streamsize>(result.size()));
  }
  if (!input || input.peek() != std::ifstream::traits_type::eof()) {
    return std::nullopt;
  }
  return result;
}

std::string rawDigest(std::string_view value) {
  return contentIdentity(ArrayRef<std::uint8_t>(
                             reinterpret_cast<const std::uint8_t *>(value.data()), value.size()))
      .hexadecimal();
}

Result<ManifestModel, CommandWorkflowError>
parseManifestFile(const std::filesystem::path &path, ManifestFormat format) {
  auto text = readText(path);
  if (!text) {
    return failure<ManifestModel>(CommandWorkflowErrorCode::MissingManifest,
                                  "LION-WORKFLOW-MANIFEST-READ",
                                  "cannot read package module manifest");
  }
  const auto parsed = ManifestParser::parse(
      format, path.filename().generic_string(),
      ArrayRef<std::uint8_t>(reinterpret_cast<const std::uint8_t *>(text->data()), text->size()));
  if (!parsed) {
    return failure<ManifestModel>(CommandWorkflowErrorCode::InvalidManifest,
                                  "LION-WORKFLOW-MANIFEST-INVALID", parsed.error().message);
  }
  return Result<ManifestModel, CommandWorkflowError>::success(parsed.value());
}

struct LocatedManifest final {
  std::filesystem::path root;
  std::filesystem::path path;
  ManifestFormat format = ManifestFormat::GoModule;
};

std::optional<LocatedManifest> locateManifest(std::filesystem::path directory) {
  std::error_code error;
  directory = std::filesystem::weakly_canonical(directory, error);
  if (error || !std::filesystem::is_directory(directory, error) || error) {
    return std::nullopt;
  }
  for (;;) {
    const auto lions = directory / "lion.mod";
    const auto go = directory / "go.mod";
    if (std::filesystem::is_regular_file(lions, error) && !error) {
      return LocatedManifest{directory, lions, ManifestFormat::LionsModule};
    }
    error.clear();
    if (std::filesystem::is_regular_file(go, error) && !error) {
      return LocatedManifest{directory, go, ManifestFormat::GoModule};
    }
    error.clear();
    const auto parent = directory.parent_path();
    if (parent.empty() || parent == directory) {
      break;
    }
    directory = parent;
  }
  return std::nullopt;
}

std::string relativePackagePath(const std::filesystem::path &root,
                                const std::filesystem::path &package) {
  const std::string relative = package.lexically_relative(root).generic_string();
  return relative.empty() ? "." : relative;
}

std::vector<frontend::PackageSource>
selectedSources(const SourceSelection &selection, PackageVariant variant,
                const std::vector<SourceEntry> &entries) {
  std::set<std::string, std::less<>> selected;
  const auto add = [&](const std::vector<SelectedSource> &files) {
    for (const auto &file : files) {
      selected.insert(file.relative_path);
    }
  };
  switch (variant) {
  case PackageVariant::Normal:
  case PackageVariant::Tool:
    add(selection.normalFiles());
    break;
  case PackageVariant::InternalTest:
    add(selection.normalFiles());
    add(selection.internalTestFiles());
    break;
  case PackageVariant::ExternalTest:
    add(selection.externalTestFiles());
    break;
  case PackageVariant::TestMain:
    break;
  }
  std::vector<frontend::PackageSource> result;
  for (const auto &entry : entries) {
    if (selected.find(entry.relative_path) != selected.end()) {
      result.push_back({entry.relative_path, entry.contents});
    }
  }
  return result;
}

std::optional<std::vector<std::string>> tokenizeDirective(std::string_view input) {
  std::vector<std::string> result;
  std::size_t cursor = 0;
  while (cursor < input.size()) {
    while (cursor < input.size() &&
           std::isspace(static_cast<unsigned char>(input[cursor])) != 0) {
      ++cursor;
    }
    if (cursor == input.size()) {
      break;
    }
    std::string token;
    char quote = 0;
    while (cursor < input.size()) {
      const char byte = input[cursor++];
      if (quote != 0) {
        if (byte == quote) {
          quote = 0;
        } else if (byte == '\\' && quote == '"' && cursor < input.size()) {
          token.push_back(input[cursor++]);
        } else {
          token.push_back(byte);
        }
      } else if (byte == '\'' || byte == '"') {
        quote = byte;
      } else if (byte == '\\') {
        if (cursor == input.size()) {
          return std::nullopt;
        }
        token.push_back(input[cursor++]);
      } else if (std::isspace(static_cast<unsigned char>(byte)) != 0) {
        break;
      } else {
        token.push_back(byte);
      }
    }
    if (quote != 0 || token.empty() || !validToken(token)) {
      return std::nullopt;
    }
    result.push_back(std::move(token));
  }
  return result.empty() ? std::nullopt : std::optional<std::vector<std::string>>(std::move(result));
}

bool validEnvironmentName(std::string_view name) {
  return !name.empty() &&
         std::all_of(name.begin(), name.end(), [](unsigned char byte) {
           return std::isalnum(byte) != 0 || byte == '_';
         });
}

std::mutex controlled_tool_signal_mutex;
volatile std::sig_atomic_t controlled_tool_child = -1;
volatile std::sig_atomic_t controlled_tool_signal = 0;

extern "C" void forwardControlledToolSignal(int signal) {
  controlled_tool_signal = signal;
  const auto child = static_cast<pid_t>(controlled_tool_child);
  if (child > 0) {
    static_cast<void>(::kill(-child, signal));
  }
}

std::optional<std::filesystem::path> makeTemporary(std::string_view prefix) {
  std::string pattern = std::filesystem::temp_directory_path().generic_string() + "/" +
                        std::string(prefix) + "-XXXXXX";
  std::vector<char> buffer(pattern.begin(), pattern.end());
  buffer.push_back('\0');
  const int descriptor = ::mkstemp(buffer.data());
  if (descriptor < 0) {
    return std::nullopt;
  }
  if (::close(descriptor) != 0) {
    std::filesystem::remove(buffer.data());
    return std::nullopt;
  }
  return std::filesystem::path(buffer.data());
}

bool fsyncFile(const std::filesystem::path &path) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) {
    return false;
  }
  const bool result = ::fsync(descriptor) == 0 && ::close(descriptor) == 0;
  return result;
}

bool fsyncDirectory(const std::filesystem::path &path) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (descriptor < 0) {
    return false;
  }
  return ::fsync(descriptor) == 0 && ::close(descriptor) == 0;
}

} // namespace

std::string_view commandWorkflowErrorCodeName(CommandWorkflowErrorCode code) noexcept {
  switch (code) {
  case CommandWorkflowErrorCode::UnsupportedSchema: return "unsupported-schema";
  case CommandWorkflowErrorCode::InvalidInput: return "invalid-input";
  case CommandWorkflowErrorCode::MissingManifest: return "missing-manifest";
  case CommandWorkflowErrorCode::InvalidManifest: return "invalid-manifest";
  case CommandWorkflowErrorCode::PackageNotFound: return "package-not-found";
  case CommandWorkflowErrorCode::SourceSelectionFailed: return "source-selection-failed";
  case CommandWorkflowErrorCode::ProviderUnavailable: return "provider-unavailable";
  case CommandWorkflowErrorCode::InvalidDirective: return "invalid-directive";
  case CommandWorkflowErrorCode::MutationConflict: return "mutation-conflict";
  case CommandWorkflowErrorCode::PublicationFailed: return "publication-failed";
  case CommandWorkflowErrorCode::ToolFailed: return "tool-failed";
  case CommandWorkflowErrorCode::ToolTimeout: return "tool-timeout";
  }
  return "unknown";
}

Result<PackageCommandPlan, CommandWorkflowError>
PackageCommandPlan::load(PackageCommandInput input) {
  if (input.schema_version != commandWorkflowSchemaVersion) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::UnsupportedSchema,
                                       "LION-WORKFLOW-SCHEMA",
                                       "unsupported package workflow schema");
  }
  std::error_code error;
  const auto package_directory = std::filesystem::weakly_canonical(input.directory, error);
  auto located = error ? std::nullopt : locateManifest(package_directory);
  if (!located) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::MissingManifest,
                                       "LION-WORKFLOW-MANIFEST-MISSING",
                                       "no lion.mod or go.mod found for package");
  }
  const std::string relative = relativePackagePath(located->root, package_directory);
  if (relative == ".." || startsWith(relative, "../")) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::InvalidInput,
                                       "LION-WORKFLOW-PACKAGE-ESCAPE",
                                       "package directory escapes module root");
  }
  auto manifest = parseManifestFile(located->path, located->format);
  if (!manifest) {
    return Result<PackageCommandPlan, CommandWorkflowError>::failure(
        std::move(manifest).error());
  }
  auto module = ModuleIdentity::create(
      {persistentIdentitySchemaVersion, manifest.value().module_path, {}, {}, true});
  if (!module) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::InvalidManifest,
                                       "LION-WORKFLOW-MODULE-IDENTITY",
                                       module.error().message);
  }
  auto identity = PackageIdentity::create(
      {persistentIdentitySchemaVersion, module.value(), relative, input.variant});
  if (!identity) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::InvalidInput,
                                       "LION-WORKFLOW-PACKAGE-IDENTITY",
                                       identity.error().message);
  }
  auto entries = readSourceDirectory(package_directory);
  if (!entries) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::PackageNotFound,
                                       "LION-WORKFLOW-SOURCE-DIRECTORY",
                                       entries.error().message);
  }
  auto selection = SourceSelection::create(
      {persistentIdentitySchemaVersion, identity.value(), input.context, entries.value()});
  if (!selection || !selection.value().valid()) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::SourceSelectionFailed,
                                       "LION-WORKFLOW-SOURCE-SELECTION",
                                       selection ? "package has no valid selected Go sources"
                                                 : selection.error().message);
  }
  if (!selection.value().providersAvailable()) {
    const std::string unavailable = selection.value().providerInputs().empty()
                                        ? "provider-unavailable"
                                        : selection.value().providerInputs().front().unavailable_code;
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::ProviderUnavailable,
                                       unavailable,
                                       "package requires a provider owned by a later book");
  }
  auto sources = selectedSources(selection.value(), input.variant, entries.value());
  if (sources.empty() && input.variant != PackageVariant::TestMain) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::PackageNotFound,
                                       "LION-WORKFLOW-VARIANT-EMPTY",
                                       "selected package variant has no source files");
  }
  const std::string import_path = relative == "." ? manifest.value().module_path
                                                   : manifest.value().module_path + "/" + relative;
  std::string canonical = "package-command-plan-v0\n";
  canonical += "manifest=" + manifest.value().content_digest + "\n";
  canonical += "identity=" + identity.value().canonical() + "\n";
  canonical += "context=" + input.context.canonical() + "\n";
  canonical += selection.value().canonicalDump();
  const std::string canonical_digest = rawDigest(canonical);
  return Result<PackageCommandPlan, CommandWorkflowError>::success(PackageCommandPlan(
      located->root, package_directory, std::move(manifest).value(), std::move(identity).value(),
      std::move(input.context), std::move(selection).value(), std::move(entries).value(),
      std::move(sources), import_path, relative, std::move(canonical), canonical_digest));
}

Result<PackageCommandPlan, CommandWorkflowError>
PackageCommandPlan::loadStandardLibrary(StandardLibraryPackageCommandInput input) {
  if (input.schema_version != commandWorkflowSchemaVersion) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::UnsupportedSchema,
                                       "LION-STDLIB-WORKFLOW-SCHEMA",
                                       "unsupported stdlib package workflow schema");
  }
  if (!Digest256::create(input.sdk_manifest_digest) || input.variant != PackageVariant::Normal ||
      input.import_path.empty() || input.import_path.front() == '/' ||
      input.import_path.back() == '/' || input.import_path.find("..") != std::string::npos ||
      input.import_path.find('\\') != std::string::npos) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::InvalidInput,
                                       "LION-STDLIB-WORKFLOW-INPUT",
                                       "stdlib package input has an invalid path, digest, or variant");
  }
  std::error_code error;
  const auto source_root = std::filesystem::weakly_canonical(input.source_root, error);
  const auto package_directory =
      error ? std::filesystem::path{}
            : std::filesystem::weakly_canonical(source_root / input.import_path, error);
  if (error || !std::filesystem::is_directory(source_root, error) || error ||
      !std::filesystem::is_directory(package_directory, error) || error ||
      (package_directory != source_root &&
       !startsWith(package_directory.generic_string(), source_root.generic_string() + "/"))) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::PackageNotFound,
                                       "LION-STDLIB-WORKFLOW-DIRECTORY",
                                       "stdlib package directory is missing or escapes the SDK source root");
  }
  auto module = ModuleIdentity::create(
      {persistentIdentitySchemaVersion, "stdlib", {}, {}, true});
  auto identity = module ? PackageIdentity::create(
                               {persistentIdentitySchemaVersion, module.value(),
                                input.import_path, input.variant})
                         : Result<PackageIdentity, ContractError>::failure(module.error());
  if (!identity) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::InvalidInput,
                                       "LION-STDLIB-WORKFLOW-IDENTITY",
                                       identity.error().message);
  }
  auto entries = readSourceDirectory(package_directory);
  if (!entries) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::PackageNotFound,
                                       "LION-STDLIB-WORKFLOW-SOURCE-DIRECTORY",
                                       entries.error().message);
  }
  auto selection = SourceSelection::create(
      {persistentIdentitySchemaVersion, identity.value(), input.context, entries.value()});
  if (!selection || !selection.value().valid()) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::SourceSelectionFailed,
                                       "LION-STDLIB-WORKFLOW-SOURCE-SELECTION",
                                       selection ? "stdlib package has no selected Go source"
                                                 : selection.error().message);
  }
  if (!selection.value().providersAvailable() && !input.allow_deferred_providers_for_probe) {
    const std::string unavailable = selection.value().providerInputs().empty()
                                        ? "provider-unavailable"
                                        : selection.value().providerInputs().front().unavailable_code;
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::ProviderUnavailable,
                                       unavailable,
                                       "stdlib package requires a provider owned by a later book");
  }
  auto sources = selectedSources(selection.value(), input.variant, entries.value());
  if (sources.empty()) {
    return failure<PackageCommandPlan>(CommandWorkflowErrorCode::PackageNotFound,
                                       "LION-STDLIB-WORKFLOW-VARIANT-EMPTY",
                                       "stdlib package has no normal source files");
  }
  ManifestModel manifest;
  manifest.format = ManifestFormat::LionsModule;
  manifest.logical_name = "lions-stdlib-sdk-v0";
  manifest.module_path = "stdlib";
  manifest.language_version = "0.1.0";
  manifest.go_version = "1.24";
  manifest.content_digest = input.sdk_manifest_digest;
  manifest.canonical = "lions-stdlib-sdk-v0\ninventory=" + input.sdk_manifest_digest + "\n";
  std::string canonical = "stdlib-package-command-plan-v0\n";
  canonical += "manifest=" + input.sdk_manifest_digest + "\n";
  canonical += "identity=" + identity.value().canonical() + "\n";
  canonical += "import=" + input.import_path + "\n";
  canonical += "context=" + input.context.canonical() + "\n";
  canonical += std::string("deferred-provider-probe=") +
               (input.allow_deferred_providers_for_probe ? "true\n" : "false\n");
  canonical += selection.value().canonicalDump();
  const std::string canonical_digest = rawDigest(canonical);
  return Result<PackageCommandPlan, CommandWorkflowError>::success(PackageCommandPlan(
      source_root, package_directory, std::move(manifest), std::move(identity).value(),
      std::move(input.context), std::move(selection).value(), std::move(entries).value(),
      std::move(sources), std::move(input.import_path),
      package_directory.lexically_relative(source_root).generic_string(),
      std::move(canonical), canonical_digest, true,
      input.allow_deferred_providers_for_probe));
}

Result<frontend::PackageCompilationInput, CommandWorkflowError>
PackageCommandPlan::compilationInput(frontend::PackageInputMode mode,
                                     frontend::OptimizationLevel optimization,
                                     std::string output_path) const {
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, mode, identity_.canonical(), import_path_,
      sources_, context_.targetTriple(), optimization, std::move(output_path), standard_library_);
  if (!input) {
    return failure<frontend::PackageCompilationInput>(CommandWorkflowErrorCode::InvalidInput,
                                                       "LION-WORKFLOW-COMPILATION-INPUT",
                                                       input.error().message);
  }
  return Result<frontend::PackageCompilationInput, CommandWorkflowError>::success(
      std::move(input).value());
}

Result<std::vector<std::filesystem::path>, CommandWorkflowError>
discoverPackageDirectories(const std::filesystem::path &working_directory,
                           std::string_view pattern) {
  std::error_code error;
  const auto root = std::filesystem::weakly_canonical(working_directory, error);
  if (error || !std::filesystem::is_directory(root, error) || error || pattern.empty()) {
    return failure<std::vector<std::filesystem::path>>(
        CommandWorkflowErrorCode::InvalidInput, "LION-WORKFLOW-PATTERN",
        "working directory or package pattern is invalid");
  }
  if (pattern == ".") {
    return Result<std::vector<std::filesystem::path>, CommandWorkflowError>::success({root});
  }
  if (startsWith(pattern, "./") && pattern != "./...") {
    const auto candidate = std::filesystem::weakly_canonical(root / pattern.substr(2), error);
    if (error || !std::filesystem::is_directory(candidate, error) || error ||
        (candidate != root && !startsWith(candidate.generic_string(), root.generic_string() + "/"))) {
      return failure<std::vector<std::filesystem::path>>(
          CommandWorkflowErrorCode::PackageNotFound, "LION-WORKFLOW-PATTERN-NOT-FOUND",
          "package pattern does not name a directory below the module root");
    }
    return Result<std::vector<std::filesystem::path>, CommandWorkflowError>::success({candidate});
  }
  if (pattern != "./...") {
    return failure<std::vector<std::filesystem::path>>(
        CommandWorkflowErrorCode::InvalidInput, "LION-WORKFLOW-PATTERN-UNSUPPORTED",
        "Book 09 supports '.', './path', and './...' package patterns");
  }
  std::set<std::filesystem::path> packages;
  for (std::filesystem::recursive_directory_iterator iterator(
           root, std::filesystem::directory_options::skip_permission_denied, error),
       end;
       !error && iterator != end; iterator.increment(error)) {
    const auto relative = iterator->path().lexically_relative(root);
    if (iterator->is_directory(error)) {
      const std::string name = iterator->path().filename().string();
      if (name == "vendor" || name == "testdata" || (!name.empty() && name.front() == '.')) {
        iterator.disable_recursion_pending();
      }
      continue;
    }
    if (!error && iterator->is_regular_file(error) &&
        iterator->path().extension() == ".go" && !relative.empty()) {
      packages.insert(iterator->path().parent_path());
    }
  }
  if (error || packages.empty()) {
    return failure<std::vector<std::filesystem::path>>(
        error ? CommandWorkflowErrorCode::InvalidInput
              : CommandWorkflowErrorCode::PackageNotFound,
        "LION-WORKFLOW-PATTERN-ENUMERATE",
        error ? "cannot enumerate recursive package pattern" : "package pattern matched nothing");
  }
  return Result<std::vector<std::filesystem::path>, CommandWorkflowError>::success(
      std::vector<std::filesystem::path>(packages.begin(), packages.end()));
}

Result<TestCommandPlan, CommandWorkflowError>
TestCommandPlan::create(const PackageCommandPlan &package) {
  if (package.identity().variant() != PackageVariant::Normal) {
    return failure<TestCommandPlan>(CommandWorkflowErrorCode::InvalidInput,
                                    "LION-WORKFLOW-TEST-ROOT",
                                    "test planning requires a normal package root");
  }
  TestCommandPlan result;
  result.provider_contract_ = "book10-testing-provider-v0";
  const std::string normal = package.identity().canonical();
  result.actions_.push_back(
      {PackageVariant::Normal, normal, {}, package.selection().normalFiles().size()});
  std::vector<std::string> test_dependencies{normal};
  if (!package.selection().internalTestFiles().empty()) {
    auto identity = PackageIdentity::create({persistentIdentitySchemaVersion,
                                             package.identity().module(),
                                             package.moduleRelativePath(),
                                             PackageVariant::InternalTest});
    result.actions_.push_back({PackageVariant::InternalTest, identity.value().canonical(), {normal},
                               package.selection().normalFiles().size() +
                                   package.selection().internalTestFiles().size()});
    test_dependencies.push_back(identity.value().canonical());
  }
  if (!package.selection().externalTestFiles().empty()) {
    auto identity = PackageIdentity::create({persistentIdentitySchemaVersion,
                                             package.identity().module(),
                                             package.moduleRelativePath(),
                                             PackageVariant::ExternalTest});
    result.actions_.push_back({PackageVariant::ExternalTest, identity.value().canonical(), {normal},
                               package.selection().externalTestFiles().size()});
    test_dependencies.push_back(identity.value().canonical());
  }
  auto test_main = PackageIdentity::create({persistentIdentitySchemaVersion,
                                            package.identity().module(),
                                            package.moduleRelativePath(), PackageVariant::TestMain});
  std::sort(test_dependencies.begin(), test_dependencies.end());
  result.actions_.push_back(
      {PackageVariant::TestMain, test_main.value().canonical(), test_dependencies, 1});
  std::sort(result.actions_.begin(), result.actions_.end(), [](const auto &left, const auto &right) {
    return left.identity < right.identity;
  });
  result.canonical_ = "test-command-plan-v0\nprovider=" + result.provider_contract_ + "\n";
  for (const auto &action : result.actions_) {
    result.canonical_ += "variant=" + std::string(packageVariantName(action.variant)) +
                         "|identity=" + action.identity + "|sources=" +
                         std::to_string(action.source_files) + "\n";
    for (const auto &dependency : action.dependencies) {
      result.canonical_ += "dependency=" + dependency + "\n";
    }
  }
  result.digest_ = rawDigest(result.canonical_);
  return Result<TestCommandPlan, CommandWorkflowError>::success(std::move(result));
}

Result<std::vector<GenerateDirective>, CommandWorkflowError>
GenerateDirectiveScanner::scan(const PackageCommandPlan &package) {
  std::vector<GenerateDirective> result;
  for (const auto &source : package.sources()) {
    std::string_view text(source.contents);
    for (std::size_t begin = 0, line = 1; begin <= text.size(); ++line) {
      const std::size_t end = text.find('\n', begin);
      std::string_view current = text.substr(
          begin, end == std::string_view::npos ? text.size() - begin : end - begin);
      if (!current.empty() && current.back() == '\r') {
        current.remove_suffix(1);
      }
      constexpr std::string_view marker = "//go:generate";
      if (startsWith(current, marker) &&
          (current.size() == marker.size() ||
           std::isspace(static_cast<unsigned char>(current[marker.size()])) != 0)) {
        const std::string_view raw = current.substr(marker.size());
        auto argv = tokenizeDirective(raw);
        if (!argv) {
          return failure<std::vector<GenerateDirective>>(
              CommandWorkflowErrorCode::InvalidDirective, "LION-WORKFLOW-GENERATE-TOKENIZE",
              "go:generate directive has invalid quoting or no command");
        }
        bool redirected = false;
        if (argv->front() == "go") {
          argv->front() = "lion";
          redirected = true;
        }
        result.push_back(
            {source.relative_path, line, std::string(raw), std::move(*argv), redirected});
      }
      if (end == std::string_view::npos) {
        break;
      }
      begin = end + 1;
    }
  }
  std::sort(result.begin(), result.end(), [](const auto &left, const auto &right) {
    return std::tie(left.relative_file, left.line) < std::tie(right.relative_file, right.line);
  });
  return Result<std::vector<GenerateDirective>, CommandWorkflowError>::success(std::move(result));
}

namespace {

Result<ManifestMutationPlan, CommandWorkflowError>
makeMutation(std::filesystem::path path, ManifestFormat format, std::string before,
             std::string after) {
  const auto parse = [&](std::string_view text) {
    return ManifestParser::parse(
        format, path.filename().generic_string(),
        ArrayRef<std::uint8_t>(reinterpret_cast<const std::uint8_t *>(text.data()), text.size()));
  };
  auto before_model = parse(before);
  auto after_model = parse(after);
  if (!before_model || !after_model) {
    return failure<ManifestMutationPlan>(CommandWorkflowErrorCode::InvalidManifest,
                                         "LION-WORKFLOW-MUTATION-INVALID",
                                         before_model ? after_model.error().message
                                                      : before_model.error().message);
  }
  const std::string before_digest = rawDigest(before);
  const std::string after_digest = rawDigest(after);
  std::string diff = "--- " + path.filename().generic_string() + "\n+++ " +
                     path.filename().generic_string() + "\n-" + before + "+" + after;
  return Result<ManifestMutationPlan, CommandWorkflowError>::success(ManifestMutationPlan(
      std::move(path), before_digest, after_digest, std::move(before), std::move(after),
      std::move(diff)));
}

} // namespace

Result<ManifestMutationPlan, CommandWorkflowError>
ManifestMutationPlan::replaceDirective(std::filesystem::path manifest_path,
                                       ManifestFormat format, std::string directive,
                                       std::string value) {
  if ((format != ManifestFormat::GoModule && format != ManifestFormat::LionsModule &&
       format != ManifestFormat::GoWorkspace) ||
      (directive != "go" && directive != "toolchain" && directive != "language") ||
      !validToken(value)) {
    return failure<ManifestMutationPlan>(CommandWorkflowErrorCode::InvalidInput,
                                         "LION-WORKFLOW-MUTATION-DIRECTIVE",
                                         "manifest mutation directive or value is invalid");
  }
  auto before = readText(manifest_path);
  if (!before) {
    return failure<ManifestMutationPlan>(CommandWorkflowErrorCode::MissingManifest,
                                         "LION-WORKFLOW-MUTATION-READ",
                                         "cannot read manifest for mutation");
  }
  std::string after;
  bool replaced = false;
  std::string_view text(*before);
  for (std::size_t begin = 0; begin <= text.size();) {
    const std::size_t end = text.find('\n', begin);
    const std::string_view line = text.substr(
        begin, end == std::string_view::npos ? text.size() - begin : end - begin);
    if (startsWith(line, directive) && line.size() > directive.size() &&
        std::isspace(static_cast<unsigned char>(line[directive.size()])) != 0) {
      if (replaced) {
        return failure<ManifestMutationPlan>(CommandWorkflowErrorCode::InvalidManifest,
                                             "LION-WORKFLOW-MUTATION-DUPLICATE",
                                             "manifest directive is duplicated");
      }
      after += directive + " " + value;
      replaced = true;
    } else {
      after.append(line.data(), line.size());
    }
    if (end == std::string_view::npos) {
      break;
    }
    after.push_back('\n');
    begin = end + 1;
  }
  if (!replaced) {
    if (!after.empty() && after.back() != '\n') {
      after.push_back('\n');
    }
    after += directive + " " + value + "\n";
  }
  return makeMutation(std::move(manifest_path), format, std::move(*before), std::move(after));
}

Result<ManifestMutationPlan, CommandWorkflowError>
ManifestMutationPlan::appendWorkspaceUse(std::filesystem::path manifest_path,
                                         std::string value) {
  if (value.empty() || value.front() == '/' || value.find('\\') != std::string::npos ||
      value.find('\0') != std::string::npos) {
    return failure<ManifestMutationPlan>(CommandWorkflowErrorCode::InvalidInput,
                                         "LION-WORKFLOW-WORK-USE",
                                         "workspace use path is invalid");
  }
  auto before = readText(manifest_path);
  if (!before) {
    return failure<ManifestMutationPlan>(CommandWorkflowErrorCode::MissingManifest,
                                         "LION-WORKFLOW-WORK-READ",
                                         "cannot read go.work for mutation");
  }
  std::string after = *before;
  if (!after.empty() && after.back() != '\n') {
    after.push_back('\n');
  }
  after += "use " + value + "\n";
  return makeMutation(std::move(manifest_path), ManifestFormat::GoWorkspace, std::move(*before),
                      std::move(after));
}

Result<bool, CommandWorkflowError> ManifestMutationPlan::commit() const {
  auto current = readText(path_);
  if (!current || rawDigest(*current) != before_digest_) {
    return failure<bool>(CommandWorkflowErrorCode::MutationConflict,
                         "LION-WORKFLOW-MUTATION-CONFLICT",
                         "manifest changed after mutation plan was created");
  }
  std::string pattern = path_.string() + ".tmp-XXXXXX";
  std::vector<char> buffer(pattern.begin(), pattern.end());
  buffer.push_back('\0');
  const int descriptor = ::mkstemp(buffer.data());
  if (descriptor < 0) {
    return failure<bool>(CommandWorkflowErrorCode::PublicationFailed,
                         "LION-WORKFLOW-MUTATION-TEMP",
                         "cannot create manifest publication temporary");
  }
  bool ok = true;
  std::size_t offset = 0;
  while (offset < after_.size()) {
    const ssize_t written = ::write(descriptor, after_.data() + offset, after_.size() - offset);
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      ok = false;
      break;
    }
    offset += static_cast<std::size_t>(written);
  }
  if (ok && ::fsync(descriptor) != 0) {
    ok = false;
  }
  if (::close(descriptor) != 0) {
    ok = false;
  }
  if (ok && ::rename(buffer.data(), path_.c_str()) != 0) {
    ok = false;
  }
  if (ok && !fsyncDirectory(path_.parent_path())) {
    ok = false;
  }
  if (!ok) {
    std::error_code ignored;
    std::filesystem::remove(buffer.data(), ignored);
    return failure<bool>(CommandWorkflowErrorCode::PublicationFailed,
                         "LION-WORKFLOW-MUTATION-PUBLISH",
                         "cannot atomically publish manifest mutation");
  }
  return Result<bool, CommandWorkflowError>::success(true);
}

Result<ControlledToolResult, CommandWorkflowError>
runControlledTool(const ControlledToolRequest &request) {
  const std::lock_guard<std::mutex> signal_lock(controlled_tool_signal_mutex);
  if (request.schema_version != commandWorkflowSchemaVersion || !validToken(request.program) ||
      request.program.find_first_of("|;&`\n\r") != std::string::npos ||
      request.timeout_seconds == 0 ||
      !std::all_of(request.arguments.begin(), request.arguments.end(), validToken) ||
      !std::all_of(request.environment.begin(), request.environment.end(), [](const auto &entry) {
        return validEnvironmentName(entry.first) && validToken(entry.second);
      })) {
    return failure<ControlledToolResult>(CommandWorkflowErrorCode::InvalidInput,
                                         "LION-WORKFLOW-TOOL-REQUEST",
                                         "controlled tool request is invalid");
  }
  std::error_code error;
  const auto working = std::filesystem::weakly_canonical(request.working_directory, error);
  if (error || !std::filesystem::is_directory(working, error) || error) {
    return failure<ControlledToolResult>(CommandWorkflowErrorCode::InvalidInput,
                                         "LION-WORKFLOW-TOOL-CWD",
                                         "controlled tool working directory is invalid");
  }
  auto stdout_path = makeTemporary("lions-tool-stdout");
  auto stderr_path = makeTemporary("lions-tool-stderr");
  if (!stdout_path || !stderr_path) {
    return failure<ControlledToolResult>(CommandWorkflowErrorCode::PublicationFailed,
                                         "LION-WORKFLOW-TOOL-REDIRECT",
                                         "cannot create controlled tool redirects");
  }
  struct sigaction forward_action {};
  struct sigaction previous_interrupt {};
  struct sigaction previous_terminate {};
  forward_action.sa_handler = forwardControlledToolSignal;
  ::sigemptyset(&forward_action.sa_mask);
  forward_action.sa_flags = 0;
  if (::sigaction(SIGINT, &forward_action, &previous_interrupt) != 0 ||
      ::sigaction(SIGTERM, &forward_action, &previous_terminate) != 0) {
    static_cast<void>(::sigaction(SIGINT, &previous_interrupt, nullptr));
    std::filesystem::remove(*stdout_path);
    std::filesystem::remove(*stderr_path);
    return failure<ControlledToolResult>(CommandWorkflowErrorCode::ToolFailed,
                                         "LION-WORKFLOW-TOOL-SIGNAL",
                                         "cannot install controlled tool signal forwarding");
  }
  controlled_tool_child = -1;
  controlled_tool_signal = 0;
  const pid_t child = ::fork();
  if (child < 0) {
    static_cast<void>(::sigaction(SIGINT, &previous_interrupt, nullptr));
    static_cast<void>(::sigaction(SIGTERM, &previous_terminate, nullptr));
    std::filesystem::remove(*stdout_path);
    std::filesystem::remove(*stderr_path);
    return failure<ControlledToolResult>(CommandWorkflowErrorCode::ToolFailed,
                                         "LION-WORKFLOW-TOOL-FORK",
                                         "cannot start controlled tool");
  }
  if (child == 0) {
    static_cast<void>(::sigaction(SIGINT, &previous_interrupt, nullptr));
    static_cast<void>(::sigaction(SIGTERM, &previous_terminate, nullptr));
    static_cast<void>(::setpgid(0, 0));
    const int out = ::open(stdout_path->c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);
    const int err = ::open(stderr_path->c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (out < 0 || err < 0 || ::dup2(out, STDOUT_FILENO) < 0 ||
        ::dup2(err, STDERR_FILENO) < 0 || ::chdir(working.c_str()) != 0) {
      ::_exit(126);
    }
    ::close(out);
    ::close(err);
    for (const auto &[name, value] : request.environment) {
      if (::setenv(name.c_str(), value.c_str(), 1) != 0) {
        ::_exit(126);
      }
    }
    std::vector<std::string> owned;
    owned.reserve(request.arguments.size() + 1);
    owned.push_back(request.program);
    owned.insert(owned.end(), request.arguments.begin(), request.arguments.end());
    std::vector<char *> argv;
    argv.reserve(owned.size() + 1);
    for (auto &argument : owned) {
      argv.push_back(&argument[0]);
    }
    argv.push_back(nullptr);
    ::execvp(request.program.c_str(), argv.data());
    ::_exit(127);
  }
  static_cast<void>(::setpgid(child, child));
  controlled_tool_child = child;
  int status = 0;
  bool timed_out = false;
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(request.timeout_seconds);
  for (;;) {
    const pid_t waited = ::waitpid(child, &status, WNOHANG);
    if (waited == child) {
      break;
    }
    if (waited < 0 && errno != EINTR) {
      ::kill(-child, SIGKILL);
      static_cast<void>(::waitpid(child, &status, 0));
      break;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      timed_out = true;
      ::kill(-child, SIGKILL);
      static_cast<void>(::waitpid(child, &status, 0));
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  controlled_tool_child = -1;
  const int forwarded_signal = static_cast<int>(controlled_tool_signal);
  controlled_tool_signal = 0;
  static_cast<void>(::sigaction(SIGINT, &previous_interrupt, nullptr));
  static_cast<void>(::sigaction(SIGTERM, &previous_terminate, nullptr));
  const auto standard_output = readText(*stdout_path, 64U * 1024U * 1024U).value_or("");
  const auto standard_error = readText(*stderr_path, 64U * 1024U * 1024U).value_or("");
  std::filesystem::remove(*stdout_path);
  std::filesystem::remove(*stderr_path);
  if (timed_out) {
    return failure<ControlledToolResult>(CommandWorkflowErrorCode::ToolTimeout,
                                         "LION-WORKFLOW-TOOL-TIMEOUT",
                                         "controlled tool exceeded timeout");
  }
  int exit_code = 128;
  if (forwarded_signal != 0) {
    exit_code = 128 + forwarded_signal;
  } else if (WIFEXITED(status)) {
    exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    exit_code = 128 + WTERMSIG(status);
  }
  std::vector<std::string> argv{request.program};
  argv.insert(argv.end(), request.arguments.begin(), request.arguments.end());
  return Result<ControlledToolResult, CommandWorkflowError>::success(
      {exit_code, standard_output, standard_error, std::move(argv)});
}

Result<SingleObjectLinkResult, CommandWorkflowError>
linkSinglePackageObject(const SingleObjectLinkRequest &request) {
  if (request.schema_version != commandWorkflowSchemaVersion || request.linker.empty() ||
      request.object_path.empty() || request.output_path.empty() || request.timeout_seconds == 0) {
    return failure<SingleObjectLinkResult>(CommandWorkflowErrorCode::InvalidInput,
                                           "LION-WORKFLOW-LINK-REQUEST",
                                           "single-package link request is invalid");
  }
  auto object = readText(request.object_path, 512U * 1024U * 1024U);
  if (!object || object->size() < 4 || (*object)[0] != '\x7f' || (*object)[1] != 'E' ||
      (*object)[2] != 'L' || (*object)[3] != 'F') {
    return failure<SingleObjectLinkResult>(CommandWorkflowErrorCode::InvalidInput,
                                           "LION-WORKFLOW-LINK-OBJECT",
                                           "link input is not a readable ELF object");
  }
  std::error_code error;
  std::filesystem::create_directories(request.output_path.parent_path().empty()
                                          ? std::filesystem::path(".")
                                          : request.output_path.parent_path(),
                                      error);
  if (error) {
    return failure<SingleObjectLinkResult>(CommandWorkflowErrorCode::PublicationFailed,
                                           "LION-WORKFLOW-LINK-DIRECTORY",
                                           "cannot create link output directory");
  }
  std::string pattern = request.output_path.string() + ".tmp-XXXXXX";
  std::vector<char> buffer(pattern.begin(), pattern.end());
  buffer.push_back('\0');
  const int temporary = ::mkstemp(buffer.data());
  if (temporary < 0 || ::close(temporary) != 0) {
    return failure<SingleObjectLinkResult>(CommandWorkflowErrorCode::PublicationFailed,
                                           "LION-WORKFLOW-LINK-TEMP",
                                           "cannot create link output temporary");
  }
  const std::filesystem::path temporary_path(buffer.data());
  ControlledToolRequest tool;
  tool.program = request.linker;
  tool.arguments = {"-fuse-ld=lld", request.object_path.string(), "-o",
                    temporary_path.string()};
  tool.working_directory = std::filesystem::current_path();
  tool.timeout_seconds = request.timeout_seconds;
  auto linked = runControlledTool(tool);
  if (!linked || linked.value().exit_code != 0) {
    std::filesystem::remove(temporary_path);
    return failure<SingleObjectLinkResult>(
        linked && linked.value().exit_code != 0 ? CommandWorkflowErrorCode::ToolFailed
                                               : linked.error().code,
        "LION-WORKFLOW-LINK-TOOL",
        linked ? "controlled linker failed: " + linked.value().standard_error
               : linked.error().message);
  }
  auto executable = readText(temporary_path, 512U * 1024U * 1024U);
  if (!executable || executable->size() < 4 || (*executable)[0] != '\x7f' ||
      (*executable)[1] != 'E' || (*executable)[2] != 'L' || (*executable)[3] != 'F' ||
      !fsyncFile(temporary_path) || ::rename(temporary_path.c_str(), request.output_path.c_str()) != 0 ||
      !fsyncDirectory(request.output_path.parent_path().empty()
                          ? std::filesystem::path(".")
                          : request.output_path.parent_path())) {
    std::filesystem::remove(temporary_path);
    return failure<SingleObjectLinkResult>(CommandWorkflowErrorCode::PublicationFailed,
                                           "LION-WORKFLOW-LINK-PUBLISH",
                                           "cannot atomically publish linked executable");
  }
  return Result<SingleObjectLinkResult, CommandWorkflowError>::success(
      {rawDigest(*executable), linked.value().argv});
}

} // namespace lions::build

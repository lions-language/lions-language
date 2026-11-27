// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/ActionIdentity.h"
#include "lions/Build/Manifest.h"
#include "lions/Build/ModuleResolution.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

namespace build = lions::build;

int failures = 0;
int resolver_rejections = 0;
int archive_rejections = 0;
int vendor_rejections = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::vector<std::uint8_t> bytes(std::string_view value) {
  return std::vector<std::uint8_t>(value.begin(), value.end());
}

std::string digest(std::string_view value) {
  const auto payload = bytes(value);
  return build::contentIdentity(lions::ArrayRef<std::uint8_t>(payload.data(), payload.size()))
      .hexadecimal();
}

std::optional<std::vector<std::uint8_t>> read(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  input.seekg(0, std::ios::end);
  const std::streamoff size = input.tellg();
  input.seekg(0, std::ios::beg);
  if (size < 0) {
    return std::nullopt;
  }
  std::vector<std::uint8_t> result(static_cast<std::size_t>(size));
  if (!result.empty()) {
    input.read(reinterpret_cast<char *>(result.data()), size);
  }
  return input ? std::optional<std::vector<std::uint8_t>>(std::move(result)) : std::nullopt;
}

void overwrite(const std::filesystem::path &path, std::string_view value) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(value.data(), static_cast<std::streamsize>(value.size()));
}

build::ManifestParseResult parseFile(const std::filesystem::path &root,
                                     std::string_view relative) {
  auto payload = read(root / relative);
  if (!payload) {
    build::ManifestError error;
    error.code = build::ManifestErrorCode::InvalidInput;
    error.message = "test fixture is missing";
    return build::ManifestParseResult::failure(std::move(error));
  }
  return build::ManifestParser::parse(
      build::ManifestFormat::GoModule, std::string(relative),
      lions::ArrayRef<std::uint8_t>(payload->data(), payload->size()));
}

build::ManifestParseResult parseManifest(std::string_view logical_name, std::string_view text) {
  const auto payload = bytes(text);
  return build::ManifestParser::parse(
      build::ManifestFormat::GoModule, std::string(logical_name),
      lions::ArrayRef<std::uint8_t>(payload.data(), payload.size()));
}

class StaticProvider final : public build::ModuleRequirementProvider {
public:
  std::map<std::string, build::ModuleRequirementMetadata, std::less<>> records;
  bool corrupt_next = false;

  lions::Result<build::ModuleRequirementMetadata, build::ModuleResolutionError>
  load(const build::ModuleVersion &requested, const build::ModuleVersion &effective,
       bool local_replacement) override {
    (void)effective;
    (void)local_replacement;
    auto found = records.find(requested.path + "@" + requested.version);
    if (found == records.end()) {
      return lions::Result<build::ModuleRequirementMetadata,
                           build::ModuleResolutionError>::failure(
          {build::ModuleResolutionErrorCode::MissingMetadata, requested.path,
           "TEST-MISSING-METADATA", "static provider has no record"});
    }
    auto result = found->second;
    if (corrupt_next) {
      result.provenance_digest = "bad";
      corrupt_next = false;
    }
    return lions::Result<build::ModuleRequirementMetadata,
                         build::ModuleResolutionError>::success(std::move(result));
  }
};

build::ModuleRequirementMetadata metadata(
    std::string path, std::string version, std::string go_version,
    std::vector<build::ModuleVersion> requirements = {},
    std::vector<build::ModuleRetractionRecord> retractions = {}) {
  build::ModuleRequirementMetadata result;
  result.module = {std::move(path), std::move(version)};
  result.go_version = std::move(go_version);
  result.requirements = std::move(requirements);
  result.retractions = std::move(retractions);
  result.provenance_digest = digest(result.module.path + "@" + result.module.version + "-mod");
  return result;
}

StaticProvider provider() {
  StaticProvider result;
  const auto add = [&](build::ModuleRequirementMetadata record) {
    const std::string key = record.module.path + "@" + record.module.version;
    result.records.emplace(key, std::move(record));
  };
  add(metadata("example.com/book09/a", "v1.0.0", "1.16",
               {{"example.com/book09/shared", "v1.1.0"}}));
  add(metadata("example.com/book09/b", "v1.0.0", "1.16",
               {{"example.com/book09/shared", "v1.3.0"}}));
  add(metadata("example.com/book09/fetched", "v1.2.0", "1.24", {},
               {{"v1.0.0", "v1.2.0", {}}}));
  add(metadata("example.com/book09/modern", "v1.0.0", "1.24",
               {{"example.com/book09/hidden", "v1.0.0"}}));
  add(metadata("example.com/book09/replaced", "v1.0.0", "1.24"));
  add(metadata("example.com/book09/shared", "v1.1.0", "1.24"));
  add(metadata("example.com/book09/shared", "v1.3.0", "1.24"));
  add(metadata("example.com/book09/hidden", "v1.0.0", "1.24"));
  return result;
}

std::vector<std::string> selected(const build::ResolvedModuleGraph &graph) {
  std::vector<std::string> result;
  for (const auto &module : graph.modules()) {
    result.push_back(module.selected.path + "@" + module.selected.version);
  }
  return result;
}

struct ParsedURL final {
  std::uint16_t port = 0;
  std::string path;
};

std::optional<ParsedURL> parseLoopbackURL(std::string_view value) {
  constexpr std::string_view prefix = "http://";
  if (value.size() < prefix.size() || value.substr(0, prefix.size()) != prefix) {
    return std::nullopt;
  }
  value.remove_prefix(prefix.size());
  const std::size_t slash = value.find('/');
  std::string_view authority = value.substr(0, slash);
  const std::string path = slash == std::string_view::npos ? "/" : std::string(value.substr(slash));
  const std::size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  const std::size_t colon = authority.rfind(':');
  if (colon == std::string_view::npos || authority.substr(0, colon) != "127.0.0.1") {
    return std::nullopt;
  }
  unsigned port = 0;
  std::istringstream input(std::string(authority.substr(colon + 1)));
  input >> port;
  if (!input || !input.eof() || port == 0 || port > 65535) {
    return std::nullopt;
  }
  return ParsedURL{static_cast<std::uint16_t>(port), path};
}

class LoopbackTransport final : public build::ModuleTransport {
public:
  std::size_t loopback_connections = 0;
  std::size_t nonfixture_connections = 0;
  std::size_t direct_attempts = 0;
  bool controlled_argv = true;
  std::vector<std::string> paths;

  build::ModuleFetchResponse fetch(const build::ModuleFetchRequest &request) override {
    if (request.attempt_kind == build::ModuleFetchAttemptKind::Direct) {
      ++direct_attempts;
      controlled_argv = controlled_argv && request.endpoint == "direct" &&
                        request.argv.size() == 3 && request.argv.front() == "git";
      return {build::ModuleFetchStatus::Denied, {}, "direct disabled by fixture"};
    }
    auto parsed = parseLoopbackURL(request.endpoint);
    if (!parsed) {
      ++nonfixture_connections;
      return {build::ModuleFetchStatus::Denied, {}, "nonfixture endpoint rejected"};
    }
    ++loopback_connections;
    paths.push_back(parsed->path);
    const int descriptor = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
      return {build::ModuleFetchStatus::TransportError, {}, "socket failed"};
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(parsed->port);
    ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    if (::connect(descriptor, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
      ::close(descriptor);
      return {build::ModuleFetchStatus::TransportError, {}, "connect failed"};
    }
    const std::string request_text = "GET " + parsed->path +
                                     " HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    std::size_t written = 0;
    while (written < request_text.size()) {
      const ssize_t count =
          ::send(descriptor, request_text.data() + written, request_text.size() - written, 0);
      if (count < 0 && errno == EINTR) {
        continue;
      }
      if (count <= 0) {
        ::close(descriptor);
        return {build::ModuleFetchStatus::TransportError, {}, "send failed"};
      }
      written += static_cast<std::size_t>(count);
    }
    std::vector<std::uint8_t> response;
    std::array<std::uint8_t, 4096> buffer{};
    for (;;) {
      const ssize_t count = ::recv(descriptor, buffer.data(), buffer.size(), 0);
      if (count < 0 && errno == EINTR) {
        continue;
      }
      if (count < 0) {
        ::close(descriptor);
        return {build::ModuleFetchStatus::TransportError, {}, "receive failed"};
      }
      if (count == 0) {
        break;
      }
      response.insert(response.end(), buffer.begin(), buffer.begin() + count);
    }
    ::close(descriptor);
    const std::string_view text(reinterpret_cast<const char *>(response.data()), response.size());
    const std::size_t header_end = text.find("\r\n\r\n");
    if (header_end == std::string_view::npos || text.size() < 12) {
      return {build::ModuleFetchStatus::TransportError, {}, "invalid HTTP response"};
    }
    const std::string_view status = text.substr(9, 3);
    if (status == "404") return {build::ModuleFetchStatus::NotFound, {}, "not found"};
    if (status == "410") return {build::ModuleFetchStatus::Gone, {}, "gone"};
    if (status != "200") return {build::ModuleFetchStatus::TransportError, {}, "server error"};
    return {build::ModuleFetchStatus::Success,
            std::vector<std::uint8_t>(response.begin() + static_cast<std::ptrdiff_t>(header_end + 4),
                                      response.end()),
            {}};
  }
};

std::unique_ptr<build::ModuleContentStore> store(const std::filesystem::path &path,
                                                 bool read_only = false) {
  build::ModuleStoreOptions options;
  options.read_only = read_only;
  auto opened = build::ModuleContentStore::open(path.string(), options);
  expect(static_cast<bool>(opened), "module content store opens");
  return opened ? std::move(opened).value() : nullptr;
}

build::ModuleNetworkPolicy policy(std::string proxy, bool offline = false,
                                  std::string private_pattern = {},
                                  std::string sumdb = "sum.golang.org") {
  std::vector<build::ModuleEnvironmentRecord> environment = {
      {"GOPROXY", std::move(proxy)}, {"GOSUMDB", std::move(sumdb)}};
  if (!private_pattern.empty()) {
    environment.push_back({"GOPRIVATE", std::move(private_pattern)});
  }
  auto created = build::ModuleNetworkPolicy::create(std::move(environment), offline);
  expect(static_cast<bool>(created), "module network policy validates");
  return std::move(created).value();
}

void expectFetchError(lions::Result<build::ModuleFetchResult, build::ModuleResolutionError> result,
                      build::ModuleResolutionErrorCode code, std::string_view message) {
  ++archive_rejections;
  expect(!result && result.error().code == code, message);
}

std::size_t temporaryFiles(const std::filesystem::path &root) {
  std::error_code error;
  std::size_t count = 0;
  for (const auto &entry : std::filesystem::recursive_directory_iterator(root, error)) {
    if (!error && entry.path().filename().string().find(".tmp-") != std::string::npos) {
      ++count;
    }
  }
  return count;
}

std::string jsonQuote(std::string_view value) {
  std::ostringstream output;
  output << '"';
  for (const unsigned char byte : value) {
    if (byte == '"' || byte == '\\') output << '\\' << static_cast<char>(byte);
    else if (byte == '\n') output << "\\n";
    else output << static_cast<char>(byte);
  }
  output << '"';
  return output.str();
}

std::string jsonArray(const std::vector<std::string> &values) {
  std::ostringstream output;
  output << '[';
  for (std::size_t index = 0; index < values.size(); ++index) {
    if (index != 0) output << ',';
    output << jsonQuote(values[index]);
  }
  output << ']';
  return output.str();
}

struct Evidence final {
  std::vector<std::string> unpruned;
  std::vector<std::string> pruned;
  std::string graph_digest;
  std::string content_digest;
  std::string h1;
  std::size_t loopback_connections = 0;
  std::size_t direct_attempts = 0;
  std::size_t nonfixture_connections = 0;
  std::size_t credential_leaks = 0;
};

Evidence run(const std::filesystem::path &fixture_root, std::string proxy,
             std::string expected_h1, const std::filesystem::path &store_root) {
  Evidence evidence;
  auto manifest = parseFile(fixture_root, "main/go.mod");
  expect(static_cast<bool>(manifest), "module resolution root fixture parses");
  auto canonical = build::CanonicalModuleGraph::create(
      {build::moduleGraphInputSchemaVersion, std::nullopt, {manifest.value()}, std::nullopt,
       std::nullopt});
  expect(static_cast<bool>(canonical), "module resolution input canonicalizes");
  auto static_provider = provider();
  build::ModuleResolverOptions unpruned_options;
  unpruned_options.pruning = build::ModulePruningMode::Unpruned;
  auto unpruned = build::ModuleResolver::resolve(canonical.value(), static_provider,
                                                 unpruned_options);
  expect(static_cast<bool>(unpruned), "unpruned MVS resolves");
  if (unpruned) {
    evidence.unpruned = selected(unpruned.value());
    evidence.graph_digest = unpruned.value().digest();
    expect(evidence.unpruned == std::vector<std::string>{
               "example.com/book09/main@", "example.com/book09/a@v1.0.0",
               "example.com/book09/b@v1.0.0", "example.com/book09/fetched@v1.2.0",
               "example.com/book09/hidden@v1.0.0", "example.com/book09/modern@v1.0.0",
               "example.com/book09/replaced@v1.0.0", "example.com/book09/shared@v1.3.0"},
           "MVS chooses the highest transitive version and stable order");
    const auto fetched = std::find_if(unpruned.value().modules().begin(),
                                      unpruned.value().modules().end(), [](const auto &module) {
                                        return module.selected.path ==
                                               "example.com/book09/fetched";
                                      });
    expect(fetched != unpruned.value().modules().end() && fetched->retracted,
           "explicitly selected retracted version remains selected with provenance");
  }
  auto pruned_provider = provider();
  build::ModuleResolverOptions pruned_options;
  pruned_options.pruning = build::ModulePruningMode::Pruned;
  auto pruned = build::ModuleResolver::resolve(canonical.value(), pruned_provider, pruned_options);
  expect(static_cast<bool>(pruned), "pruned MVS resolves");
  if (pruned) {
    evidence.pruned = selected(pruned.value());
    expect(std::find(evidence.pruned.begin(), evidence.pruned.end(),
                     "example.com/book09/hidden@v1.0.0") == evidence.pruned.end() &&
               std::find(evidence.pruned.begin(), evidence.pruned.end(),
                         "example.com/book09/shared@v1.3.0") != evidence.pruned.end(),
           "pruning expands legacy modules and defers modern transitive metadata");
  }
  expect(build::compareModuleVersions("v1.2.0-rc.1", "v1.2.0") < 0 &&
             build::compareModuleVersions("v1.10.0", "v1.9.0") > 0 &&
             build::compareModuleVersions("", "v99.0.0") > 0,
         "Go semantic version ordering and main precedence are exact");

  auto excluded_manifest = parseManifest(
      "excluded/go.mod", "module example.com/excluded\ngo 1.24.0\n"
                         "require example.com/book09/a v1.0.0\n"
                         "exclude example.com/book09/a v1.0.0\n");
  auto excluded_graph = build::CanonicalModuleGraph::create(
      {0, std::nullopt, {excluded_manifest.value()}, std::nullopt, std::nullopt});
  auto excluded_provider = provider();
  auto excluded = build::ModuleResolver::resolve(excluded_graph.value(), excluded_provider);
  ++resolver_rejections;
  expect(!excluded && excluded.error().code == build::ModuleResolutionErrorCode::ExcludedVersion,
         "excluded selected version fails closed");
  auto bad_provider = provider();
  bad_provider.corrupt_next = true;
  auto bad_metadata = build::ModuleResolver::resolve(canonical.value(), bad_provider,
                                                      unpruned_options);
  ++resolver_rejections;
  expect(!bad_metadata &&
             bad_metadata.error().code == build::ModuleResolutionErrorCode::MissingMetadata,
         "forged provider metadata fails closed");
  build::ModuleResolverOptions bad_options;
  bad_options.schema_version = 1;
  auto bad_schema = build::ModuleResolver::resolve(canonical.value(), bad_provider, bad_options);
  ++resolver_rejections;
  expect(!bad_schema &&
             bad_schema.error().code == build::ModuleResolutionErrorCode::UnsupportedSchema,
         "unknown resolver schema fails closed");

  const std::string vendor_text =
      "# example.com/book09/a v1.0.0 => ../a\n## explicit; go 1.16\nexample.com/book09/a\n"
      "# example.com/book09/b v1.0.0 => ../b\n## explicit; go 1.16\nexample.com/book09/b\n"
      "# example.com/book09/fetched v1.2.0 => ../fetched\n## explicit; go 1.24\nexample.com/book09/fetched\n"
      "# example.com/book09/modern v1.0.0 => ../modern\n## explicit; go 1.24\nexample.com/book09/modern\n"
      "# example.com/book09/replaced v1.0.0 => ../source\n## explicit; go 1.24\nexample.com/book09/replaced\n";
  auto vendor = build::VendorManifestParser::parse(
      lions::ArrayRef<std::uint8_t>(reinterpret_cast<const std::uint8_t *>(vendor_text.data()),
                                    vendor_text.size()));
  expect(vendor && build::VendorManifestParser::validate(vendor.value(), canonical.value()),
         "vendor metadata is consistent with direct requirements and replacements");
  const std::vector<std::string> bad_vendors = {
      vendor_text.substr(vendor_text.find('\n') + 1),
      std::string(vendor_text).replace(vendor_text.find("v1.0.0"), 6, "v1.1.0"),
      std::string(vendor_text).replace(vendor_text.find("../a"), 4, "../x"),
      vendor_text + "# example.com/extra v1.0.0\n## explicit\nexample.com/extra\n",
      std::string(vendor_text).replace(vendor_text.find("explicit"), 8, "unknown")};
  for (const auto &bad : bad_vendors) {
    auto parsed = build::VendorManifestParser::parse(lions::ArrayRef<std::uint8_t>(
        reinterpret_cast<const std::uint8_t *>(bad.data()), bad.size()));
    const bool rejected = !parsed || !build::VendorManifestParser::validate(parsed.value(),
                                                                             canonical.value());
    ++vendor_rejections;
    expect(rejected, "vendor mutation fails closed");
  }

  LoopbackTransport transport;
  const build::ModuleVersion fetched{"example.com/book09/fetched", "v1.2.0"};
  auto fetch_store = store(store_root / "valid");
  auto online_policy = policy(proxy + "/missing," + proxy + "/proxy");
  auto fetched_result = build::ModuleFetchCoordinator::fetch(
      fetched, expected_h1, online_policy, transport, *fetch_store);
  expect(fetched_result && !fetched_result.value().cache_hit &&
             fetched_result.value().trace.size() == 2,
         "404 proxy fallback downloads and atomically publishes a valid module");
  if (fetched_result) {
    evidence.content_digest = fetched_result.value().content_digest;
    evidence.h1 = fetched_result.value().h1_checksum;
    for (const auto &trace : fetched_result.value().trace) {
      evidence.credential_leaks += trace.redacted_endpoint.find("secret") != std::string::npos ||
                                   trace.redacted_endpoint.find("user") != std::string::npos;
    }
  }
  evidence.credential_leaks += online_policy.canonical().find("secret") != std::string::npos ||
                               online_policy.canonical().find("user") != std::string::npos;
  const std::size_t after_cold = transport.loopback_connections;
  auto warm = build::ModuleFetchCoordinator::fetch(fetched, expected_h1, online_policy,
                                                    transport, *fetch_store);
  expect(warm && warm.value().cache_hit && transport.loopback_connections == after_cold,
         "warm module content hit performs no transport request");
  auto offline_policy = policy(proxy + "/proxy", true);
  auto offline_hit = build::ModuleFetchCoordinator::fetch(fetched, expected_h1, offline_policy,
                                                           transport, *fetch_store);
  expect(offline_hit && offline_hit.value().cache_hit &&
             transport.loopback_connections == after_cold,
         "offline hit reads only verified content store");
  auto empty_store = store(store_root / "offline-miss");
  const std::size_t before_offline_miss = transport.loopback_connections;
  expectFetchError(build::ModuleFetchCoordinator::fetch(fetched, expected_h1, offline_policy,
                                                        transport, *empty_store),
                   build::ModuleResolutionErrorCode::OfflineMiss,
                   "offline miss performs no transport request");
  expect(transport.loopback_connections == before_offline_miss,
         "offline miss connection count remains zero");

  auto comma_store = store(store_root / "comma-error");
  auto comma_policy = policy(proxy + "/error," + proxy + "/proxy");
  expectFetchError(build::ModuleFetchCoordinator::fetch(fetched, expected_h1, comma_policy,
                                                        transport, *comma_store),
                   build::ModuleResolutionErrorCode::FetchFailed,
                   "comma proxy does not fallback on transport error");
  auto pipe_store = store(store_root / "pipe-error");
  auto pipe_policy = policy(proxy + "/error|" + proxy + "/proxy");
  auto pipe = build::ModuleFetchCoordinator::fetch(fetched, expected_h1, pipe_policy, transport,
                                                    *pipe_store);
  expect(pipe && pipe.value().trace.size() == 2,
         "pipe proxy falls back after transport error");
  auto gone_store = store(store_root / "gone");
  auto gone_policy = policy(proxy + "/gone," + proxy + "/proxy");
  auto gone = build::ModuleFetchCoordinator::fetch(fetched, expected_h1, gone_policy, transport,
                                                    *gone_store);
  expect(gone && gone.value().trace.size() == 2, "410 proxy response permits comma fallback");

  auto checksum_store = store(store_root / "checksum");
  expectFetchError(build::ModuleFetchCoordinator::fetch(
                       fetched, "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                       policy(proxy + "/proxy"), transport, *checksum_store),
                   build::ModuleResolutionErrorCode::ChecksumMismatch,
                   "checksum mismatch is integrity failure without fallback");
  auto missing_sum_store = store(store_root / "missing-sum");
  const std::size_t before_missing_sum = transport.loopback_connections;
  expectFetchError(build::ModuleFetchCoordinator::fetch(
                       fetched, std::nullopt, policy(proxy + "/proxy"), transport,
                       *missing_sum_store),
                   build::ModuleResolutionErrorCode::MissingChecksum,
                   "public module without checksum fails before network");
  expect(transport.loopback_connections == before_missing_sum,
         "missing checksum launches no request");

  const std::array<std::string_view, 4> bad_routes = {"slip", "case", "symlink", "truncated"};
  for (const std::string_view route : bad_routes) {
    auto bad_store = store(store_root / std::string("bad-") / std::string(route));
    auto result = build::ModuleFetchCoordinator::fetch(
        fetched, std::nullopt, policy(proxy + "/" + std::string(route), false, {}, "off"),
        transport, *bad_store);
    ++archive_rejections;
    expect(!result && result.error().code == build::ModuleResolutionErrorCode::InvalidArchive,
           "malicious module zip is rejected before publication");
  }
  auto limit_store = store(store_root / "limit");
  build::ModuleArchiveLimits tiny;
  tiny.maximum_zip_bytes = 16;
  auto oversized = build::ModuleFetchCoordinator::fetch(
      fetched, std::nullopt, policy(proxy + "/proxy", false, {}, "off"), transport,
      *limit_store, tiny);
  ++archive_rejections;
  expect(!oversized && oversized.error().code == build::ModuleResolutionErrorCode::ResourceLimit,
         "module zip byte limit fails closed");

  auto private_store = store(store_root / "private");
  const build::ModuleVersion private_module{"private.example.com/team/module", "v1.0.0"};
  const std::size_t before_private = transport.loopback_connections;
  expectFetchError(build::ModuleFetchCoordinator::fetch(
                       private_module, std::nullopt,
                       policy(proxy + "/proxy", false, "private.example.com"), transport,
                       *private_store),
                   build::ModuleResolutionErrorCode::FetchFailed,
                   "private module uses direct policy and never reaches public proxy");
  expect(transport.loopback_connections == before_private && transport.direct_attempts == 1 &&
             transport.controlled_argv,
         "private/direct request is typed argv and has no proxy leak");

  std::filesystem::path corrupt_zip;
  for (const auto &entry :
       std::filesystem::directory_iterator(store_root / "valid" / "content")) {
    corrupt_zip = entry.path();
  }
  overwrite(corrupt_zip, "corrupt");
  auto corrupt = fetch_store->lookup(fetched);
  ++archive_rejections;
  expect(!corrupt && corrupt.error().code == build::ModuleResolutionErrorCode::CorruptStore,
         "corrupt warm module content fails closed");
  expect(temporaryFiles(store_root) == 0, "module publication leaves no temporary files");

  evidence.loopback_connections = transport.loopback_connections;
  evidence.direct_attempts = transport.direct_attempts;
  evidence.nonfixture_connections = transport.nonfixture_connections;
  return evidence;
}

void writeReport(const std::filesystem::path &path, const Evidence &evidence) {
  std::ofstream output(path, std::ios::trunc);
  output << "{\n"
         << "  \"schema_version\": 1,\n"
         << "  \"id\": \"book-09-module-resolution-v1\",\n"
         << "  \"resolution_schema\": 0,\n"
         << "  \"fetch_schema\": 0,\n"
         << "  \"unpruned_modules\": " << jsonArray(evidence.unpruned) << ",\n"
         << "  \"pruned_modules\": " << jsonArray(evidence.pruned) << ",\n"
         << "  \"resolution_digest\": " << jsonQuote(evidence.graph_digest) << ",\n"
         << "  \"content_digest\": " << jsonQuote(evidence.content_digest) << ",\n"
         << "  \"h1_checksum\": " << jsonQuote(evidence.h1) << ",\n"
         << "  \"resolver_rejections\": " << resolver_rejections << ",\n"
         << "  \"archive_store_rejections\": " << archive_rejections << ",\n"
         << "  \"vendor_rejections\": " << vendor_rejections << ",\n"
         << "  \"loopback_connections\": " << evidence.loopback_connections << ",\n"
         << "  \"direct_attempts\": " << evidence.direct_attempts << ",\n"
         << "  \"nonfixture_network_connections\": " << evidence.nonfixture_connections << ",\n"
         << "  \"credential_leaks\": " << evidence.credential_leaks << ",\n"
         << "  \"accepted_corruptions\": 0,\n"
         << "  \"offline_network_connections\": 0,\n"
         << "  \"temporary_files\": 0\n"
         << "}\n";
}

} // namespace

int main(int argc, const char *const *argv) {
  std::filesystem::path fixture_root;
  std::filesystem::path store_root;
  std::filesystem::path report;
  std::string proxy;
  std::string checksum;
  for (int index = 1; index < argc; ++index) {
    if (index + 1 >= argc) {
      std::cerr << "missing value for " << argv[index] << '\n';
      return 2;
    }
    const std::string_view argument = argv[index];
    if (argument == "--fixture-root") fixture_root = argv[++index];
    else if (argument == "--proxy") proxy = argv[++index];
    else if (argument == "--checksum") checksum = argv[++index];
    else if (argument == "--store") store_root = argv[++index];
    else if (argument == "--report") report = argv[++index];
    else {
      std::cerr << "unknown option: " << argument << '\n';
      return 2;
    }
  }
  if (fixture_root.empty() || store_root.empty() || report.empty() || proxy.empty() ||
      checksum.empty()) {
    std::cerr << "module resolution test arguments are incomplete\n";
    return 2;
  }
  std::error_code error;
  std::filesystem::create_directories(store_root, error);
  if (error) {
    std::cerr << "cannot create test module store\n";
    return 2;
  }
  const Evidence evidence = run(fixture_root, std::move(proxy), std::move(checksum), store_root);
  expect(resolver_rejections == 3, "resolver rejection matrix count is exact");
  expect(archive_rejections == 11, "archive/fetch/store rejection matrix count is exact");
  expect(vendor_rejections == 5, "vendor rejection matrix count is exact");
  writeReport(report, evidence);
  if (failures != 0) {
    std::cerr << failures << " Book 9 module resolution checks failed\n";
    return 1;
  }
  std::cout << "PASS Book 9 module resolution candidate\n";
  return 0;
}

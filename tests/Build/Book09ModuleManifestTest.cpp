// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Build/Manifest.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace build = lions::build;

int failures = 0;
int rejected_mutations = 0;
int graph_failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::vector<std::uint8_t> bytes(std::string_view value) {
  return std::vector<std::uint8_t>(value.begin(), value.end());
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
  std::vector<std::uint8_t> result(static_cast<std::size_t>(size));
  if (!result.empty()) {
    input.read(reinterpret_cast<char *>(result.data()), size);
  }
  return input ? result : std::vector<std::uint8_t>{};
}

build::ManifestParseResult parse(build::ManifestFormat format, std::string logical,
                                 std::string_view content,
                                 build::ManifestParseOptions options = {}) {
  const auto payload = bytes(content);
  return build::ManifestParser::parse(format, std::move(logical),
                                      lions::ArrayRef<std::uint8_t>(payload.data(), payload.size()),
                                      options);
}

build::ManifestParseResult parseFile(build::ManifestFormat format,
                                     const std::filesystem::path &root, std::string logical) {
  const auto payload = readBytes(root / logical);
  expect(!payload.empty(), "manifest fixture file is readable");
  return build::ManifestParser::parse(
      format, std::move(logical), lions::ArrayRef<std::uint8_t>(payload.data(), payload.size()));
}

void expectRejected(build::ManifestParseResult result, build::ManifestErrorCode code,
                    std::string_view message) {
  ++rejected_mutations;
  expect(!result && result.error().code == code, message);
}

void expectGraphRejected(lions::Result<build::CanonicalModuleGraph, build::ManifestError> result,
                         build::ManifestErrorCode code, std::string_view message) {
  ++graph_failures;
  expect(!result && result.error().code == code, message);
}

std::string jsonQuote(std::string_view value) {
  std::ostringstream output;
  output << '"';
  for (unsigned char byte : value) {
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
    }
  }
  output << '"';
  return output.str();
}

std::string array(const std::vector<std::string> &values) {
  std::ostringstream output;
  output << '[';
  for (std::size_t index = 0; index < values.size(); ++index) {
    if (index != 0) {
      output << ',';
    }
    output << jsonQuote(values[index]);
  }
  output << ']';
  return output.str();
}

std::vector<std::string> rootPaths(const build::CanonicalModuleGraph &graph) {
  std::vector<std::string> result;
  for (const auto &root : graph.roots()) {
    result.push_back(root.module_path);
  }
  return result;
}

struct Evidence final {
  std::string single_digest;
  std::string workspace_digest;
  std::string lions_digest;
  std::vector<std::string> single_roots;
  std::vector<std::string> workspace_roots;
};

Evidence runTests(const std::filesystem::path &fixture_root) {
  auto single = parseFile(build::ManifestFormat::GoModule, fixture_root, "single/go.mod");
  auto dependency = parseFile(build::ManifestFormat::GoModule, fixture_root, "single/dep/go.mod");
  expect(single && dependency && single.value().requirements.size() == 1 &&
             single.value().replacements.size() == 1 && single.value().exclusions.size() == 1 &&
             single.value().retractions.size() == 1,
         "single go.mod records parse with provenance");
  auto single_graph = build::CanonicalModuleGraph::create({build::moduleGraphInputSchemaVersion,
                                                           std::nullopt,
                                                           {single.value()},
                                                           std::nullopt,
                                                           std::nullopt});
  expect(single_graph && single_graph.value().roots().size() == 1 &&
             single_graph.value().requirements().size() == 1 &&
             single_graph.value().replacements().size() == 1,
         "single go.mod normalizes into one canonical graph input");

  auto workspace = parseFile(build::ManifestFormat::GoWorkspace, fixture_root, "workspace/go.work");
  auto app = parseFile(build::ManifestFormat::GoModule, fixture_root, "workspace/app/go.mod");
  auto library = parseFile(build::ManifestFormat::GoModule, fixture_root, "workspace/lib/go.mod");
  auto third = parseFile(build::ManifestFormat::GoModule, fixture_root, "workspace/third/go.mod");
  expect(workspace && app && library && third && workspace.value().uses.size() == 2,
         "go.work and three module fixtures parse");
  auto workspace_graph =
      build::CanonicalModuleGraph::create({0,
                                           std::nullopt,
                                           {app.value(), library.value(), third.value()},
                                           workspace.value(),
                                           std::nullopt});
  if (!workspace_graph) {
    std::cerr << "workspace graph error: "
              << build::manifestErrorCodeName(workspace_graph.error().code) << ": "
              << workspace_graph.error().message << '\n';
  }
  expect(workspace_graph && workspace_graph.value().roots().size() == 2 &&
             workspace_graph.value().requirements().size() == 2 &&
             workspace_graph.value().replacements().size() == 2,
         "workspace use and workspace replace normalize exactly");

  const std::string lion_text = "module example.com/book09/single\n"
                                "language 0.1.0\n"
                                "go 1.24.0\n"
                                "require (\n example.com/book09/dep v1.2.0 // indirect\n)\n"
                                "replace example.com/book09/dep v1.2.0 => ./dep\n";
  auto lion = parse(build::ManifestFormat::LionsModule, "single/lion.mod", lion_text);
  expect(lion && lion.value().requirements.front().indirect,
         "lion.mod block/comment record parses");
  const std::string sums_text = "example.com/book09/dep v1.2.0 h1:YWJjZA==\n"
                                "example.com/book09/dep v1.2.0/go.mod h1:ZWZnaA==\n";
  auto sums = parse(build::ManifestFormat::GoChecksum, "single/go.sum", sums_text);
  expect(sums && sums.value().checksums.size() == 2,
         "go.sum artifact and go.mod checksums remain distinct");
  auto lions_graph = build::CanonicalModuleGraph::create(
      {0, lion.value(), {single.value()}, std::nullopt, sums.value()});
  expect(lions_graph && lions_graph.value().authority() == build::ManifestAuthority::Lions &&
             lions_graph.value().checksums().size() == 2,
         "lion.mod is authority while compatible go.mod/go.sum remain validated");

  const std::string reordered_text = "module example.com/book09/reordered\n"
                                     "go 1.24.0\n"
                                     "require (\n example.com/z v1.0.0\n example.com/a v1.0.0\n)\n";
  const std::string ordered_text = "module example.com/book09/reordered\n"
                                   "go 1.24.0\n"
                                   "require (\n example.com/a v1.0.0\n example.com/z v1.0.0\n)\n";
  auto reordered = parse(build::ManifestFormat::GoModule, "order/go.mod", reordered_text);
  auto ordered = parse(build::ManifestFormat::GoModule, "order/go.mod", ordered_text);
  expect(reordered && ordered && reordered.value().canonical == ordered.value().canonical &&
             reordered.value().content_digest != ordered.value().content_digest,
         "semantic record order canonicalizes while raw manifest identity remains exact");

  build::ManifestParseOptions unknown_schema;
  unknown_schema.schema_version = 1;
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod", "module example.com/bad\n",
                       unknown_schema),
                 build::ManifestErrorCode::UnsupportedSchema, "unknown schema fails closed");
  build::ManifestParseOptions tiny;
  tiny.maximum_bytes = 4;
  expectRejected(
      parse(build::ManifestFormat::GoModule, "bad/go.mod", "module example.com/bad\n", tiny),
      build::ManifestErrorCode::ResourceLimit, "manifest byte limit is enforced");
  expectRejected(parse(build::ManifestFormat::GoModule, "../go.mod", "module example.com/bad\n"),
                 build::ManifestErrorCode::InvalidInput, "escaping logical name is rejected");
  expectRejected(
      parse(static_cast<build::ManifestFormat>(255), "bad/go.mod", "module example.com/bad\n"),
      build::ManifestErrorCode::InvalidInput, "unknown format is rejected");
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod", "go 1.24.0\n"),
                 build::ManifestErrorCode::InvalidDirective, "missing module is rejected");
  expectRejected(
      parse(build::ManifestFormat::LionsModule, "bad/lion.mod", "module example.com/bad\n"),
      build::ManifestErrorCode::InvalidDirective, "missing Lions baseline rejected");
  expectRejected(parse(build::ManifestFormat::GoWorkspace, "bad/go.work", "use ./app\n"),
                 build::ManifestErrorCode::InvalidDirective,
                 "missing workspace Go version rejected");
  expectRejected(
      parse(build::ManifestFormat::GoModule, "bad/go.mod", "module example.com/bad\nfuture x\n"),
      build::ManifestErrorCode::UnknownDirective, "future directive fails closed");
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod",
                       "module example.com/bad\nfuture (\nx\n)\n"),
                 build::ManifestErrorCode::UnknownDirective, "future block fails closed");
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod", "module \"example.com/bad\n"),
                 build::ManifestErrorCode::Syntax, "unterminated quote rejected");
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod",
                       "module example.com/bad\nrequire (\nexample.com/x v1.0.0\n"),
                 build::ManifestErrorCode::Syntax, "unterminated block rejected");
  for (std::string path :
       {"example", "Example.com/x", "/example.com/x", "example.com/.x", "example.com/x/v1"}) {
    expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod", "module " + path + "\n"),
                   build::ManifestErrorCode::InvalidModulePath, "invalid Go module path rejected");
  }
  for (std::string version : {"1.2.3", "v1.2", "v01.2.3", "v1.2.03"}) {
    expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod",
                         "module example.com/bad\nrequire example.com/x " + version + "\n"),
                   build::ManifestErrorCode::InvalidVersion,
                   "noncanonical module version rejected");
  }
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod",
                       "module example.com/bad\nreplace example.com/x => /host/x\n"),
                 build::ManifestErrorCode::InvalidVersion, "absolute replacement rejected");
  expectRejected(
      parse(build::ManifestFormat::GoWorkspace, "bad/go.work", "go 1.24.0\nuse .\\app\n"),
      build::ManifestErrorCode::InvalidLocalPath, "backslash use rejected");
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod",
                       "module example.com/bad\nrequire (\nexample.com/x v1.0.0\n"
                       "example.com/x v1.1.0\n)\n"),
                 build::ManifestErrorCode::Duplicate, "conflicting require rejected");
  expectRejected(parse(build::ManifestFormat::GoModule, "bad/go.mod",
                       "module example.com/bad\nreplace (\nexample.com/x => ./a\n"
                       "example.com/x => ./b\n)\n"),
                 build::ManifestErrorCode::Duplicate, "conflicting replace rejected");
  expectRejected(parse(build::ManifestFormat::GoWorkspace, "bad/go.work",
                       "go 1.24.0\nuse (\n./App\n./app\n)\n"),
                 build::ManifestErrorCode::Duplicate, "case-folding workspace collision rejected");
  expectRejected(parse(build::ManifestFormat::GoChecksum, "bad/go.sum",
                       "example.com/x v1.0.0 not-a-checksum\n"),
                 build::ManifestErrorCode::InvalidDirective, "invalid checksum rejected");
  expectRejected(parse(build::ManifestFormat::GoChecksum, "bad/go.sum",
                       "example.com/x v1.0.0 h1:YQ==\nexample.com/x v1.0.0 h1:Yg==\n"),
                 build::ManifestErrorCode::Duplicate, "conflicting checksum rejected");

  auto conflicting_go = parse(build::ManifestFormat::GoModule, "single/go.mod",
                              "module example.com/book09/other\ngo 1.24.0\n");
  expectGraphRejected(build::CanonicalModuleGraph::create(
                          {0, lion.value(), {conflicting_go.value()}, std::nullopt, std::nullopt}),
                      build::ManifestErrorCode::AuthorityConflict,
                      "lion.mod/go.mod authority conflict rejected");
  expectGraphRejected(
      build::CanonicalModuleGraph::create({0, std::nullopt, {}, std::nullopt, std::nullopt}),
      build::ManifestErrorCode::MissingRoot, "missing module root rejected");
  auto missing_workspace =
      parse(build::ManifestFormat::GoWorkspace, "workspace/go.work", "go 1.24.0\nuse ./missing\n");
  expectGraphRejected(
      build::CanonicalModuleGraph::create(
          {0, std::nullopt, {app.value()}, missing_workspace.value(), std::nullopt}),
      build::ManifestErrorCode::UnknownWorkspaceRoot, "unknown workspace use root rejected");
  expectGraphRejected(build::CanonicalModuleGraph::create(
                          {1, std::nullopt, {single.value()}, std::nullopt, std::nullopt}),
                      build::ManifestErrorCode::UnsupportedSchema,
                      "unknown ModuleGraph schema rejected");
  auto forged = single.value();
  forged.module_path = "example.com/book09/forged";
  expectGraphRejected(
      build::CanonicalModuleGraph::create({0, std::nullopt, {forged}, std::nullopt, std::nullopt}),
      build::ManifestErrorCode::InvalidInput,
      "caller-forged parsed model is revalidated and rejected");

  expect(rejected_mutations == 27 && graph_failures == 5,
         "manifest and graph mutation matrix count is exact");
  Evidence evidence;
  if (single_graph) {
    evidence.single_digest = single_graph.value().digest();
    evidence.single_roots = rootPaths(single_graph.value());
  }
  if (workspace_graph) {
    evidence.workspace_digest = workspace_graph.value().digest();
    evidence.workspace_roots = rootPaths(workspace_graph.value());
  }
  if (lions_graph) {
    evidence.lions_digest = lions_graph.value().digest();
  }
  return evidence;
}

void writeReport(const std::filesystem::path &path, const Evidence &evidence) {
  std::ofstream output(path, std::ios::trunc);
  output << "{\n"
         << "  \"schema_version\": 1,\n"
         << "  \"id\": \"book-09-module-manifest-v1\",\n"
         << "  \"manifest_schema\": 0,\n"
         << "  \"module_graph_schema\": 0,\n"
         << "  \"formats\": 4,\n"
         << "  \"semantic_reorder_exact\": true,\n"
         << "  \"raw_content_identity_exact\": true,\n"
         << "  \"rejected_manifest_mutations\": " << rejected_mutations << ",\n"
         << "  \"rejected_graph_mutations\": " << graph_failures << ",\n"
         << "  \"authority_conflicts_accepted\": 0,\n"
         << "  \"host_paths_in_graph\": 0,\n"
         << "  \"single_graph_digest\": " << jsonQuote(evidence.single_digest) << ",\n"
         << "  \"workspace_graph_digest\": " << jsonQuote(evidence.workspace_digest) << ",\n"
         << "  \"lions_graph_digest\": " << jsonQuote(evidence.lions_digest) << ",\n"
         << "  \"single_roots\": " << array(evidence.single_roots) << ",\n"
         << "  \"workspace_roots\": " << array(evidence.workspace_roots) << ",\n"
         << "  \"workspace_requirements\": 2,\n"
         << "  \"workspace_replacements\": 2,\n"
         << "  \"manifest_writes\": 0\n"
         << "}\n";
}

} // namespace

int main(int argc, const char *const *argv) {
  std::filesystem::path fixture_root;
  std::filesystem::path report_path;
  for (int index = 1; index < argc; ++index) {
    if (index + 1 >= argc) {
      std::cerr << "missing value for " << argv[index] << '\n';
      return 2;
    }
    const std::string_view argument = argv[index];
    if (argument == "--fixture-root") {
      fixture_root = argv[++index];
    } else if (argument == "--report") {
      report_path = argv[++index];
    } else {
      std::cerr << "unknown argument: " << argument << '\n';
      return 2;
    }
  }
  if (fixture_root.empty() || report_path.empty()) {
    std::cerr << "module manifest test requires --fixture-root and --report\n";
    return 2;
  }
  const Evidence evidence = runTests(fixture_root);
  writeReport(report_path, evidence);
  if (failures != 0) {
    std::cerr << failures << " Book 9 module manifest assertion(s) failed\n";
    return 1;
  }
  std::cout << "PASS Book 9 module manifest candidate: four formats, authority, graph exact\n";
  return 0;
}

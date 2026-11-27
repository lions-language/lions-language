// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/DescriptorABI.h"
#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Build/LionsArchive.h"
#include "lions/Frontend/DescriptorEmission.h"
#include "lions/Frontend/SourcePackageLoader.h"
#include "lions/Runtime/Core.h"
#include "lions/Runtime/DescriptorABI.h"

#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MemoryBufferRef.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace descriptor = lions::descriptor::v1;
namespace runtime = lions::runtime;
namespace abi = lions::runtime::abi;

int failures = 0;
int rejected = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <typename Value>
void expectRejected(const lions::Result<Value, descriptor::Error> &result,
                    descriptor::ErrorCode code, std::string_view message) {
  ++rejected;
  expect(!result && result.error().code == code, message);
}

std::string id(char digit) { return std::string(64, digit); }

descriptor::Bundle fixture() {
  const std::string integer = id('1');
  const std::string pointer = id('2');
  const std::string pair = id('3');
  const std::string signature = id('4');
  const std::string aggregate_signature = id('5');
  descriptor::Bundle bundle;
  bundle.package_identity = "package-v1:example/descriptor";
  bundle.target_fingerprint = "x86_64-unknown-linux-gnu:descriptor-v1";
  bundle.pointer_size = 8;
  bundle.types = {
      {integer,
       descriptor::TypeKind::Int,
       descriptor::Comparable | descriptor::RegularMemory,
       8,
       8,
       0,
       {},
       "int",
       {},
       {},
       {},
       {},
       0,
       {},
       {}},
      {pointer,
       descriptor::TypeKind::Pointer,
       descriptor::Comparable | descriptor::DirectInterface | descriptor::RegularMemory,
       8,
       8,
       8,
       {1},
       {},
       {},
       integer,
       {},
       {},
       0,
       {},
       {}},
      {pair,
       descriptor::TypeKind::Struct,
       descriptor::Comparable | descriptor::RegularMemory | descriptor::Named,
       16,
       8,
       8,
       {1},
       "Pair",
       "example/descriptor",
       {},
       {},
       {},
       0,
       {{"P", {}, pointer, 0, 0}, {"X", {}, integer, 8, 0}},
       {}},
  };
  bundle.signatures = {{signature, pointer, {integer}, {integer}, false},
                       {aggregate_signature, {}, {pair}, {pair}, false}};
  descriptor::CallPlanRecord plan;
  plan.signature_identity = signature;
  plan.stack_bytes = 0;
  plan.panic_boundary = descriptor::PanicBoundary::Status;
  plan.parameters = {
      {pointer, descriptor::LocationKind::Register, descriptor::RegisterClass::Integer, 0, 0, 8, 8},
      {integer, descriptor::LocationKind::Register, descriptor::RegisterClass::Integer, 1, 0, 8, 8},
  };
  plan.results = {
      {integer, descriptor::LocationKind::Register, descriptor::RegisterClass::Integer, 0, 0, 8, 8},
  };
  plan.input_register_pointer_bitmap = {1, 0};
  plan.output_register_pointer_bitmap = {0};
  bundle.call_plans.push_back(std::move(plan));
  descriptor::CallPlanRecord aggregate_plan;
  aggregate_plan.signature_identity = aggregate_signature;
  aggregate_plan.stack_bytes = 32;
  aggregate_plan.panic_boundary = descriptor::PanicBoundary::Status;
  aggregate_plan.parameters = {
      {pair, descriptor::LocationKind::Stack, descriptor::RegisterClass::Integer, 0, 0, 16, 8},
  };
  aggregate_plan.results = {
      {pair, descriptor::LocationKind::Stack, descriptor::RegisterClass::Integer, 0, 16, 16, 8},
  };
  aggregate_plan.stack_pointer_bitmap = {1, 0, 1, 0};
  bundle.call_plans.push_back(std::move(aggregate_plan));
  return bundle;
}

abi::Status addAdapter(runtime::Runtime &, void *, const descriptor::CallPlanRecord &plan,
                       const void *arguments, std::size_t argument_bytes, void *results,
                       std::size_t result_bytes, bool &panicked) noexcept {
  if (plan.parameters.size() != 2U || argument_bytes < 16U || result_bytes < 8U) {
    return abi::Status::InvalidOperationFrame;
  }
  std::array<std::uint64_t, 2> input{};
  std::memcpy(input.data(), arguments, sizeof(input));
  const std::uint64_t output = input[0] + input[1];
  std::memcpy(results, &output, sizeof(output));
  panicked = false;
  return abi::Status::Ok;
}

abi::Status panicAdapter(runtime::Runtime &, void *, const descriptor::CallPlanRecord &,
                         const void *, std::size_t, void *, std::size_t, bool &panicked) noexcept {
  panicked = true;
  return abi::Status::Panic;
}

struct AggregateFrame final {
  void *pointer = nullptr;
  std::uint64_t value = 0;
};

static_assert(sizeof(AggregateFrame) == 16U);

abi::Status aggregateAdapter(runtime::Runtime &, void *,
                             const descriptor::CallPlanRecord &plan,
                             const void *arguments, std::size_t argument_bytes, void *results,
                             std::size_t result_bytes, bool &panicked) noexcept {
  if (plan.parameters.size() != 1U || plan.results.size() != 1U ||
      plan.stack_pointer_bitmap != std::vector<std::uint8_t>({1, 0, 1, 0}) ||
      argument_bytes < sizeof(AggregateFrame) || result_bytes < sizeof(AggregateFrame)) {
    return abi::Status::InvalidOperationFrame;
  }
  AggregateFrame input;
  std::memcpy(&input, arguments, sizeof(input));
  const AggregateFrame output{input.pointer, input.value + 1U};
  std::memcpy(results, &output, sizeof(output));
  panicked = false;
  return abi::Status::Ok;
}

void testNamedAnchoredRecursiveDescriptor() {
  lions::frontend::InMemoryPackageSourceProvider provider;
  expect(provider.addPackage(
             "example/recursive-descriptor",
             {{"recursive.go",
               "package recursive\n"
               "type Root struct { Value *B }\n"
               "type B struct { Value A }\n"
               "type A struct{}\n"
               "func (A) ToB() *B\n"}}),
         "named-anchored recursive descriptor fixture registers");
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  lions::frontend::SourcePackageLoader loader(sources, diagnostics, provider);
  auto loaded = loader.load("example/recursive-descriptor");
  expect(loaded && loaded.value()->isComplete() && consumer.diagnostics().empty(),
         "named-anchored recursive descriptor fixture type-checks");
  if (!loaded || !loaded.value()->isComplete())
    return;
  auto emitted = lions::frontend::DescriptorEmitterV1::emit(
      loaded.value()->model(), "package-v1:example/recursive-descriptor",
      "x86_64-unknown-linux-gnu");
  expect(static_cast<bool>(emitted),
         "descriptor projection closes structural pointer recursion through a named anchor");
  if (!emitted)
    return;
  auto decoded = descriptor::Codec::decode(
      {emitted.value().bytes.data(), emitted.value().bytes.size()});
  expect(decoded &&
             std::count_if(decoded.value().types.begin(), decoded.value().types.end(),
                           [](const descriptor::TypeRecord &type) {
                             return (type.flags & descriptor::Named) != 0U &&
                                    (type.name == "Root" || type.name == "A" || type.name == "B");
                           }) == 3,
         "recursive descriptor bundle retains all named anchors and canonical pointer records");
}

void testNamedInterfaceMethodDescriptors() {
  lions::frontend::InMemoryPackageSourceProvider provider;
  expect(provider.addPackage(
             "example/interface-descriptor",
             {{"interfaces.go",
               "package interfaces\n"
               "type Reader interface { Read(data []byte) (count int, err error) }\n"
               "type Appender interface { Append(data []byte) ([]byte, error) }\n"}}),
         "named interface descriptor fixture registers");
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  lions::frontend::SourcePackageLoader loader(sources, diagnostics, provider);
  auto loaded = loader.load("example/interface-descriptor");
  expect(loaded && loaded.value()->isComplete() && consumer.diagnostics().empty(),
         "named interface descriptor fixture type-checks");
  if (!loaded || !loaded.value()->isComplete())
    return;
  auto emitted = lions::frontend::DescriptorEmitterV1::emit(
      loaded.value()->model(), "package-v1:example/interface-descriptor",
      "x86_64-unknown-linux-gnu");
  expect(static_cast<bool>(emitted),
         "descriptor projection emits named interface method signatures");
  if (!emitted)
    return;
  auto decoded = descriptor::Codec::decode(
      {emitted.value().bytes.data(), emitted.value().bytes.size()});
  if (!decoded) {
    expect(false, "named interface descriptor bundle decodes");
    return;
  }
  std::vector<std::string> methods;
  for (const descriptor::TypeRecord &type : decoded.value().types) {
    if ((type.flags & descriptor::Named) == 0U ||
        type.package_path != "example/interface-descriptor")
      continue;
    for (const descriptor::MethodRecord &method : type.methods) {
      methods.push_back(type.name + "." + method.name);
      const auto signature = std::find_if(
          decoded.value().signatures.begin(), decoded.value().signatures.end(),
          [&](const descriptor::SignatureRecord &candidate) {
            return candidate.identity == method.signature_identity;
          });
      expect(signature != decoded.value().signatures.end() &&
                 signature->receiver_identity.empty(),
             "interface method descriptor uses a receiver-free signature");
    }
  }
  std::sort(methods.begin(), methods.end());
  expect(methods == std::vector<std::string>({"Appender.Append", "Reader.Read"}) &&
             decoded.value().signatures.size() == 3U &&
             decoded.value().call_plans.size() == 3U,
         "named interface descriptor retains both exact method/call-plan records");
}

enum class SurfaceDetails : std::uint8_t { None, Encoding, ContainerList };

int inspectArchive(std::string_view path, SurfaceDetails surface_details = SurfaceDetails::None) {
  auto archive = lions::build::LionsArchiveCodec::readFile(std::string(path));
  if (!archive) {
    std::cerr << "archive decode failed: " << archive.error().message << '\n';
    return 1;
  }
  const auto member =
      std::find_if(archive.value().model.members.begin(), archive.value().model.members.end(),
                   [](const lions::build::ArchiveMember &candidate) {
                     return candidate.kind == lions::build::ArchiveMemberKind::PrimaryObject;
                   });
  if (member == archive.value().model.members.end()) {
    std::cerr << "archive has no primary object\n";
    return 1;
  }
  llvm::StringRef object_bytes(reinterpret_cast<const char *>(member->bytes.data()),
                               member->bytes.size());
  auto object = llvm::object::ObjectFile::createObjectFile(
      llvm::MemoryBufferRef(object_bytes, "book10-foundation.o"));
  if (!object) {
    std::cerr << "primary object decode failed: " << llvm::toString(object.takeError()) << '\n';
    return 1;
  }
  std::vector<std::uint8_t> descriptor_bytes;
  std::size_t sections = 0;
  for (const llvm::object::SectionRef &section : (*object)->sections()) {
    auto name = section.getName();
    if (!name) {
      std::cerr << "object section name failed: " << llvm::toString(name.takeError()) << '\n';
      return 1;
    }
    if (*name != ".lions.desc.v1")
      continue;
    auto contents = section.getContents();
    if (!contents) {
      std::cerr << "descriptor section read failed: " << llvm::toString(contents.takeError())
                << '\n';
      return 1;
    }
    ++sections;
    descriptor_bytes.assign(contents->bytes_begin(), contents->bytes_end());
  }
  if (sections != 1U || descriptor_bytes.empty()) {
    std::cerr << "primary object does not contain exactly one descriptor v1 section\n";
    return 1;
  }
  descriptor::ReadOptions options;
  options.expected_package_identity = archive.value().model.package_identity;
  auto decoded =
      descriptor::Codec::decode({descriptor_bytes.data(), descriptor_bytes.size()}, options);
  if (!decoded) {
    std::cerr << "embedded descriptor decode failed: " << decoded.error().message << '\n';
    return 1;
  }
  runtime::DescriptorRegistryV1 registry;
  if (registry.registerBundle({descriptor_bytes.data(), descriptor_bytes.size()},
                              decoded.value().target_fingerprint) != abi::Status::Ok) {
    std::cerr << "Runtime rejected the embedded production descriptor\n";
    return 1;
  }
  if (surface_details == SurfaceDetails::Encoding) {
    const std::size_t named_interfaces = static_cast<std::size_t>(std::count_if(
        decoded.value().types.begin(), decoded.value().types.end(),
        [&](const descriptor::TypeRecord &type) {
          return type.kind == descriptor::TypeKind::Interface &&
                 (type.flags & descriptor::Named) != 0U &&
                 type.package_path == "encoding";
        }));
    std::size_t methods = 0;
    for (const descriptor::TypeRecord &type : decoded.value().types) {
      if (type.kind == descriptor::TypeKind::Interface &&
          (type.flags & descriptor::Named) != 0U && type.package_path == "encoding")
        methods += type.methods.size();
    }
    std::cout << "DESCRIPTOR-SURFACE named-interfaces=" << named_interfaces
              << " methods=" << methods
              << " signatures=" << decoded.value().signatures.size()
              << " plans=" << decoded.value().call_plans.size() << '\n';
  } else if (surface_details == SurfaceDetails::ContainerList) {
    std::set<std::string, std::less<>> named_types;
    std::set<std::string, std::less<>> fields;
    std::set<std::string, std::less<>> methods;
    for (const descriptor::TypeRecord &type : decoded.value().types) {
      if ((type.flags & descriptor::Named) == 0U ||
          type.package_path != "container/list")
        continue;
      named_types.insert(type.name);
      for (const descriptor::FieldRecord &field : type.fields)
        fields.insert(type.name + "." + field.name);
      for (const descriptor::MethodRecord &method : type.methods) {
        methods.insert(type.name + "." + method.name);
        const auto signature = std::find_if(
            decoded.value().signatures.begin(), decoded.value().signatures.end(),
            [&](const descriptor::SignatureRecord &candidate) {
              return candidate.identity == method.signature_identity;
            });
        if (signature == decoded.value().signatures.end() ||
            signature->receiver_identity.empty()) {
          std::cerr << "container/list descriptor method lacks its exact receiver signature\n";
          return 1;
        }
      }
    }
    const std::set<std::string, std::less<>> expected_types{"Element", "List"};
    const std::set<std::string, std::less<>> expected_fields{
        "Element.Value", "Element.list", "Element.next", "Element.prev", "List.len",
        "List.root"};
    const std::set<std::string, std::less<>> expected_methods{
        "Element.Next",       "Element.Prev",        "List.Back",
        "List.Front",        "List.Init",           "List.InsertAfter",
        "List.InsertBefore", "List.Len",            "List.MoveAfter",
        "List.MoveBefore",   "List.MoveToBack",     "List.MoveToFront",
        "List.PushBack",     "List.PushBackList",   "List.PushFront",
        "List.PushFrontList", "List.Remove",         "List.insert",
        "List.insertValue",  "List.lazyInit",       "List.move",
        "List.remove"};
    if (named_types != expected_types || fields != expected_fields ||
        methods != expected_methods || decoded.value().types.size() != 26U ||
        decoded.value().signatures.size() != 14U ||
        decoded.value().call_plans.size() != 14U) {
      std::cerr << "container/list descriptor surface/counts are incomplete\n";
      return 1;
    }
    std::cout << "DESCRIPTOR-LIST named-types=" << named_types.size()
              << " fields=" << fields.size() << " methods=" << methods.size()
              << " signatures=" << decoded.value().signatures.size()
              << " plans=" << decoded.value().call_plans.size() << '\n';
  } else {
    std::cout << "DESCRIPTOR fingerprint=" << decoded.value().fingerprint
              << " types=" << decoded.value().types.size()
              << " signatures=" << decoded.value().signatures.size()
              << " plans=" << decoded.value().call_plans.size() << '\n';
  }
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 3 && std::string_view(argv[1]) == "--inspect-archive") {
    return inspectArchive(argv[2]);
  }
  if (argc == 3 && std::string_view(argv[1]) == "--inspect-encoding-surface") {
    return inspectArchive(argv[2], SurfaceDetails::Encoding);
  }
  if (argc == 3 && std::string_view(argv[1]) == "--inspect-container-list-surface") {
    return inspectArchive(argv[2], SurfaceDetails::ContainerList);
  }
  testNamedAnchoredRecursiveDescriptor();
  testNamedInterfaceMethodDescriptors();
  auto encoded = descriptor::Codec::encode(fixture());
  expect(encoded && encoded.value().fingerprint.size() == 64U,
         "descriptor writer emits a v1 semantic fingerprint");
  if (!encoded)
    return 1;
  const lions::ArrayRef<std::uint8_t> bytes(encoded.value().bytes.data(),
                                            encoded.value().bytes.size());
  descriptor::ReadOptions options;
  options.expected_package_identity = "package-v1:example/descriptor";
  options.expected_target_fingerprint = "x86_64-unknown-linux-gnu:descriptor-v1";
  options.expected_fingerprint = encoded.value().fingerprint;
  auto decoded = descriptor::Codec::decode(bytes, options);
  auto reencoded = decoded ? descriptor::Codec::encode(decoded.value())
                           : descriptor::EncodeResult::failure(
                                 {descriptor::ErrorCode::InvalidInput, "decode failed"});
  expect(decoded && reencoded && reencoded.value().bytes == encoded.value().bytes &&
             decoded.value().types.size() == 3U && decoded.value().call_plans.size() == 2U,
         "descriptor writer-reader-writer is byte exact");

  auto aggregate_boundaries = fixture();
  aggregate_boundaries.types.push_back({id('5'),
                                        descriptor::TypeKind::Array,
                                        descriptor::Comparable | descriptor::RegularMemory,
                                        0,
                                        8,
                                        0,
                                        {},
                                        {},
                                        {},
                                        id('1'),
                                        {},
                                        {},
                                        0,
                                        {},
                                        {}});
  aggregate_boundaries.types.push_back({id('6'),
                                        descriptor::TypeKind::Tuple,
                                        descriptor::RegularMemory,
                                        16,
                                        8,
                                        0,
                                        {},
                                        {},
                                        {},
                                        {},
                                        {},
                                        {},
                                        0,
                                        {{"", "", id('1'), 0, 0}, {"", "", id('1'), 8, 0}},
                                        {}});
  auto encoded_boundaries = descriptor::Codec::encode(std::move(aggregate_boundaries));
  expect(encoded_boundaries && descriptor::Codec::decode({encoded_boundaries.value().bytes.data(),
                                                          encoded_boundaries.value().bytes.size()}),
         "zero-length arrays and positional tuple fields are canonical descriptors");

  std::vector<std::uint8_t> bad_version = encoded.value().bytes;
  bad_version[8] = 2;
  expectRejected(descriptor::Codec::decode({bad_version.data(), bad_version.size()}),
                 descriptor::ErrorCode::UnsupportedVersion,
                 "unknown descriptor version is rejected");
  std::vector<std::uint8_t> bad_digest = encoded.value().bytes;
  bad_digest.back() ^= 1U;
  expectRejected(descriptor::Codec::decode({bad_digest.data(), bad_digest.size()}),
                 descriptor::ErrorCode::DigestMismatch, "tampered descriptor payload is rejected");

  auto dangling = fixture();
  dangling.types.back().fields.back().type_identity = id('9');
  expectRejected(descriptor::Codec::encode(std::move(dangling)),
                 descriptor::ErrorCode::DanglingReference, "dangling field type is rejected");
  auto duplicate = fixture();
  duplicate.types.push_back(duplicate.types.front());
  expectRejected(descriptor::Codec::encode(std::move(duplicate)),
                 descriptor::ErrorCode::DuplicateRecord, "duplicate type identity is rejected");
  auto bitmap = fixture();
  bitmap.types[1].pointer_bitmap = {2};
  expectRejected(descriptor::Codec::encode(std::move(bitmap)), descriptor::ErrorCode::InvalidLayout,
                 "non-binary GC bitmap is rejected");
  auto location = fixture();
  location.call_plans.front().parameters.front().type_identity = id('1');
  expectRejected(descriptor::Codec::encode(std::move(location)),
                 descriptor::ErrorCode::InvalidCallPlan, "call location type mismatch is rejected");
  auto misplaced_array_length = fixture();
  misplaced_array_length.types.front().array_length = 1;
  expectRejected(descriptor::Codec::encode(std::move(misplaced_array_length)),
                 descriptor::ErrorCode::InvalidLayout,
                 "array length on a non-array descriptor is rejected");

  runtime::DescriptorRegistryV1 registry;
  expect(registry.registerBundle(bytes, "wrong-target") == abi::Status::InvalidDescriptor,
         "Runtime rejects a descriptor target mismatch");
  expect(registry.registerBundle(bytes, "x86_64-unknown-linux-gnu:descriptor-v1") ==
                 abi::Status::Ok &&
             registry.registerBundle(bytes, "x86_64-unknown-linux-gnu:descriptor-v1") ==
                 abi::Status::Ok,
         "Runtime registers the canonical bundle idempotently");

  runtime::Runtime runtime;
  std::array<std::uint64_t, 2> arguments{20, 22};
  std::uint64_t result = 0;
  abi::DynamicCallFrameV1 frame;
  frame.bundle_fingerprint = encoded.value().fingerprint.data();
  frame.bundle_fingerprint_size = encoded.value().fingerprint.size();
  const std::string signature = id('4');
  frame.signature_identity = signature.data();
  frame.signature_identity_size = signature.size();
  frame.arguments = arguments.data();
  frame.argument_bytes = sizeof(arguments);
  frame.results = &result;
  frame.result_bytes = sizeof(result);
  expect(registry.invoke(runtime, frame, addAdapter) == abi::Status::Ok && result == 42 &&
             !frame.panicked,
         "Runtime validates and executes the v1 dynamic-call adapter");
  frame.argument_bytes = 8;
  expect(registry.invoke(runtime, frame, addAdapter) == abi::Status::InvalidOperationFrame,
         "Runtime rejects an undersized logical argument frame");
  frame.argument_bytes = sizeof(arguments);
  expect(registry.invoke(runtime, frame, panicAdapter) == abi::Status::Panic && frame.panicked,
         "Runtime preserves the declared status panic boundary");
  AggregateFrame aggregate_arguments{&runtime, 41};
  AggregateFrame aggregate_result;
  const std::string aggregate_signature = id('5');
  frame.signature_identity = aggregate_signature.data();
  frame.arguments = &aggregate_arguments;
  frame.argument_bytes = sizeof(aggregate_arguments);
  frame.results = &aggregate_result;
  frame.result_bytes = sizeof(aggregate_result);
  expect(registry.invoke(runtime, frame, aggregateAdapter) == abi::Status::Ok &&
             aggregate_result.pointer == &runtime && aggregate_result.value == 42 &&
             !frame.panicked,
         "Runtime executes a pointer-bearing aggregate dynamic-call plan exactly");
  frame.argument_bytes = sizeof(aggregate_arguments) - 1U;
  expect(registry.invoke(runtime, frame, aggregateAdapter) == abi::Status::InvalidOperationFrame,
         "Runtime rejects an undersized aggregate dynamic-call frame");
  frame.argument_bytes = sizeof(aggregate_arguments);
  std::string missing_signature = id('9');
  frame.signature_identity = missing_signature.data();
  expect(registry.invoke(runtime, frame, addAdapter) == abi::Status::InvalidDescriptor,
         "Runtime rejects a dynamic call with an unknown signature");

  if (failures != 0)
    return 1;
  std::cout << "PASS Book 10 descriptor ABI v1: canonical codec, " << rejected
            << " codec mutations, Runtime scalar/aggregate register/invoke/panic bounds\n";
  return 0;
}

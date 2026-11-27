// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Frontend/PackageCompilation.h"
#include "lions/Frontend/SourcePackageLoader.h"

#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace frontend = lions::frontend;

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

std::size_t countText(std::string_view text, std::string_view needle) {
  std::size_t result = 0;
  for (std::size_t offset = 0; (offset = text.find(needle, offset)) != std::string_view::npos;
       offset += needle.size())
    ++result;
  return result;
}

frontend::PackageCompilationResult compile(std::string source, const std::filesystem::path &output,
                                           std::string &dumps) {
  std::filesystem::remove(output);
  const bool imports_unsafe = source.find("import \"unsafe\"") != std::string::npos;
  auto input = frontend::PackageCompilationInput::create(
      frontend::packageCompilationSchemaVersion, frontend::PackageInputMode::BuildSystem,
      "package-v1:book10/aggregate-global", "book10/aggregate-global",
      {{"global.go", std::move(source)}}, "x86_64-unknown-linux-gnu",
      frontend::OptimizationLevel::O2, output.string());
  if (!input) {
    return frontend::PackageCompilationResult::failure(input.error());
  }
  lions::SourceManager sources;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticEngine diagnostics(sources, consumer);
  frontend::PackageCompilationContext context;
  frontend::InMemoryPackageSourceProvider provider;
  if (imports_unsafe) {
    if (!provider.addPackage(
            "unsafe",
            {{"unsafe.go", "package unsafe\n"
                           "type ArbitraryType int\n"
                           "type IntegerType int\n"
                           "type Pointer *ArbitraryType\n"
                           "func Slice(ptr *ArbitraryType, len IntegerType) []ArbitraryType\n"}},
            "package-v1:unsafe")) {
      return frontend::PackageCompilationResult::failure(
          {frontend::PackageCompilationErrorCode::SemanticFailure,
           "failed to register synthetic unsafe dependency"});
    }
    frontend::SourcePackageLoader loader(sources, diagnostics, provider);
    auto dependency = loader.load("unsafe");
    if (!dependency || !dependency.value()->isComplete()) {
      return frontend::PackageCompilationResult::failure(
          {frontend::PackageCompilationErrorCode::SemanticFailure,
           "failed to type-check synthetic unsafe dependency"});
    }
    context.dependencies.push_back({"unsafe",
                                    "package-v1:unsafe",
                                    "unsafe",
                                    std::string(64, 'a'),
                                    {"Pointer", "Slice"},
                                    dependency.value()->modelPtr()});
  }
  std::ostringstream output_dumps;
  auto result =
      frontend::PackageCompiler::compile(input.value(), context, sources, diagnostics,
                                         frontend::dumpMaskFor(frontend::DumpKind::HIR) |
                                             frontend::dumpMaskFor(frontend::DumpKind::MIR),
                                         output_dumps);
  for (const lions::Diagnostic &diagnostic : consumer.diagnostics())
    output_dumps << "DIAGNOSTIC " << diagnostic.code << ": " << diagnostic.message << '\n';
  dumps = output_dumps.str();
  return result;
}

} // namespace

int main(int argc, const char *const *argv) {
  if (argc != 2) {
    std::cerr << "usage: string-slice-global-test <artifact-directory>\n";
    return 2;
  }
  const std::filesystem::path directory(argv[1]);
  std::filesystem::create_directories(directory);
  std::string dumps;
  auto positive = compile(
      "package aggregateglobal\n"
      "import \"unsafe\"\n"
      "const First = 0\n"
      "const Second = 1\n"
      "const Third = 2\n"
      "const SwitchEnabled = true\n"
      "var Names = []string{First: \"alpha\", Second: \"β\", Third: \"gamma\"}\n"
      "type Record struct { Name string; Count int; Flag bool }\n"
      "var Records = []Record{{Name: \"alpha\", Count: 7}, {Name: \"beta\", Flag: true}}\n"
      "type RuntimeState struct { List []Record; PkgMap map[int]int; Dirty bool }\n"
      "var State RuntimeState\n"
      "var Sink any\n"
      "type Word struct{}\n"
      "type EmptyInterface struct { Type *Word; Data unsafe.Pointer }\n"
      "func NoEscape(p unsafe.Pointer) unsafe.Pointer {\n"
      "  x := uintptr(p)\n"
      "  return unsafe.Pointer(x ^ 0)\n"
      "}\n"
      "func TypeWord(a any) *Word {\n"
      "  eface := *(*EmptyInterface)(unsafe.Pointer(&a))\n"
      "  return (*Word)(NoEscape(unsafe.Pointer(eface.Type)))\n"
      "}\n"
      "func WriteVarint(buf []byte, n int) int {\n"
      "  for i := 0; ; i++ {\n"
      "    b := byte(n & 0x7f)\n"
      "    n >>= 7\n"
      "    if n == 0 {\n"
      "      buf[i] = b\n"
      "      return i + 1\n"
      "    }\n"
      "    buf[i] = b | 0x80\n"
      "  }\n"
      "}\n"
      "func ArrayVarintFirst(n int) int {\n"
      "  var storage [10]byte\n"
      "  WriteVarint(storage[:], n)\n"
      "  return int(storage[0])\n"
      "}\n"
      "func SliceSpan(buf []byte, low, high int) int {\n"
      "  return len(buf[low:high])\n"
      "}\n"
      "type Node struct { Value int }\n"
      "func PointerSliceStore(values []*Node, replacement *Node) *Node {\n"
      "  values[1] = replacement\n"
      "  return values[1]\n"
      "}\n"
      "func PointerArrayWindow(values *[4]*Node, replacement *Node, low, high, maximum int) int {\n"
      "  window := values[low:high:maximum]\n"
      "  window[0] = replacement\n"
      "  return len(window)*10 + cap(window)\n"
      "}\n"
      "func PointerArrayFull(values *[4]*Node) int {\n"
      "  window := values[:]\n"
      "  return len(window)*10 + cap(window)\n"
      "}\n"
      "func NamedZeroInt(assign bool) (value int) {\n"
      "  if assign { value = 9 }\n"
      "  return\n"
      "}\n"
      "func NamedZeroBool() (value bool) { return }\n"
      "func NamedZeroString() (value string) { return }\n"
      "func NamedZeroPointer() (value *Node) { return }\n"
      "type Bitmap [1]byte\n"
      "func BitmapSet(bits *Bitmap, index int) { bits[index/8] |= byte(1) << (index%8) }\n"
      "func BitmapGet(bits *Bitmap, index int) bool { return bits[index/8]&(byte(1)<<(index%8)) != "
      "0 }\n"
      "type FunctionRecord struct { Callback func(int) bool; Flags uint32 }\n"
      "func FunctionRecordFlag(value *FunctionRecord) bool { return value.Flags&4 != 0 }\n"
      "type MethodWord struct { Value int }\n"
      "func (value *MethodWord) Pair(delta int) (int, int) { return value.Value, value.Value + "
      "delta }\n"
      "func MethodPairSecond(value *MethodWord, delta int) int { _, second := value.Pair(delta); "
      "return second }\n"
      "type BaseFlags struct { Flags uint32 }\n"
      "type PromotedFlags struct { BaseFlags }\n"
      "func PromotedFlag(value *PromotedFlags) bool { return value.Flags&4 != 0 }\n"
      "func IntegerSwitch(value int) int { switch value { case 1, 3: return 7; case 2: return 8; "
      "default: return 9 } }\n"
      "func ScopedSwitch(value int) int { switch value { case 1: item := 2; return item; case 2: "
      "item := 3; return item }; return 4 }\n"
      "func UnsafeSliceSpan(ptr *byte, n, low int) int { return len(unsafe.Slice(ptr, n)[low:]) }\n"
      "func UnsafeSliceStore(ptr *byte, n, index int, value byte) byte {\n"
      "  values := unsafe.Slice(ptr, n)\n"
      "  values[index] = value\n"
      "  return values[index]\n"
      "}\n"
      "type Pair struct { First int; Second int }\n"
      "func AggregateArrayWindow(values *[4]Pair, low, high, maximum int) int {\n"
      "  window := values[low:high:maximum]\n"
      "  first := window[0]\n"
      "  return first.First*100 + first.Second*10 + len(window) + cap(window)\n"
      "}\n"
      "func RangeArray(values *[4]int) int {\n"
      "  snapshot := *values\n"
      "  sum := 0\n"
      "  for i, value := range snapshot { sum += i*10 + value }\n"
      "  return sum\n"
      "}\n"
      "func RangePointerArray(values *[4]int) int {\n"
      "  sum := 0\n"
      "  for i, value := range values { sum += i*10 + value }\n"
      "  return sum\n"
      "}\n"
      "func RangeSlice(values []int) int {\n"
      "  sum := 0\n"
      "  for i, value := range values { sum += i*10 + value }\n"
      "  return sum\n"
      "}\n"
      "func PrintProbe(value int) { print(\"value=\", value); println() }\n"
      "func MakeBytes(n int) int {\n"
      "  return len(make([]byte, n))\n"
      "}\n"
      "func AppendProbe(b []byte, first, second byte) int {\n"
      "  out := append(b, first, second)\n"
      "  return len(out)*10000 + int(out[0])*100 + int(out[len(b)]) + int(out[len(out)-1])\n"
      "}\n"
      "type Name struct { Bytes *byte }\n"
      "func NewNameLite(n string) Name {\n"
      "  var nameLen [10]byte\n"
      "  nameLenLen := WriteVarint(nameLen[:], len(n))\n"
      "  b := make([]byte, 1 + nameLenLen + len(n))\n"
      "  b[0] = byte(nameLenLen)\n"
      "  copy(b[1:], nameLen[:nameLenLen])\n"
      "  copy(b[1+nameLenLen:], n)\n"
      "  return Name{Bytes: &b[0]}\n"
      "}\n"
      "type AllocWord struct { Value int; Flag uint32 }\n"
      "func NewAllocWord(value int) *AllocWord {\n"
      "  allocated := new(AllocWord)\n"
      "  allocated.Value = value\n"
      "  return allocated\n"
      "}\n"
      "func NewAllocWordLiteral(value int) *AllocWord {\n"
      "  return &AllocWord{Value: value}\n"
      "}\n"
      "func Identity[T any](value T) T { return value }\n"
      "func UseSwitch(goarch string) bool {\n"
      "  if !SwitchEnabled { return false }\n"
      "  switch goarch {\n"
      "  case \"amd64\", \"arm64\": return true\n"
      "  default: return false\n"
      "  }\n"
      "}\n"
      "func Marker() int { return 42 }\n",
      directory / "book10-string-slice-global.o", dumps);
  expect(positive && positive.value().ordered_sources == std::vector<std::string>{"global.go"} &&
             positive.value().body_symbols.size() == 34U &&
             dumps.find("executable-global") != std::string::npos &&
             dumps.find("initializer=3 elements=3") != std::string::npos &&
             dumps.find("initializer=4 elements=3") != std::string::npos &&
             dumps.find("initializer=4 elements=2") != std::string::npos &&
             std::filesystem::exists(directory / "book10-string-slice-global.o"),
         "checked []string and []struct globals reach HIR, MIR, and production object publication");
  if (!positive)
    std::cerr << "POSITIVE ERROR: " << positive.error().message << '\n' << dumps;

  std::string map_projection_dumps;
  auto map_projection =
      compile("package aggregateglobal\n"
              "type MapState struct { Values map[int]int }\n"
              "var MapGlobal MapState\n"
              "func Register(pkgid int) int {\n"
              "  if pkgid != -1 {\n"
              "    if MapGlobal.Values == nil { MapGlobal.Values = make(map[int]int) }\n"
              "    if _, ok := MapGlobal.Values[pkgid]; ok { return 0 }\n"
              "    MapGlobal.Values[pkgid] = 7\n"
              "  }\n"
              "  return 1\n"
              "}\n"
              "func MapWorkflow() int {\n"
              "  values := make(map[int]int)\n"
              "  values[7] = 41\n"
              "  values[9] = 43\n"
              "  before := len(values)\n"
              "  delete(values, 5)\n"
              "  missing := len(values)\n"
              "  delete(values, 7)\n"
              "  afterDelete := len(values)\n"
              "  clear(values)\n"
              "  afterClear := len(values)\n"
              "  return before*1000 + missing*100 + afterDelete*10 + afterClear\n"
              "}\n"
              "func MapDeleteDynamic(key int) int {\n"
              "  values := make(map[int]int)\n"
              "  values[7] = 41\n"
              "  delete(values, key)\n"
              "  return len(values)\n"
              "}\n"
              "func NilMapBuiltins() int {\n"
              "  var values map[int]int\n"
              "  delete(values, 7)\n"
              "  clear(values)\n"
              "  return len(values)\n"
              "}\n"
              "func MapLenInput(values map[int]int) int { return len(values) }\n"
              "func MapDeleteInput(values map[int]int, key int) { delete(values, key) }\n"
              "func MapClearInput(values map[int]int) { clear(values) }\n"
              "func MapRangeInput(values map[int]int) int {\n"
              "  count := 0\n"
              "  checksum := 0\n"
              "  for key, value := range values { count++; checksum += key*100 + value }\n"
              "  return count*100000 + checksum\n"
              "}\n"
              "func MapRangeKeys(values map[int]int) int {\n"
              "  checksum := 0\n"
              "  for key := range values { checksum += key }\n"
              "  return checksum\n"
              "}\n"
              "func MapRangeBreak(values map[int]int) int {\n"
              "  count := 0\n"
              "  for key := range values { count += key*0 + 1; break }\n"
              "  return count\n"
              "}\n"
              "func MapRangeContinue(values map[int]int) int {\n"
              "  count := 0\n"
              "  checksum := 0\n"
              "  for key, value := range values {\n"
              "    if key == 5 { continue }\n"
              "    count++; checksum += key*100 + value\n"
              "  }\n"
              "  return count*100000 + checksum\n"
              "}\n"
              "func MapRangeBuild() int {\n"
              "  values := make(map[int]int)\n"
              "  values[0] = 10; values[1] = 11; values[2] = 12; values[3] = 13\n"
              "  values[4] = 14; values[5] = 15; values[6] = 16; values[7] = 17\n"
              "  values[8] = 18; values[9] = 19; values[10] = 20; values[11] = 21\n"
              "  count := 0\n"
              "  checksum := 0\n"
              "  for key, value := range values { count++; checksum += key*100 + value }\n"
              "  return count*100000 + checksum\n"
              "}\n"
              "func MapRangeMutation(values map[int]int) int {\n"
              "  count := 0\n"
              "  checksum := 0\n"
              "  for key, value := range values {\n"
              "    if key == 2 { delete(values, 5); values[9] = 91; values[11] = 110 }\n"
              "    count++\n"
              "    checksum += key*100 + value\n"
              "  }\n"
              "  return count*100000 + checksum\n"
              "}\n",
              directory / "book10-map-selector-body.o", map_projection_dumps);
  expect(map_projection && map_projection.value().body_symbols.size() == 13U &&
             map_projection_dumps.find("MapMakeManaged.v2") != std::string::npos &&
             map_projection_dumps.find("MapLookup.v1") != std::string::npos &&
             map_projection_dumps.find("MapInsert.v1") != std::string::npos &&
             map_projection_dumps.find("MapLength.v1") != std::string::npos &&
             map_projection_dumps.find("MapDelete.v1") != std::string::npos &&
             map_projection_dumps.find("MapClear.v1") != std::string::npos &&
             countText(map_projection_dumps, "Runtime MapRangeNext.v2") == 6U &&
             std::filesystem::exists(directory / "book10-map-selector-body.o"),
         "map make/lookup/insert/len/delete/clear/mutation-safe range and constant-key "
         "materialization reach production object");
  if (!map_projection)
    std::cerr << "MAP PROJECTION ERROR: " << map_projection.error().message << '\n'
              << map_projection_dumps;

  std::string slice_clear_dumps;
  auto slice_clear =
      compile("package aggregateglobal\n"
              "type ClearNode struct { Value int }\n"
              "func ClearInts(values []int) int { clear(values); return len(values) }\n"
              "func ClearPointers(values []*ClearNode) int { clear(values); return len(values) }\n",
              directory / "book10-slice-clear-body.o", slice_clear_dumps);
  expect(slice_clear && slice_clear.value().body_symbols.size() == 2U &&
             slice_clear_dumps.find("SliceClear.v1") != std::string::npos &&
             std::filesystem::exists(directory / "book10-slice-clear-body.o"),
         "scalar and pointer-bearing slice clear reach the production provider edge");
  if (!slice_clear)
    std::cerr << "SLICE CLEAR ERROR: " << slice_clear.error().message << '\n' << slice_clear_dumps;

  std::string sparse_dumps;
  auto sparse = compile("package aggregateglobal\n"
                        "var Names = []string{0: \"alpha\", 2: \"gamma\"}\n"
                        "func Marker() int { return 42 }\n",
                        directory / "book10-string-slice-sparse.o", sparse_dumps);
  expect(!sparse && sparse.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-string-slice-sparse.o"),
         "sparse keyed string slice fails closed before object publication");

  std::string dynamic_dumps;
  auto dynamic = compile("package aggregateglobal\n"
                         "func makeName() string { return \"dynamic\" }\n"
                         "var Names = []string{0: makeName()}\n"
                         "func Marker() int { return 42 }\n",
                         directory / "book10-string-slice-dynamic.o", dynamic_dumps);
  expect(!dynamic && dynamic.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-string-slice-dynamic.o"),
         "non-constant string slice fails closed before object publication");

  std::string duplicate_dumps;
  auto duplicate = compile("package aggregateglobal\n"
                           "var Names = []string{0: \"alpha\", 0: \"again\"}\n"
                           "func Marker() int { return 42 }\n",
                           directory / "book10-string-slice-duplicate.o", duplicate_dumps);
  expect(!duplicate &&
             duplicate.error().code == frontend::PackageCompilationErrorCode::SemanticFailure &&
             !std::filesystem::exists(directory / "book10-string-slice-duplicate.o"),
         "duplicate keyed string slice is rejected by checked semantics");

  std::string method_interface_dumps;
  auto method_interface =
      compile("package aggregateglobal\n"
              "type Value interface { Get() int }\n"
              "var Unsupported Value\n"
              "func Marker() int { return 42 }\n",
              directory / "book10-method-interface-global.o", method_interface_dumps);
  expect(!method_interface &&
             method_interface.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-method-interface-global.o"),
         "method-bearing interface global fails closed before descriptor-backed support");

  std::string unsupported_conversion_dumps;
  auto unsupported_conversion =
      compile("package aggregateglobal\n"
              "func Unsupported(value int) string { return string(value) }\n",
              directory / "book10-unsupported-conversion.o", unsupported_conversion_dumps);
  expect(!unsupported_conversion &&
             unsupported_conversion.error().code ==
                 frontend::PackageCompilationErrorCode::MIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-conversion.o"),
         "checked but unimplemented string conversion fails closed before object publication");

  std::string unsupported_switch_dumps;
  auto unsupported_switch =
      compile("package aggregateglobal\n"
              "func Unsupported(value, dynamic string) bool {\n"
              "  switch value { case dynamic: return true }\n"
              "  return false\n"
              "}\n",
              directory / "book10-unsupported-string-switch.o", unsupported_switch_dumps);
  expect(!unsupported_switch &&
             unsupported_switch.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-string-switch.o"),
         "nonconstant string switch case fails closed before object publication");

  std::string unsupported_aggregate_dumps;
  auto unsupported_aggregate =
      compile("package aggregateglobal\n"
              "type UnsupportedAggregate struct { Values []float64 }\n"
              "func (value *UnsupportedAggregate) BadMethod() int { return len(value.Values) }\n",
              directory / "book10-unsupported-aggregate.o", unsupported_aggregate_dumps);
  expect(!unsupported_aggregate &&
             unsupported_aggregate.error().code ==
                 frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-aggregate.o"),
         "method receiver fields outside the executable subset fail closed");

  std::string unsupported_slice_dumps;
  auto unsupported_slice =
      compile("package aggregateglobal\n"
              "func UnsupportedSlice(values []float64) int { return 0 }\n",
              directory / "book10-unsupported-slice.o", unsupported_slice_dumps);
  expect(!unsupported_slice &&
             unsupported_slice.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-slice.o"),
         "runtime slices with unimplemented element layout fail closed");

  std::string unsupported_array_dumps;
  auto unsupported_array =
      compile("package aggregateglobal\n"
              "func UnsupportedArray() int { var empty [0]byte; return len(empty) }\n",
              directory / "book10-unsupported-array.o", unsupported_array_dumps);
  expect(!unsupported_array &&
             unsupported_array.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-array.o"),
         "fixed arrays outside the executable length bounds fail closed");

  std::string three_index_dumps;
  auto three_index = compile("package aggregateglobal\n"
                             "func ThreeIndex(values []byte, low, high, maximum int) int {\n"
                             "  window := values[low:high:maximum]\n"
                             "  return len(window)*10 + cap(window)\n"
                             "}\n",
                             directory / "book10-three-index.o", three_index_dumps);
  expect(three_index && three_index.value().body_symbols.size() == 1U &&
             std::filesystem::exists(directory / "book10-three-index.o"),
         "checked three-index byte slice and cap reach object publication");

  std::string variadic_append_dumps;
  auto variadic_append =
      compile("package aggregateglobal\n"
              "func AppendExpanded(destination, source []byte) int {\n"
              "  result := append(destination, source...)\n"
              "  checksum := 0\n"
              "  for _, value := range result { checksum = checksum*10 + int(value) }\n"
              "  return len(result)*1000000 + cap(result)*10000 + checksum\n"
              "}\n"
              "func CopyOverlap(destination, source []byte) int {\n"
              "  return copy(destination, source)\n"
              "}\n"
              "func CopyIntOverlap(destination, source []int) int {\n"
              "  return copy(destination, source)\n"
              "}\n"
              "func AppendExpandedInts(destination, source []int) int {\n"
              "  result := append(destination, source...)\n"
              "  checksum := 0\n"
              "  for _, value := range result { checksum = checksum*10 + value }\n"
              "  return len(result)*1000000 + cap(result)*10000 + checksum\n"
              "}\n"
              "func AppendExpandedString(destination []byte, source string) int {\n"
              "  result := append(destination, source...)\n"
              "  checksum := 0\n"
              "  for _, value := range result { checksum = checksum*10 + int(value) }\n"
              "  return len(result)*1000000 + cap(result)*10000 + checksum\n"
              "}\n"
              "type PointerElement struct { Next *PointerElement; Value int }\n"
              "func AppendExpandedPointers(destination, source []PointerElement) int {\n"
              "  result := append(destination, source...)\n"
              "  checksum := 0\n"
              "  for _, value := range result { checksum = checksum*10 + value.Value }\n"
              "  return len(result)*1000000 + cap(result)*10000 + checksum\n"
              "}\n"
              "func CopyPointerOverlap(destination, source []PointerElement) int {\n"
              "  return copy(destination, source)\n"
              "}\n",
              directory / "book10-variadic-append.o", variadic_append_dumps);
  expect(variadic_append && variadic_append.value().body_symbols.size() == 7U &&
             countText(variadic_append_dumps, "Runtime SliceCopy.v1") == 2U &&
             std::filesystem::exists(directory / "book10-variadic-append.o"),
         "scalar copy lowers natively while pointer-bearing variadic append/copy retain the "
         "provider edge");

  std::string unsupported_pointer_variadic_dumps;
  auto unsupported_pointer_variadic = compile(
      "package aggregateglobal\n"
      "func UnsupportedStringVariadic(destination, source []string) []string {\n"
      "  return append(destination, source...)\n"
      "}\n",
      directory / "book10-unsupported-pointer-variadic.o", unsupported_pointer_variadic_dumps);
  expect(!unsupported_pointer_variadic &&
             unsupported_pointer_variadic.error().code ==
                 frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-pointer-variadic.o"),
         "string-element variadic append remains fail closed outside this typed-copy slice");

  std::string dynamic_struct_dumps;
  auto dynamic_struct = compile("package aggregateglobal\n"
                                "type Record struct { Name string; Count int; Flag bool }\n"
                                "func dynamicName() string { return \"dynamic\" }\n"
                                "var Records = []Record{{Name: dynamicName()}}\n",
                                directory / "book10-dynamic-struct-slice.o", dynamic_struct_dumps);
  expect(!dynamic_struct &&
             dynamic_struct.error().code == frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-dynamic-struct-slice.o"),
         "dynamic struct-slice field fails closed before object publication");

  std::string unknown_struct_field_dumps;
  auto unknown_struct_field =
      compile("package aggregateglobal\n"
              "type Record struct { Name string }\n"
              "var Records = []Record{{Missing: \"x\"}}\n",
              directory / "book10-unknown-struct-field.o", unknown_struct_field_dumps);
  expect(!unknown_struct_field &&
             unknown_struct_field.error().code ==
                 frontend::PackageCompilationErrorCode::SemanticFailure &&
             !std::filesystem::exists(directory / "book10-unknown-struct-field.o"),
         "elided struct literal unknown field is rejected by checked semantics");

  std::string duplicate_struct_field_dumps;
  auto duplicate_struct_field =
      compile("package aggregateglobal\n"
              "type Record struct { Name string }\n"
              "var Records = []Record{{Name: \"x\", Name: \"y\"}}\n",
              directory / "book10-duplicate-struct-field.o", duplicate_struct_field_dumps);
  expect(!duplicate_struct_field &&
             duplicate_struct_field.error().code ==
                 frontend::PackageCompilationErrorCode::SemanticFailure &&
             !std::filesystem::exists(directory / "book10-duplicate-struct-field.o"),
         "elided struct literal duplicate field is rejected by checked semantics");

  std::string nested_map_value_dumps;
  auto nested_map_value =
      compile("package aggregateglobal\n"
              "type BadState struct { Values map[int][]int }\n"
              "var State BadState\n"
              "func Marker() int { return 42 }\n",
              directory / "book10-nested-map-value.o", nested_map_value_dumps);
  expect(nested_map_value &&
             std::filesystem::exists(directory / "book10-nested-map-value.o"),
         "nested slice map values preserve their recursive descriptor layout");

  std::string pointer_slice_make_dumps;
  auto pointer_slice_make =
      compile("package aggregateglobal\n"
              "func PointerSliceMake(n int) []*int { return make([]*int, n) }\n",
              directory / "book10-pointer-slice-make.o", pointer_slice_make_dumps);
  expect(pointer_slice_make && std::filesystem::exists(directory / "book10-pointer-slice-make.o"),
         "make of a pointer-bearing slice uses descriptor-aware allocation");

  std::string unsupported_empty_new_dumps;
  auto unsupported_empty_new =
      compile("package aggregateglobal\n"
              "func UnsupportedEmptyNew() *struct{} { return new(struct{}) }\n",
              directory / "book10-unsupported-empty-new.o", unsupported_empty_new_dumps);
  expect(!unsupported_empty_new &&
             unsupported_empty_new.error().code ==
                 frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-empty-new.o"),
         "new of a zero-sized aggregate fails closed before exact layout support");

  std::string unsupported_unsafe_slice_dumps;
  auto unsupported_unsafe_slice =
      compile("package aggregateglobal\n"
              "import \"unsafe\"\n"
              "func UnsupportedUnsafeSlice(value *[1]int, n int) [][1]int {\n"
              "  return unsafe.Slice(value, n)\n"
              "}\n",
              directory / "book10-unsupported-unsafe-slice.o", unsupported_unsafe_slice_dumps);
  expect(!unsupported_unsafe_slice &&
             unsupported_unsafe_slice.error().code ==
                 frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-unsafe-slice.o"),
         "unsafe.Slice with an unrepresentable exact element type fails closed");

  std::string unsupported_range_source_dumps;
  auto unsupported_range_source =
      compile("package aggregateglobal\n"
              "func UnsupportedRange(value string) int {\n"
              "  total := 0\n"
              "  for _, item := range value { total += int(item) }\n"
              "  return total\n"
              "}\n",
              directory / "book10-unsupported-range-source.o", unsupported_range_source_dumps);
  expect(!unsupported_range_source &&
             unsupported_range_source.error().code ==
                 frontend::PackageCompilationErrorCode::HIRFailure &&
             !std::filesystem::exists(directory / "book10-unsupported-range-source.o"),
         "string range fails closed before UTF-8 iteration semantics are represented");

  std::string invalid_range_arity_dumps;
  auto invalid_range_arity =
      compile("package aggregateglobal\n"
              "func InvalidRangeArity(values []int) {\n"
              "  for first, second, third := range values { _, _, _ = first, second, third }\n"
              "}\n",
              directory / "book10-invalid-range-arity.o", invalid_range_arity_dumps);
  expect(!invalid_range_arity &&
             (invalid_range_arity.error().code ==
                  frontend::PackageCompilationErrorCode::ParseFailure ||
              invalid_range_arity.error().code ==
                  frontend::PackageCompilationErrorCode::SemanticFailure) &&
             !std::filesystem::exists(directory / "book10-invalid-range-arity.o"),
         "range clauses with more than two bindings are rejected by the checked frontend");

  if (failures != 0)
    return 1;
  std::cout
      << "PRODUCED Book 10 aggregate/pointer/string fixture: keyed=3 struct-records=2 "
         "aggregate-map-global=1 map-builtins=6 map-range=5 slice-clear=2 empty-interface=1 "
         "noescape=1 "
         "typeword=1 varints=4 array-slices=4 reslices=1 pointer-slices=2 pointer-array-index=3 "
         "aggregate-array=1 named-result-zero=5 opaque-function-layout=1 unsafe-slice=6 "
         "direct-method=2 multi-result=1 promoted-field=1 integer-switch=5 shadow-scope=3 "
         "three-index=2 ranges=5 debug-print=3 cap=3 make-copy=1 append=2 expanded-append=4 "
         "overlap-copy=1 typed-overlap-copy=1 new-object=2 switches=2 negatives=17\n";
  return 0;
}

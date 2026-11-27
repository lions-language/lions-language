#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Compile, inspect, link, and run the Book 10 keyed []string global fixture."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


def run(command):
    return subprocess.run([str(item) for item in command], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--llvm-objdump", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        artifact.mkdir(parents=True, exist_ok=True)
        produced = run([arguments.producer.resolve(), artifact])
        require(produced.returncode == 0 and
                "PRODUCED Book 10 aggregate/pointer/string fixture: keyed=3 struct-records=2 aggregate-map-global=1 map-builtins=6 map-range=5 slice-clear=2 empty-interface=1 noescape=1 typeword=1 varints=4 array-slices=4 reslices=1 pointer-slices=2 pointer-array-index=3 aggregate-array=1 named-result-zero=5 opaque-function-layout=1 unsafe-slice=6 direct-method=2 multi-result=1 promoted-field=1 integer-switch=5 shadow-scope=3 three-index=2 ranges=5 debug-print=3 cap=3 make-copy=1 append=2 expanded-append=4 overlap-copy=1 typed-overlap-copy=1 new-object=2 switches=2 negatives=17" in produced.stdout,
                "string-slice producer failed: " + produced.stdout + produced.stderr)
        object_path = artifact / "book10-string-slice-global.o"
        require(object_path.read_bytes()[:4] == b"\x7fELF", "producer did not emit ELF")
        inspected = run([
            arguments.llvm_readobj.resolve(), "--symbols", "--relocations", object_path,
        ])
        names_symbol = "lions$book10$2Faggregate$2Dglobal$2ENames"
        sink_symbol = "lions$book10$2Faggregate$2Dglobal$2ESink"
        state_symbol = "lions$book10$2Faggregate$2Dglobal$2EState"
        noescape_symbol = "lions$book10$2Faggregate$2Dglobal$2ENoEscape"
        typeword_symbol = "lions$book10$2Faggregate$2Dglobal$2ETypeWord"
        varint_symbol = "lions$book10$2Faggregate$2Dglobal$2EWriteVarint"
        array_varint_symbol = "lions$book10$2Faggregate$2Dglobal$2EArrayVarintFirst"
        slice_span_symbol = "lions$book10$2Faggregate$2Dglobal$2ESliceSpan"
        pointer_slice_symbol = "lions$book10$2Faggregate$2Dglobal$2EPointerSliceStore"
        pointer_array_window_symbol = "lions$book10$2Faggregate$2Dglobal$2EPointerArrayWindow"
        pointer_array_full_symbol = "lions$book10$2Faggregate$2Dglobal$2EPointerArrayFull"
        named_zero_int_symbol = "lions$book10$2Faggregate$2Dglobal$2ENamedZeroInt"
        named_zero_bool_symbol = "lions$book10$2Faggregate$2Dglobal$2ENamedZeroBool"
        named_zero_string_symbol = "lions$book10$2Faggregate$2Dglobal$2ENamedZeroString"
        named_zero_pointer_symbol = "lions$book10$2Faggregate$2Dglobal$2ENamedZeroPointer"
        bitmap_set_symbol = "lions$book10$2Faggregate$2Dglobal$2EBitmapSet"
        bitmap_get_symbol = "lions$book10$2Faggregate$2Dglobal$2EBitmapGet"
        function_record_flag_symbol = "lions$book10$2Faggregate$2Dglobal$2EFunctionRecordFlag"
        unsafe_slice_span_symbol = "lions$book10$2Faggregate$2Dglobal$2EUnsafeSliceSpan"
        unsafe_slice_store_symbol = "lions$book10$2Faggregate$2Dglobal$2EUnsafeSliceStore"
        aggregate_array_symbol = "lions$book10$2Faggregate$2Dglobal$2EAggregateArrayWindow"
        method_pair_symbol = "lions$book10$2Faggregate$2Dglobal$2EMethodPairSecond"
        promoted_flag_symbol = "lions$book10$2Faggregate$2Dglobal$2EPromotedFlag"
        integer_switch_symbol = "lions$book10$2Faggregate$2Dglobal$2EIntegerSwitch"
        scoped_switch_symbol = "lions$book10$2Faggregate$2Dglobal$2EScopedSwitch"
        range_array_symbol = "lions$book10$2Faggregate$2Dglobal$2ERangeArray"
        range_pointer_array_symbol = "lions$book10$2Faggregate$2Dglobal$2ERangePointerArray"
        range_slice_symbol = "lions$book10$2Faggregate$2Dglobal$2ERangeSlice"
        print_probe_symbol = "lions$book10$2Faggregate$2Dglobal$2EPrintProbe"
        make_bytes_symbol = "lions$book10$2Faggregate$2Dglobal$2EMakeBytes"
        append_probe_symbol = "lions$book10$2Faggregate$2Dglobal$2EAppendProbe"
        new_name_symbol = "lions$book10$2Faggregate$2Dglobal$2ENewNameLite"
        new_alloc_word_symbol = "lions$book10$2Faggregate$2Dglobal$2ENewAllocWord"
        new_alloc_word_literal_symbol = "lions$book10$2Faggregate$2Dglobal$2ENewAllocWordLiteral"
        switch_symbol = "lions$book10$2Faggregate$2Dglobal$2EUseSwitch"
        marker_symbol = "lions$book10$2Faggregate$2Dglobal$2EMarker"
        require(inspected.returncode == 0 and names_symbol in inspected.stdout and
                sink_symbol in inspected.stdout and state_symbol in inspected.stdout and
                noescape_symbol in inspected.stdout and
                typeword_symbol in inspected.stdout and
                varint_symbol in inspected.stdout and
                array_varint_symbol in inspected.stdout and
                slice_span_symbol in inspected.stdout and
                pointer_slice_symbol in inspected.stdout and
                pointer_array_window_symbol in inspected.stdout and
                pointer_array_full_symbol in inspected.stdout and
                named_zero_int_symbol in inspected.stdout and
                named_zero_bool_symbol in inspected.stdout and
                named_zero_string_symbol in inspected.stdout and
                named_zero_pointer_symbol in inspected.stdout and
                bitmap_set_symbol in inspected.stdout and
                bitmap_get_symbol in inspected.stdout and
                function_record_flag_symbol in inspected.stdout and
                unsafe_slice_span_symbol in inspected.stdout and
                unsafe_slice_store_symbol in inspected.stdout and
                aggregate_array_symbol in inspected.stdout and
                method_pair_symbol in inspected.stdout and
                promoted_flag_symbol in inspected.stdout and
                integer_switch_symbol in inspected.stdout and
                scoped_switch_symbol in inspected.stdout and
                range_array_symbol in inspected.stdout and
                range_pointer_array_symbol in inspected.stdout and
                range_slice_symbol in inspected.stdout and
                print_probe_symbol in inspected.stdout and
                make_bytes_symbol in inspected.stdout and
                append_probe_symbol in inspected.stdout and
                new_name_symbol in inspected.stdout and
                new_alloc_word_symbol in inspected.stdout and
                new_alloc_word_literal_symbol in inspected.stdout and
                switch_symbol in inspected.stdout and
                marker_symbol in inspected.stdout and
                inspected.stdout.count(
                    "R_X86_64_PLT32 lions.rt.v2.slice_make_pointer_free") == 3 and
                inspected.stdout.count("R_X86_64_PLT32 lions.rt.v0.allocate") == 2 and
                "lions.rt.v1.go_panic" in inspected.stdout and
                "lions.rt.v1.debug_print" in inspected.stdout,
                "ELF lost the aggregate global or marker symbol")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "production object retained an llvm.trap instruction")

        variadic_object_path = artifact / "book10-variadic-append.o"
        require(variadic_object_path.read_bytes()[:4] == b"\x7fELF",
                "variadic append producer did not emit ELF")
        variadic_symbols = {
            "append": "lions$book10$2Faggregate$2Dglobal$2EAppendExpanded",
            "copy": "lions$book10$2Faggregate$2Dglobal$2ECopyOverlap",
            "copy_ints": "lions$book10$2Faggregate$2Dglobal$2ECopyIntOverlap",
            "append_ints": "lions$book10$2Faggregate$2Dglobal$2EAppendExpandedInts",
            "append_string": "lions$book10$2Faggregate$2Dglobal$2EAppendExpandedString",
            "append_pointers": "lions$book10$2Faggregate$2Dglobal$2EAppendExpandedPointers",
            "copy_pointers": "lions$book10$2Faggregate$2Dglobal$2ECopyPointerOverlap",
        }
        variadic_inspected = run([
            arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
            variadic_object_path,
        ])
        require(variadic_inspected.returncode == 0 and
                all(name in variadic_inspected.stdout for name in variadic_symbols.values()) and
                variadic_inspected.stdout.count(
                    "R_X86_64_PLT32 lions.rt.v0.allocate") == 1 and
                variadic_inspected.stdout.count(
                    "R_X86_64_PLT32 lions.rt.v2.slice_make_pointer_free") == 3 and
                variadic_inspected.stdout.count(
                    "R_X86_64_PLT32 lions.rt.v1.go_panic") == 25 and
                variadic_inspected.stdout.count(
                    "R_X86_64_PLT32 lions.rt.v1.slice_copy") == 2 and
                variadic_inspected.stdout.count(
                    "R_X86_64_PLT32 lions.rt.v0.typed_copy") == 1,
                "variadic append object lost a body symbol or exact provider relocation")
        variadic_disassembled = run([
            arguments.llvm_objdump.resolve(), "--disassemble", variadic_object_path,
        ])
        require(variadic_disassembled.returncode == 0 and
                "ud2" not in variadic_disassembled.stdout,
                "variadic append object retained an llvm.trap instruction")

        map_object_path = artifact / "book10-map-selector-body.o"
        require(map_object_path.read_bytes()[:4] == b"\x7fELF",
                "map builtin producer did not emit ELF")
        map_symbols = {
            "register": "lions$book10$2Faggregate$2Dglobal$2ERegister",
            "global": "lions$book10$2Faggregate$2Dglobal$2EMapGlobal",
            "workflow": "lions$book10$2Faggregate$2Dglobal$2EMapWorkflow",
            "dynamic_delete": "lions$book10$2Faggregate$2Dglobal$2EMapDeleteDynamic",
            "nil_builtins": "lions$book10$2Faggregate$2Dglobal$2ENilMapBuiltins",
            "len_input": "lions$book10$2Faggregate$2Dglobal$2EMapLenInput",
            "delete_input": "lions$book10$2Faggregate$2Dglobal$2EMapDeleteInput",
            "clear_input": "lions$book10$2Faggregate$2Dglobal$2EMapClearInput",
            "range_input": "lions$book10$2Faggregate$2Dglobal$2EMapRangeInput",
            "range_keys": "lions$book10$2Faggregate$2Dglobal$2EMapRangeKeys",
            "range_break": "lions$book10$2Faggregate$2Dglobal$2EMapRangeBreak",
            "range_continue": "lions$book10$2Faggregate$2Dglobal$2EMapRangeContinue",
            "range_build": "lions$book10$2Faggregate$2Dglobal$2EMapRangeBuild",
            "range_mutation": "lions$book10$2Faggregate$2Dglobal$2EMapRangeMutation",
        }
        map_inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                             map_object_path])
        expected_map_relocations = {
            # Register returns/stores its map and must retain the managed path.
            # The three workflow-local maps are proven non-escaping and must
            # pair compiler-owned stack construction with explicit destruction.
            "lions.rt.v2.map_make": 1,
            "lions.rt.v2.map_make_stack": 3,
            "lions.rt.v1.map_destroy_stack": 3,
            "lions.rt.v7.map_lookup_fast64x64": 1,
            "lions.rt.v5.map_assign_fast64": 3,
            "lions.rt.v6.map_assign_fast64_trusted": 12,
            "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range": 3,
            "lions.rt.v2.map_length": 7,
            "lions.rt.v1.map_delete": 3,
            "lions.rt.v6.map_delete_fast64_trusted": 3,
            "lions.rt.v1.map_clear": 3,
            "lions.rt.v3.map_range_next": 11,
            "lions.rt.v1.go_panic": 14,
        }
        require(map_inspected.returncode == 0 and
                all(name in map_inspected.stdout for name in map_symbols.values()) and
                all(len(re.findall(re.escape(name) + r"(?![A-Za-z0-9_.])",
                                   map_inspected.stdout)) == count + 1
                    for name, count in expected_map_relocations.items()),
                "map builtin object lost a body/global symbol or exact provider relocation")
        map_disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble",
                                map_object_path])
        require(map_disassembled.returncode == 0 and "ud2" not in map_disassembled.stdout,
                "map builtin object retained an llvm.trap instruction")

        slice_clear_object_path = artifact / "book10-slice-clear-body.o"
        require(slice_clear_object_path.read_bytes()[:4] == b"\x7fELF",
                "slice-clear producer did not emit ELF")
        slice_clear_symbols = {
            "ints": "lions$book10$2Faggregate$2Dglobal$2EClearInts",
            "pointers": "lions$book10$2Faggregate$2Dglobal$2EClearPointers",
        }
        slice_clear_inspected = run([
            arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
            slice_clear_object_path,
        ])
        require(slice_clear_inspected.returncode == 0 and
                all(name in slice_clear_inspected.stdout
                    for name in slice_clear_symbols.values()) and
                slice_clear_inspected.stdout.count("lions.rt.v1.slice_clear") == 2 and
                slice_clear_inspected.stdout.count("lions.rt.v1.go_panic") == 2,
                "slice-clear object lost its scalar bulk-zero or pointer provider path")
        slice_clear_disassembled = run([
            arguments.llvm_objdump.resolve(), "--disassemble", slice_clear_object_path,
        ])
        require(slice_clear_disassembled.returncode == 0 and
                "ud2" not in slice_clear_disassembled.stdout,
                "slice-clear object retained an llvm.trap instruction")
        runtime_stub = artifact / "book10-runtime-stub.cpp"
        runtime_stub.write_text(
            "#include <cstddef>\n"
            "#include <cstdint>\n"
            "#include <cstdlib>\n"
            "#include <cstring>\n"
            "struct Header { std::uint32_t version, size, operation, reserved; void *runtime; };\n"
            "struct DescriptorPrefix { std::uint32_t version; std::uint8_t kind, alignment; std::uint16_t reserved; std::uint32_t flags; std::uint64_t size; };\n"
            "struct AllocateFrame { Header header; const DescriptorPrefix *type; std::uintptr_t count; void **result; };\n"
            "struct TypedCopyFrame { Header header; const DescriptorPrefix *type; void *destination; const void *source; };\n"
            "struct GoSlice { void *data; std::uintptr_t length, capacity; };\n"
            "struct SliceCopyFrame { std::uint32_t version, size; void *runtime; const DescriptorPrefix *type; GoSlice destination, source; std::uintptr_t *copied; };\n"
            "struct GoPanicFrame { std::uint32_t version, size, reason, flags; std::int64_t value, bound; std::int32_t status; std::uint32_t reserved; };\n"
            "struct DebugPrintFrame { std::uint32_t version, size, kind, flags; std::uint64_t bits; const void *data; std::uint64_t length; };\n"
            "static_assert(sizeof(DebugPrintFrame) == 40);\n"
            "extern \"C\" int Book10AllocationCalls = 0;\n"
            "extern \"C\" int Book10AllocationStatus = 0;\n"
            "extern \"C\" int Book10SliceCopyStatus = 0;\n"
            "extern \"C\" int Book10GoPanicCalls = 0;\n"
            "extern \"C\" int Book10DebugPrintCalls = 0;\n"
            "extern \"C\" std::uint64_t Book10DebugPrintChecksum = 0;\n"
            "extern \"C\" std::int32_t Allocate(void *) asm(\"lions.rt.v0.allocate\");\n"
            "extern \"C\" std::int32_t MakePointerFree(void *,std::uintptr_t,std::uintptr_t,std::uintptr_t,void **) asm(\"lions.rt.v2.slice_make_pointer_free\");\n"
            "extern \"C\" void TypedCopy(void *) asm(\"lions.rt.v0.typed_copy\");\n"
            "extern \"C\" std::int32_t SliceCopy(void *) asm(\"lions.rt.v1.slice_copy\");\n"
            "extern \"C\" std::int32_t BeginPanic(void *) asm(\"lions.rt.v0.begin_panic\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *) asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" void DebugPrint(const void *) asm(\"lions.rt.v1.debug_print\");\n"
            "extern \"C\" std::int32_t HashAggregate(const DescriptorPrefix&,const void*,std::uint64_t,std::uint64_t&) asm(\"lions.rt.v0.hash_aggregate\");\n"
            "extern \"C\" std::int32_t EqualAggregate(const DescriptorPrefix&,const void*,const void*,bool&) asm(\"lions.rt.v0.equal_aggregate\");\n"
            "extern \"C\" std::int32_t Allocate(void *raw) {\n"
            "  auto *frame = static_cast<AllocateFrame *>(raw);\n"
            "  if (frame == nullptr || frame->header.version != 0 ||\n"
            "      frame->header.size != sizeof(AllocateFrame) || frame->header.operation != 0 ||\n"
            "      frame->header.reserved != 0 || frame->type == nullptr ||\n"
            "      frame->type->version != 0 || frame->type->size == 0 ||\n"
            "      frame->result == nullptr || frame->count > (1u << 20)) return 14;\n"
            "  if (Book10AllocationStatus != 0) return Book10AllocationStatus;\n"
            "  *frame->result = std::calloc(frame->count == 0 ? 1 : frame->count, frame->type->size);\n"
            "  if (*frame->result == nullptr) return 4;\n"
            "  ++Book10AllocationCalls;\n"
            "  return 0;\n"
            "}\n"
            "extern \"C\" std::int32_t MakePointerFree(void *runtime,std::uintptr_t size,std::uintptr_t alignment,std::uintptr_t count,void **result) {\n"
            "  if (runtime != nullptr || size == 0 || alignment == 0 ||\n"
            "      (alignment & (alignment - 1)) != 0 || result == nullptr ||\n"
            "      count > (1u << 20)) return 1;\n"
            "  *result = nullptr; if (Book10AllocationStatus != 0) return Book10AllocationStatus;\n"
            "  *result = std::calloc(count == 0 ? 1 : count, size);\n"
            "  if (*result == nullptr) return 4; ++Book10AllocationCalls; return 0;\n"
            "}\n"
            "extern \"C\" void TypedCopy(void *raw) {\n"
            "  auto *frame = static_cast<TypedCopyFrame *>(raw);\n"
            "  if (frame == nullptr || frame->header.version != 0 ||\n"
            "      frame->header.size != sizeof(TypedCopyFrame) || frame->header.operation != 1 ||\n"
            "      frame->header.reserved != 0 || frame->type == nullptr ||\n"
            "      frame->destination == nullptr || frame->source == nullptr) std::_Exit(95);\n"
            "  std::memmove(frame->destination, frame->source, frame->type->size);\n"
            "}\n"
            "extern \"C\" std::int32_t SliceCopy(void *raw) {\n"
            "  auto *frame = static_cast<SliceCopyFrame *>(raw);\n"
            "  if (frame == nullptr || frame->version != 1 || frame->size != sizeof(SliceCopyFrame) ||\n"
            "      frame->runtime != nullptr || frame->type == nullptr || frame->copied == nullptr ||\n"
            "      frame->destination.length > frame->destination.capacity ||\n"
            "      frame->source.length > frame->source.capacity) return 14;\n"
            "  *frame->copied = 0; if (Book10SliceCopyStatus != 0) return Book10SliceCopyStatus;\n"
            "  auto count = frame->destination.length < frame->source.length\n"
            "                   ? frame->destination.length : frame->source.length;\n"
            "  if (count != 0 && (!frame->destination.data || !frame->source.data)) return 1;\n"
            "  std::memmove(frame->destination.data, frame->source.data, count * frame->type->size);\n"
            "  *frame->copied = count; return 0;\n"
            "}\n"
            "extern \"C\" std::int32_t BeginPanic(void *) { return 12; }\n"
            "extern \"C\" void DebugPrint(const void *raw) {\n"
            "  auto *frame = static_cast<const DebugPrintFrame *>(raw);\n"
            "  if (frame == nullptr || frame->version != 1 || frame->size != sizeof(DebugPrintFrame) ||\n"
            "      frame->kind > 5 || frame->flags != 0) std::_Exit(92);\n"
            "  if (frame->kind == 0) {\n"
            "    if (frame->bits != 0 || (frame->length != 0 && frame->data == nullptr)) std::_Exit(93);\n"
            "    auto *bytes = static_cast<const unsigned char *>(frame->data);\n"
            "    for (std::uint64_t index = 0; index < frame->length; ++index) Book10DebugPrintChecksum += bytes[index];\n"
            "  } else {\n"
            "    if (frame->data != nullptr || frame->length != 0) std::_Exit(94);\n"
            "    Book10DebugPrintChecksum += frame->kind == 5 ? 1000 : frame->bits;\n"
            "  }\n"
            "  ++Book10DebugPrintCalls;\n"
            "}\n"
            "extern \"C\" std::int32_t HashAggregate(const DescriptorPrefix&,const void*,std::uint64_t seed,std::uint64_t&result){result=seed;return 0;}\n"
            "extern \"C\" std::int32_t EqualAggregate(const DescriptorPrefix&,const void*,const void*,bool&result){result=false;return 0;}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *raw) {\n"
            "  ++Book10GoPanicCalls;\n"
            "  auto *frame = static_cast<const GoPanicFrame *>(raw);\n"
            "  if (frame == nullptr || frame->version != 1 || frame->size != sizeof(GoPanicFrame) ||\n"
            "      frame->reason > 4 || frame->flags != 1 || frame->reserved != 0) std::_Exit(90);\n"
            "  if (frame->reason == 0 && frame->value == 0 && frame->bound == 0 && frame->status == 6) std::_Exit(41);\n"
            "  if (frame->reason == 2 && frame->value == 6 && frame->bound == 5 && frame->status == 6) std::_Exit(42);\n"
            "  if (frame->reason == 1 && frame->value == 4 && frame->bound == 2 && frame->status == 6) std::_Exit(43);\n"
            "  if (frame->reason == 3 && frame->value == -1 && frame->bound == 0 && frame->status == 6) std::_Exit(44);\n"
            "  if (frame->reason == 4 && frame->value == 4097 && frame->bound == 0 && frame->status == 4) std::_Exit(45);\n"
            "  if (frame->reason == 2 && frame->value == 5 && frame->bound == 4 && frame->status == 6) std::_Exit(46);\n"
            "  if (frame->reason == 2 && frame->value == 4 && frame->bound == 3 && frame->status == 6) std::_Exit(47);\n"
            "  if (frame->reason == 0 && frame->value == 1 && frame->bound == 1 && frame->status == 6) std::_Exit(48);\n"
            "  if (frame->reason == 4 && frame->value == 1 && frame->bound == 0 && frame->status == 1) std::_Exit(49);\n"
            "  if (frame->reason == 1 && frame->value == 4 && frame->bound == 3 && frame->status == 6) std::_Exit(50);\n"
            "  std::_Exit(91);\n"
            "}\n",
            encoding="utf-8")
        runtime_object = artifact / "book10-runtime-stub.o"
        compiled_runtime = run([arguments.clang.resolve(), "-fno-exceptions", "-fno-rtti",
                                "-c", runtime_stub, "-o", runtime_object])
        require(compiled_runtime.returncode == 0,
                "allocate-frame runtime stub compile failed: " + compiled_runtime.stderr)

        variadic_harness = artifact / "book10-variadic-append-harness.cpp"
        variadic_harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n"
            "struct GoString{const char*data;std::int64_t length;};\n"
            "struct PointerElement{PointerElement*next;std::int64_t value;};\n"
            "extern \"C\" std::int64_t AppendExpanded(std::uint8_t*,std::int64_t,std::int64_t,"
            "std::uint8_t*,std::int64_t,std::int64_t) asm(\"" +
            variadic_symbols["append"] + "\");\n"
            "extern \"C\" std::int64_t CopyOverlap(std::uint8_t*,std::int64_t,std::int64_t,"
            "std::uint8_t*,std::int64_t,std::int64_t) asm(\"" +
            variadic_symbols["copy"] + "\");\n"
            "extern \"C\" std::int64_t CopyIntOverlap(std::int64_t*,std::int64_t,std::int64_t,"
            "std::int64_t*,std::int64_t,std::int64_t) asm(\"" +
            variadic_symbols["copy_ints"] + "\");\n"
            "extern \"C\" std::int64_t AppendExpandedInts(std::int64_t*,std::int64_t,"
            "std::int64_t,std::int64_t*,std::int64_t,std::int64_t) asm(\"" +
            variadic_symbols["append_ints"] + "\");\n"
            "extern \"C\" std::int64_t AppendExpandedString(std::uint8_t*,std::int64_t,"
            "std::int64_t,GoString) asm(\"" + variadic_symbols["append_string"] + "\");\n"
            "extern \"C\" std::int64_t AppendExpandedPointers(PointerElement*,std::int64_t,"
            "std::int64_t,PointerElement*,std::int64_t,std::int64_t) asm(\"" +
            variadic_symbols["append_pointers"] + "\");\n"
            "extern \"C\" std::int64_t CopyPointerOverlap(PointerElement*,std::int64_t,"
            "std::int64_t,PointerElement*,std::int64_t,std::int64_t) asm(\"" +
            variadic_symbols["copy_pointers"] + "\");\n"
            "extern \"C\" int Book10AllocationCalls;\n"
            "int main(){"
            "std::uint8_t reuse[8]{1,2,0,0,0,0,0,0},separate[2]{3,4};"
            "if(AppendExpanded(reuse,2,8,separate,2,2)!=4081234||"
            "reuse[0]!=1||reuse[1]!=2||reuse[2]!=3||reuse[3]!=4)return 1;"
            "std::uint8_t forward[6]{1,2,3,4,5,6};"
            "if(AppendExpanded(forward,2,6,forward,4,6)!=6181234||"
            "forward[0]!=1||forward[1]!=2||forward[2]!=1||forward[3]!=2||"
            "forward[4]!=3||forward[5]!=4)return 2;"
            "std::uint8_t backward[6]{1,2,3,4,5,6};"
            "if(AppendExpanded(backward,0,6,backward+2,4,4)!=4063456||"
            "backward[0]!=3||backward[1]!=4||backward[2]!=5||backward[3]!=6)return 3;"
            "std::uint8_t growth[2]{7,8},growth_source[3]{9,1,2};"
            "if(AppendExpanded(growth,2,2,growth_source,3,3)!=5128912||"
            "growth[0]!=7||growth[1]!=8||Book10AllocationCalls!=0)return 4;"
            "std::uint8_t geometric[3]{1,2,3},geometric_source[2]{4,5};"
            "if(AppendExpanded(geometric,3,3,geometric_source,2,2)!=5072345||"
            "geometric[0]!=1||geometric[1]!=2||geometric[2]!=3||"
            "Book10AllocationCalls!=0)return 14;"
            "std::uint8_t threshold[256]{},threshold_source[1]{1};"
            "if(AppendExpanded(threshold,256,256,threshold_source,1,1)!=262120001||"
            "Book10AllocationCalls!=0)return 15;"
            "std::uint8_t smooth[512]{},smooth_source[1]{1};"
            "if(AppendExpanded(smooth,512,512,smooth_source,1,1)!=521320001||"
            "Book10AllocationCalls!=0)return 16;"
            "std::uint8_t empty[4]{4,5,0,0};"
            "if(AppendExpanded(empty,2,4,nullptr,0,0)!=2040045||"
            "empty[0]!=4||empty[1]!=5||Book10AllocationCalls!=0)return 5;"
            "std::uint8_t copy_forward[5]{1,2,3,4,5};"
            "if(CopyOverlap(copy_forward+1,4,4,copy_forward,4,5)!=4||"
            "copy_forward[0]!=1||copy_forward[1]!=1||copy_forward[2]!=2||"
            "copy_forward[3]!=3||copy_forward[4]!=4)return 6;"
            "std::uint8_t copy_backward[5]{1,2,3,4,5};"
            "if(CopyOverlap(copy_backward,4,5,copy_backward+1,4,4)!=4||"
            "copy_backward[0]!=2||copy_backward[1]!=3||copy_backward[2]!=4||"
            "copy_backward[3]!=5||copy_backward[4]!=5)return 7;"
            "std::int64_t copy_ints[5]{1,2,3,4,5};"
            "if(CopyIntOverlap(copy_ints+1,4,4,copy_ints,4,5)!=4||"
            "copy_ints[0]!=1||copy_ints[1]!=1||copy_ints[2]!=2||"
            "copy_ints[3]!=3||copy_ints[4]!=4)return 13;"
            "std::int64_t ints[6]{1,2,3,4,5,6};"
            "if(AppendExpandedInts(ints,2,6,ints,4,6)!=6181234||"
            "ints[0]!=1||ints[1]!=2||ints[2]!=1||ints[3]!=2||ints[4]!=3||"
            "ints[5]!=4||Book10AllocationCalls!=0)return 8;"
            "std::uint8_t string_values[6]{1,0,0,0,0,0};GoString text{\"234\",3};"
            "if(AppendExpandedString(string_values,1,6,text)!=4066562||"
            "string_values[0]!=1||string_values[1]!='2'||string_values[2]!='3'||"
            "string_values[3]!='4'||Book10AllocationCalls!=0)return 9;"
            "PointerElement pointer_overlap[5]{};for(int i=0;i<5;++i){"
            "pointer_overlap[i].next=&pointer_overlap[4-i];pointer_overlap[i].value=i+1;}"
            "if(AppendExpandedPointers(pointer_overlap+1,1,4,pointer_overlap,3,5)!=4042123||"
            "pointer_overlap[1].value!=2||pointer_overlap[2].value!=1||"
            "pointer_overlap[3].value!=2||pointer_overlap[4].value!=3||"
            "pointer_overlap[2].next!=&pointer_overlap[4]||"
            "pointer_overlap[3].next!=&pointer_overlap[3]||"
            "pointer_overlap[4].next!=&pointer_overlap[2])return 10;"
            "PointerElement pointer_forward[5]{};for(int i=0;i<5;++i)"
            "pointer_forward[i].value=i+1;"
            "if(CopyPointerOverlap(pointer_forward,4,5,pointer_forward+1,4,4)!=4||"
            "pointer_forward[0].value!=2||pointer_forward[1].value!=3||"
            "pointer_forward[2].value!=4||pointer_forward[3].value!=5)return 11;"
            "PointerElement pointer_growth[1]{{nullptr,7}},pointer_source[2]{{nullptr,8},{nullptr,9}};"
            "if(AppendExpandedPointers(pointer_growth,1,1,pointer_source,2,2)!=3030789||"
            "Book10AllocationCalls!=1)return 12;"
            "std::printf(\"variadic-append-ok reuse=4 forward=6 backward=4 growth=5 geometric=6 "
            "threshold=512 smooth=832 "
            "empty=2 copy=4 copy-ints=4 ints=6 string=4 pointer-backward=4 pointer-forward=4 "
            "pointer-growth=3 allocations=%d\\n\",Book10AllocationCalls);"
            "return 0;}\n",
            encoding="utf-8")
        variadic_executable = artifact / "book10-variadic-append-run"
        variadic_linked = run([
            arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
            "-fno-rtti", variadic_harness, runtime_object, variadic_object_path,
            "-o", variadic_executable,
        ])
        require(variadic_linked.returncode == 0,
                "variadic append behavior harness link failed: " + variadic_linked.stderr)
        variadic_executed = run([variadic_executable])
        require(variadic_executed.returncode == 0 and
                variadic_executed.stdout ==
                "variadic-append-ok reuse=4 forward=6 backward=4 growth=5 geometric=6 "
                "threshold=512 smooth=832 empty=2 "
                "copy=4 copy-ints=4 ints=6 string=4 pointer-backward=4 pointer-forward=4 "
                "pointer-growth=3 allocations=1\n",
                "variadic append/copy overlap behavior mismatch: " +
                variadic_executed.stdout + variadic_executed.stderr)

        variadic_failure_harness = artifact / "book10-variadic-append-failure.cpp"
        variadic_failure_harness.write_text(
            "#include <cstdint>\n"
            "struct PointerElement{PointerElement*next;std::int64_t value;};\n"
            "extern \"C\" std::int64_t CopyPointerOverlap(PointerElement*,std::int64_t,"
            "std::int64_t,PointerElement*,std::int64_t,std::int64_t) asm(\"" +
            variadic_symbols["copy_pointers"] + "\");\n"
            "extern \"C\" int Book10SliceCopyStatus;\n"
            "int main(){PointerElement values[1]{};Book10SliceCopyStatus=1;"
            "return int(CopyPointerOverlap(values,1,1,values,1,1));}\n",
            encoding="utf-8")
        variadic_failure = artifact / "book10-variadic-append-failure"
        variadic_failure_linked = run([
            arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
            "-fno-rtti", variadic_failure_harness, runtime_object, variadic_object_path,
            "-o", variadic_failure,
        ])
        require(variadic_failure_linked.returncode == 0,
                "slice-copy provider failure harness link failed: " +
                variadic_failure_linked.stderr)
        variadic_failed = run([variadic_failure])
        require(variadic_failed.returncode == 49,
                "slice-copy provider status did not enter Go panic edge: " +
                str(variadic_failed.returncode))

        harness = artifact / "book10-string-slice-harness.cpp"
        harness.write_text(
            "#include <cstddef>\n"
            "#include <cstdint>\n"
            "#include <cstdio>\n"
            "struct GoString { const char *data; std::int64_t size; };\n"
            "struct GoSlice { const GoString *data; std::int64_t size; std::int64_t capacity; };\n"
            "struct GoInterface { const void *type; const void *data; };\n"
            "struct RecordSlice { const void *data; std::int64_t size; std::int64_t capacity; };\n"
            "struct RuntimeState { RecordSlice list; void *pkg_map; bool dirty; };\n"
            "static_assert(sizeof(RecordSlice)==24 && sizeof(RuntimeState)==40 && "
            "offsetof(RuntimeState,list)==0 && offsetof(RuntimeState,pkg_map)==24 && "
            "offsetof(RuntimeState,dirty)==32);\n"
            "struct GoName { std::uint8_t *bytes; };\n"
            "struct Node { std::int64_t value; };\n"
            "struct FunctionRecord { void *callback; std::uint32_t flags; };\n"
            "struct Pair { std::int64_t first; std::int64_t second; };\n"
            "struct MethodWord { std::int64_t value; };\n"
            "struct PromotedFlags { std::uint32_t flags; };\n"
            "struct AllocWord { std::int64_t value; std::uint32_t flag; };\n"
            "static_assert(sizeof(FunctionRecord)==16 && offsetof(FunctionRecord,flags)==8);\n"
            "extern \"C\" int Book10AllocationCalls;\n"
            "extern \"C\" int Book10GoPanicCalls;\n"
            "extern \"C\" int Book10DebugPrintCalls;\n"
            "extern \"C\" std::uint64_t Book10DebugPrintChecksum;\n"
            "extern \"C\" GoSlice Names asm(\"" + names_symbol + "\");\n"
            "extern \"C\" GoInterface Sink asm(\"" + sink_symbol + "\");\n"
            "extern \"C\" RuntimeState State asm(\"" + state_symbol + "\");\n"
            "extern \"C\" void *NoEscape(void *) asm(\"" + noescape_symbol + "\");\n"
            "extern \"C\" void *TypeWord(GoInterface) asm(\"" + typeword_symbol + "\");\n"
            "extern \"C\" std::int64_t WriteVarint(std::uint8_t *, std::int64_t, std::int64_t, std::int64_t) asm(\"" + varint_symbol + "\");\n"
            "extern \"C\" std::int64_t ArrayVarintFirst(std::int64_t) asm(\"" + array_varint_symbol + "\");\n"
            "extern \"C\" std::int64_t SliceSpan(std::uint8_t *, std::int64_t, std::int64_t, std::int64_t, std::int64_t) asm(\"" + slice_span_symbol + "\");\n"
            "extern \"C\" Node *PointerSliceStore(Node **, std::int64_t, std::int64_t, Node *) asm(\"" + pointer_slice_symbol + "\");\n"
            "extern \"C\" std::int64_t PointerArrayWindow(Node **, Node *, std::int64_t, std::int64_t, std::int64_t) asm(\"" + pointer_array_window_symbol + "\");\n"
            "extern \"C\" std::int64_t PointerArrayFull(Node **) asm(\"" + pointer_array_full_symbol + "\");\n"
            "extern \"C\" std::int64_t NamedZeroInt(bool) asm(\"" + named_zero_int_symbol + "\");\n"
            "extern \"C\" bool NamedZeroBool() asm(\"" + named_zero_bool_symbol + "\");\n"
            "extern \"C\" GoString NamedZeroString() asm(\"" + named_zero_string_symbol + "\");\n"
            "extern \"C\" Node *NamedZeroPointer() asm(\"" + named_zero_pointer_symbol + "\");\n"
            "extern \"C\" void BitmapSet(std::uint8_t *, std::int64_t) asm(\"" + bitmap_set_symbol + "\");\n"
            "extern \"C\" bool BitmapGet(std::uint8_t *, std::int64_t) asm(\"" + bitmap_get_symbol + "\");\n"
            "extern \"C\" bool FunctionRecordFlag(FunctionRecord *) asm(\"" + function_record_flag_symbol + "\");\n"
            "extern \"C\" std::int64_t UnsafeSliceSpan(std::uint8_t *, std::int64_t, std::int64_t) asm(\"" + unsafe_slice_span_symbol + "\");\n"
            "extern \"C\" std::uint8_t UnsafeSliceStore(std::uint8_t *, std::int64_t, std::int64_t, std::uint8_t) asm(\"" + unsafe_slice_store_symbol + "\");\n"
            "extern \"C\" std::int64_t AggregateArrayWindow(Pair *, std::int64_t, std::int64_t, std::int64_t) asm(\"" + aggregate_array_symbol + "\");\n"
            "extern \"C\" std::int64_t MethodPairSecond(MethodWord *, std::int64_t) asm(\"" + method_pair_symbol + "\");\n"
            "extern \"C\" bool PromotedFlag(PromotedFlags *) asm(\"" + promoted_flag_symbol + "\");\n"
            "extern \"C\" std::int64_t IntegerSwitch(std::int64_t) asm(\"" + integer_switch_symbol + "\");\n"
            "extern \"C\" std::int64_t ScopedSwitch(std::int64_t) asm(\"" + scoped_switch_symbol + "\");\n"
            "extern \"C\" std::int64_t RangeArray(std::int64_t *) asm(\"" + range_array_symbol + "\");\n"
            "extern \"C\" std::int64_t RangePointerArray(std::int64_t *) asm(\"" + range_pointer_array_symbol + "\");\n"
            "extern \"C\" std::int64_t RangeSlice(std::int64_t *, std::int64_t, std::int64_t) asm(\"" + range_slice_symbol + "\");\n"
            "extern \"C\" void PrintProbe(std::int64_t) asm(\"" + print_probe_symbol + "\");\n"
            "extern \"C\" std::int64_t MakeBytes(std::int64_t) asm(\"" + make_bytes_symbol + "\");\n"
            "extern \"C\" std::int64_t AppendProbe(std::uint8_t *, std::int64_t, std::int64_t, std::uint8_t, std::uint8_t) asm(\"" + append_probe_symbol + "\");\n"
            "extern \"C\" GoName NewNameLite(GoString) asm(\"" + new_name_symbol + "\");\n"
            "extern \"C\" AllocWord *NewAllocWord(std::int64_t) asm(\"" + new_alloc_word_symbol + "\");\n"
            "extern \"C\" AllocWord *NewAllocWordLiteral(std::int64_t) asm(\"" + new_alloc_word_literal_symbol + "\");\n"
            "extern \"C\" bool UseSwitch(GoString) asm(\"" + switch_symbol + "\");\n"
            "extern \"C\" std::int64_t Marker() asm(\"" + marker_symbol + "\");\n"
            "static bool same(const GoString &value, const char *expected, std::int64_t size) {\n"
            "  if (value.data == nullptr || value.size != size) return false;\n"
            "  for (std::int64_t index = 0; index != size; ++index)\n"
            "    if (value.data[index] != expected[index]) return false;\n"
            "  return true;\n"
            "}\n"
            "int main() {\n"
            "  int anchor = 7;\n"
            "  int type_anchor = 11;\n"
            "  const GoInterface dynamic{&type_anchor, &anchor};\n"
            "  std::uint8_t zero[10]{};\n"
            "  std::uint8_t one[10]{};\n"
            "  std::uint8_t two[10]{};\n"
            "  std::uint8_t three[10]{};\n"
            "  std::uint8_t span[5]{};\n"
            "  std::uint8_t append_reuse[3]{7, 0, 0};\n"
            "  std::uint8_t append_grow[1]{7};\n"
            "  Node first{1}, second{2}, third{3}, fourth{4}, replacement{9};\n"
            "  Node *pointers[4]{&first, &second, &third, &fourth};\n"
            "  std::int64_t range_values[4]{1, 2, 3, 4};\n"
            "  std::uint8_t bitmap[1]{};\n"
            "  std::uint8_t unsafe_values[3]{1, 2, 3};\n"
            "  FunctionRecord function_record{nullptr, 4};\n"
            "  Pair pair_values[4]{{1,2},{3,4},{5,6},{7,8}};\n"
            "  MethodWord method_word{40};\n"
            "  PromotedFlags promoted_flags{4};\n"
            "  const GoString amd64{\"amd64\", 5};\n"
            "  const GoString wasm{\"wasm\", 4};\n"
            "  if (Marker() != 42 || Names.size != 3 || Names.capacity != 3 || Names.data == nullptr ||\n"
            "      Sink.type != nullptr || Sink.data != nullptr || NoEscape(&anchor) != &anchor ||\n"
            "      State.list.data != nullptr || State.list.size != 0 || State.list.capacity != 0 ||\n"
            "      State.pkg_map != nullptr || State.dirty ||\n"
            "      TypeWord(dynamic) != &type_anchor ||\n"
            "      !UseSwitch(amd64) || UseSwitch(wasm)) return 1;\n"
            "  const GoString zero_string = NamedZeroString();\n"
            "  if (NamedZeroInt(false) != 0 || NamedZeroInt(true) != 9 || NamedZeroBool() ||\n"
            "      zero_string.data != nullptr || zero_string.size != 0 ||\n"
            "      NamedZeroPointer() != nullptr) return 19;\n"
            "  if (WriteVarint(zero, 10, 10, 0) != 1 || zero[0] != 0 ||\n"
            "      WriteVarint(one, 10, 10, 127) != 1 || one[0] != 0x7f ||\n"
            "      WriteVarint(two, 10, 10, 128) != 2 || two[0] != 0x80 || two[1] != 0x01 ||\n"
            "      WriteVarint(three, 10, 10, 300) != 2 || three[0] != 0xac || three[1] != 0x02) return 3;\n"
            "  if (ArrayVarintFirst(0) != 0 || ArrayVarintFirst(127) != 0x7f ||\n"
            "      ArrayVarintFirst(128) != 0x80 || ArrayVarintFirst(300) != 0xac) return 4;\n"
            "  if (SliceSpan(span, 5, 5, 1, 4) != 3) return 6;\n"
            "  if (PointerSliceStore(pointers, 4, 4, &replacement) != &replacement ||\n"
            "      pointers[1] != &replacement) return 9;\n"
            "  pointers[1] = &second;\n"
            "  if (PointerArrayWindow(pointers, &replacement, 1, 3, 3) != 22 ||\n"
            "      pointers[1] != &replacement || PointerArrayFull(pointers) != 44) return 10;\n"
            "  BitmapSet(bitmap, 3);\n"
            "  if (bitmap[0] != 8 || !BitmapGet(bitmap, 3) || BitmapGet(bitmap, 2) ||\n"
            "      !FunctionRecordFlag(&function_record)) return 13;\n"
            "  if (UnsafeSliceSpan(unsafe_values, 3, 1) != 2 ||\n"
            "      UnsafeSliceSpan(nullptr, 0, 0) != 0 ||\n"
            "      UnsafeSliceStore(unsafe_values, 3, 1, 9) != 9 || unsafe_values[1] != 9) return 14;\n"
            "  if (AggregateArrayWindow(pair_values, 1, 3, 4) != 345) return 15;\n"
            "  if (MethodPairSecond(&method_word, 2) != 42 || !PromotedFlag(&promoted_flags) ||\n"
            "      IntegerSwitch(1) != 7 || IntegerSwitch(2) != 8 || IntegerSwitch(3) != 7 ||\n"
            "      IntegerSwitch(4) != 9 || ScopedSwitch(1) != 2 || ScopedSwitch(2) != 3 ||\n"
            "      ScopedSwitch(3) != 4) return 16;\n"
            "  if (RangeArray(range_values) != 70 || RangePointerArray(range_values) != 70 ||\n"
            "      RangeSlice(range_values, 4, 4) != 70 ||\n"
            "      RangeSlice(range_values + 1, 2, 3) != 15 || RangeSlice(nullptr, 0, 0) != 0) return 11;\n"
            "  PrintProbe(7);\n"
            "  if (Book10DebugPrintCalls != 3 || Book10DebugPrintChecksum != 1609) {\n"
            "    std::fprintf(stderr, \"debug-print calls=%d checksum=%llu\\n\", Book10DebugPrintCalls,\n"
            "                 static_cast<unsigned long long>(Book10DebugPrintChecksum));\n"
            "    return 12;\n"
            "  }\n"
            "  if (AppendProbe(append_reuse, 1, 3, 11, 12) != 30723 ||\n"
            "      Book10AllocationCalls != 0 || append_reuse[1] != 11 || append_reuse[2] != 12) return 7;\n"
            "  if (MakeBytes(16) != 16 || Book10AllocationCalls != 0) return 20;\n"
            "  if (AppendProbe(append_grow, 1, 1, 11, 12) != 30723 ||\n"
            "      Book10AllocationCalls != 0 || append_grow[0] != 7) return 8;\n"
            "  const GoString name_input{\"abc\", 3};\n"
            "  const GoName encoded = NewNameLite(name_input);\n"
            "  if (Book10AllocationCalls != 1 || Book10GoPanicCalls != 0 || encoded.bytes == nullptr ||\n"
            "      encoded.bytes[0] != 1 || encoded.bytes[1] != 3 ||\n"
            "      encoded.bytes[2] != 'a' || encoded.bytes[3] != 'b' ||\n"
            "      encoded.bytes[4] != 'c') return 5;\n"
            "  AllocWord *allocated = NewAllocWord(27);\n"
            "  if (Book10AllocationCalls != 2 || allocated == nullptr ||\n"
            "      allocated->value != 27 || allocated->flag != 0) return 17;\n"
            "  AllocWord *literal = NewAllocWordLiteral(31);\n"
            "  if (Book10AllocationCalls != 3 || literal == nullptr ||\n"
            "      literal->value != 31 || literal->flag != 0) return 18;\n"
            "  if (!same(Names.data[0], \"alpha\", 5) || !same(Names.data[1], \"β\", 2) ||\n"
            "      !same(Names.data[2], \"gamma\", 5)) return 2;\n"
            "  std::printf(\"%.*s|%.*s|%.*s\\n\", int(Names.data[0].size), Names.data[0].data,\n"
            "              int(Names.data[1].size), Names.data[1].data,\n"
            "              int(Names.data[2].size), Names.data[2].data);\n"
            "  return 0;\n"
            "}\n", encoding="utf-8")
        executable = artifact / "book10-string-slice-run"
        linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
                      "-fno-rtti", harness, runtime_object, object_path, "-o", executable])
        require(linked.returncode == 0, "aggregate global link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout == "alpha|β|gamma\n",
                "aggregate global runtime bytes/layout mismatch: " +
                executed.stdout + executed.stderr)

        map_runtime = artifact / "book10-map-runtime.cpp"
        map_runtime.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdio>\n#include <cstdlib>\n"
            "#include <cstring>\n"
            "struct TypePrefix { std::uint32_t version; std::uint8_t kind, alignment; "
            "std::uint16_t reserved; std::uint32_t flags; std::uint32_t padding; "
            "std::uint64_t size; };\n"
            "struct Header { std::uint32_t version, size, operation, reserved; void *runtime; };\n"
            "struct MakeFrame { std::uint32_t version, size; void *runtime; "
            "const TypePrefix *key, *value; void **result; };\n"
            "struct LookupFrame { Header header; void *map; const void *key; "
            "void *value; bool *found; };\n"
            "struct TypedCopyFrame { Header header; const TypePrefix *type; void *destination; "
            "const void *source; };\n"
            "struct InsertFrame { Header header; void *map; const void *key, *value; };\n"
            "struct LengthFrame { std::uint32_t version, size; void *runtime, *map; "
            "std::uintptr_t *result; };\n"
            "struct DeleteFrame { std::uint32_t version, size; void *runtime, *map; "
            "const void *key; };\n"
            "struct ClearFrame { std::uint32_t version, size; void *runtime, *map; };\n"
            "struct RangeFrame { std::uint32_t version, size; void *runtime, *map; "
            "std::uintptr_t *cursor; void *key, *value; bool *valid; };\n"
            "struct PanicFrame { std::uint32_t version, size, reason, flags; "
            "std::int64_t value, bound; std::int32_t status; std::uint32_t reserved; };\n"
            "struct TestMap { std::int64_t keys[64], values[64]; std::uintptr_t sequence[64], "
            "next_sequence; bool used[64]; };\n"
            "static_assert(sizeof(TypePrefix)==24 && offsetof(TypePrefix,size)==16);\n"
            "static_assert(sizeof(Header)==24 && sizeof(MakeFrame)==40 && "
            "sizeof(LookupFrame)==56 && sizeof(TypedCopyFrame)==48 && "
            "sizeof(InsertFrame)==48 && "
            "sizeof(LengthFrame)==32 && sizeof(DeleteFrame)==32 && "
            "sizeof(ClearFrame)==24 && sizeof(RangeFrame)==56 && "
            "sizeof(PanicFrame)==40);\n"
            "extern \"C\" int Book10MapMakes=0, Book10MapLookups=0, "
            "Book10MapInserts=0, Book10MapLengths=0, Book10MapDeletes=0, "
            "Book10MapClears=0, Book10MapRanges=0;\n"
            "extern \"C\" int Book10MapMakeStatus=0, Book10MapLookupStatus=0, "
            "Book10MapInsertStatus=0, Book10MapLengthStatus=0, "
            "Book10MapDeleteStatus=0, Book10MapClearStatus=0, "
            "Book10MapRangeStatus=0, Book10MapPanicExit=90;\n"
            "extern \"C\" std::int32_t MapMake(void*) asm(\"lions.rt.v2.map_make\");\n"
            "extern \"C\" void TypedCopy(void*) asm(\"lions.rt.v0.typed_copy\");\n"
            "extern \"C\" std::int32_t MapMakeStack(void*,const TypePrefix*,const TypePrefix*,"
            "void*,void**) asm(\"lions.rt.v2.map_make_stack\");\n"
            "extern \"C\" void MapDestroyStack(void*) "
            "asm(\"lions.rt.v1.map_destroy_stack\");\n"
            "extern \"C\" std::int32_t MapLookup(void*,std::uint64_t,void*,bool*) "
            "asm(\"lions.rt.v7.map_lookup_fast64x64\");\n"
            "extern \"C\" std::int32_t MapInsert(void*,std::uint64_t,const void*,"
            "std::uintptr_t) asm(\"lions.rt.v5.map_assign_fast64\");\n"
            "extern \"C\" std::int32_t MapInsertTrusted(void*,std::uint64_t,const void*,"
            "std::uintptr_t) asm(\"lions.rt.v6.map_assign_fast64_trusted\");\n"
            "extern \"C\" std::int32_t MapInsertWord(void*,std::uint64_t,std::uint64_t) "
            "asm(\"lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range\");\n"
            "extern \"C\" std::uintptr_t MapLength(void*) asm(\"lions.rt.v2.map_length\");\n"
            "extern \"C\" std::int32_t MapDelete(void*) asm(\"lions.rt.v1.map_delete\");\n"
            "extern \"C\" std::int32_t MapDeleteTrusted(void*,std::uint64_t) "
            "asm(\"lions.rt.v6.map_delete_fast64_trusted\");\n"
            "extern \"C\" std::int32_t MapClear(void*) asm(\"lions.rt.v1.map_clear\");\n"
            "extern \"C\" std::int32_t MapRange(void*,void*,std::uintptr_t*,void*,void*,bool*) "
            "asm(\"lions.rt.v3.map_range_next\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*) "
            "asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" void TypedCopy(void *raw){auto*f=static_cast<TypedCopyFrame*>(raw);"
            "if(!f||f->header.version||f->header.size!=sizeof(TypedCopyFrame)||"
            "f->header.operation!=1||f->header.reserved||!f->type||!f->destination||!f->source)"
            "std::_Exit(87);std::memmove(f->destination,f->source,f->type->size);}\n"
            "static bool header(const Header&h,std::uint32_t size,std::uint32_t op){"
            "return h.version==0&&h.size==size&&h.operation==op&&h.reserved==0&&!h.runtime;}\n"
            "extern \"C\" std::int32_t MapMake(void *raw){auto*f=(MakeFrame*)raw;"
            "if(!f||f->version!=2||f->size!=sizeof(*f)||f->runtime||!f->key||!f->value||"
            "!f->result||f->key->size!=8||f->value->size!=8)return 14;"
            "if(Book10MapMakeStatus)return Book10MapMakeStatus;"
            "auto*m=static_cast<TestMap*>(std::calloc(1,sizeof(TestMap)));if(!m)return 4;"
            "m->next_sequence=1;"
            "*f->result=m;++Book10MapMakes;return 0;}\n"
            "extern \"C\" std::int32_t MapMakeStack(void*runtime,const TypePrefix*key,"
            "const TypePrefix*value,void*storage,void**result){"
            "if(runtime||!key||!value||!storage||!result||key->size!=8||value->size!=8)return 14;"
            "if(Book10MapMakeStatus)return Book10MapMakeStatus;"
            "auto*m=static_cast<TestMap*>(std::calloc(1,sizeof(TestMap)));if(!m)return 4;"
            "m->next_sequence=1;*result=m;++Book10MapMakes;return 0;}\n"
            "extern \"C\" void MapDestroyStack(void*map){std::free(map);}\n"
            "extern \"C\" std::int32_t MapLookup(void *map,std::uint64_t key,void *value,"
            "bool *found){"
            "if(!value||!found)return 14;"
            "if(Book10MapLookupStatus)return Book10MapLookupStatus;++Book10MapLookups;"
            "*found=false;*static_cast<std::int64_t*>(value)=0;if(!map)return 0;"
            "auto*m=static_cast<TestMap*>(map);auto k=static_cast<std::int64_t>(key);"
            "for(int i=0;i<64;++i)if(m->used[i]&&m->keys[i]==k){*found=true;"
            "*static_cast<std::int64_t*>(value)=m->values[i];break;}return 0;}\n"
            "extern \"C\" std::int32_t MapInsert(void *map,std::uint64_t key,const void *value,"
            "std::uintptr_t valueSize){"
            "if(!value||valueSize!=8)return 14;"
            "if(Book10MapInsertStatus)return Book10MapInsertStatus;if(!map)return 7;"
            "++Book10MapInserts;auto*m=static_cast<TestMap*>(map);"
            "auto k=static_cast<std::int64_t>(key);"
            "auto v=*static_cast<const std::int64_t*>(value);"
            "for(int i=0;i<64;++i)if(m->used[i]&&m->keys[i]==k){m->values[i]=v;return 0;}"
            "for(int i=0;i<64;++i)if(!m->used[i]){m->used[i]=true;m->keys[i]=k;"
            "m->values[i]=v;m->sequence[i]=m->next_sequence++;return 0;}return 4;}\n"
            "extern \"C\" std::int32_t MapInsertTrusted(void*map,std::uint64_t key,"
            "const void*value,std::uintptr_t valueSize){"
            "return MapInsert(map,key,value,valueSize);}\n"
            "extern \"C\" std::int32_t MapInsertWord(void*map,std::uint64_t key,"
            "std::uint64_t value){return MapInsert(map,key,&value,sizeof(value));}\n"
            "extern \"C\" std::uintptr_t MapLength(void *raw){++Book10MapLengths;"
            "if(!raw)return 0;auto*m=static_cast<TestMap*>(raw);std::uintptr_t result=0;"
            "for(int i=0;i<64;++i)result+=m->used[i]?1:0;return result;}\n"
            "extern \"C\" std::int32_t MapDelete(void *raw){auto*f=(DeleteFrame*)raw;"
            "if(!f||f->version!=1||f->size!=sizeof(*f)||f->runtime)return 14;"
            "if(Book10MapDeleteStatus)return Book10MapDeleteStatus;++Book10MapDeletes;"
            "if(!f->map)return 0;if(!f->key)return 14;auto*m=static_cast<TestMap*>(f->map);"
            "auto key=*static_cast<const std::int64_t*>(f->key);"
            "for(int i=0;i<64;++i)if(m->used[i]&&m->keys[i]==key){m->used[i]=false;break;}return 0;}\n"
            "extern \"C\" std::int32_t MapDeleteTrusted(void*map,std::uint64_t key){"
            "DeleteFrame frame{1,sizeof(DeleteFrame),nullptr,map,&key};return MapDelete(&frame);}\n"
            "extern \"C\" std::int32_t MapClear(void *raw){auto*f=(ClearFrame*)raw;"
            "if(!f||f->version!=1||f->size!=sizeof(*f)||f->runtime)return 14;"
            "if(Book10MapClearStatus)return Book10MapClearStatus;++Book10MapClears;"
            "if(!f->map)return 0;auto*m=static_cast<TestMap*>(f->map);"
            "for(int i=0;i<64;++i)m->used[i]=false;return 0;}\n"
            "extern \"C\" std::int32_t MapRange(void *runtime,void *map,std::uintptr_t *cursor,"
            "void *key,void *value,bool *valid){"
            "if(runtime||!cursor||!key||!value||!valid)return 14;"
            "if(Book10MapRangeStatus)return Book10MapRangeStatus;++Book10MapRanges;"
            "*valid=false;if(!map)return 0;auto*m=static_cast<TestMap*>(map);"
            "int selected=-1;for(int i=0;i<64;++i)if(m->used[i]&&m->sequence[i]>=*cursor&&"
            "(selected<0||m->sequence[i]<m->sequence[selected]))selected=i;if(selected<0)return 0;"
            "*static_cast<std::int64_t*>(key)=m->keys[selected];"
            "*static_cast<std::int64_t*>(value)=m->values[selected];"
            "*cursor=m->sequence[selected]+1;*valid=true;return 0;"
            "return 0;}\n"
            "extern \"C\" void *Book10TestMapNew(){auto*m=static_cast<TestMap*>("
            "std::calloc(1,sizeof(TestMap)));if(m)m->next_sequence=1;return m;}\n"
            "extern \"C\" void Book10TestMapPut(void*raw,std::int64_t key,std::int64_t value){"
            "auto*m=static_cast<TestMap*>(raw);for(int i=0;i<64;++i)if(!m->used[i]){"
            "m->used[i]=true;m->keys[i]=key;m->values[i]=value;"
            "m->sequence[i]=m->next_sequence++;return;}std::_Exit(88);}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *raw){"
            "auto*f=(const PanicFrame*)raw;if(!f||f->version!=1||f->size!=sizeof(*f)||"
            "f->reason!=4||f->flags!=1||f->value||f->bound||!f->status||f->reserved)"
            "std::_Exit(89);std::_Exit(Book10MapPanicExit);}\n",
            encoding="utf-8")
        map_runtime_object = artifact / "book10-map-runtime.o"
        map_runtime_compiled = run([arguments.clang.resolve(), "-std=c++17",
                                    "-fno-exceptions", "-fno-rtti", "-c",
                                    map_runtime, "-o", map_runtime_object])
        require(map_runtime_compiled.returncode == 0,
                "map builtin runtime adapter compile failed: " +
                map_runtime_compiled.stderr)

        map_harness = artifact / "book10-map-harness.cpp"
        map_harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n"
            "extern \"C\" std::int64_t Register(std::int64_t) asm(\"" +
            map_symbols["register"] + "\");\n"
            "extern \"C\" void *MapGlobal asm(\"" + map_symbols["global"] + "\");\n"
            "extern \"C\" std::int64_t MapWorkflow() asm(\"" +
            map_symbols["workflow"] + "\");\n"
            "extern \"C\" std::int64_t MapDeleteDynamic(std::int64_t) asm(\"" +
            map_symbols["dynamic_delete"] + "\");\n"
            "extern \"C\" std::int64_t NilMapBuiltins() asm(\"" +
            map_symbols["nil_builtins"] + "\");\n"
            "extern \"C\" std::int64_t MapLenInput(void*) asm(\"" +
            map_symbols["len_input"] + "\");\n"
            "extern \"C\" void MapDeleteInput(void*,std::int64_t) asm(\"" +
            map_symbols["delete_input"] + "\");\n"
            "extern \"C\" void MapClearInput(void*) asm(\"" +
            map_symbols["clear_input"] + "\");\n"
            "extern \"C\" std::int64_t MapRangeInput(void*) asm(\"" +
            map_symbols["range_input"] + "\");\n"
            "extern \"C\" std::int64_t MapRangeKeys(void*) asm(\"" +
            map_symbols["range_keys"] + "\");\n"
            "extern \"C\" std::int64_t MapRangeBreak(void*) asm(\"" +
            map_symbols["range_break"] + "\");\n"
            "extern \"C\" std::int64_t MapRangeContinue(void*) asm(\"" +
            map_symbols["range_continue"] + "\");\n"
            "extern \"C\" std::int64_t MapRangeBuild() asm(\"" +
            map_symbols["range_build"] + "\");\n"
            "extern \"C\" std::int64_t MapRangeMutation(void*) asm(\"" +
            map_symbols["range_mutation"] + "\");\n"
            "extern \"C\" void *Book10TestMapNew();\n"
            "extern \"C\" void Book10TestMapPut(void*,std::int64_t,std::int64_t);\n"
            "extern \"C\" int Book10MapMakes,Book10MapLookups,Book10MapInserts,"
            "Book10MapLengths,Book10MapDeletes,Book10MapClears,Book10MapRanges;\n"
            "int main(){if(MapWorkflow()!=2210||MapDeleteDynamic(5)!=1||"
            "MapDeleteDynamic(7)!=0||NilMapBuiltins()!=0||MapLenInput(nullptr)!=0)return 1;"
            "MapDeleteInput(nullptr,7);MapClearInput(nullptr);"
            "if(Register(-1)!=1||Register(7)!=1||Register(7)!=0||!MapGlobal)return 2;"
            "void*range=Book10TestMapNew();if(!range)return 4;"
            "Book10TestMapPut(range,2,20);Book10TestMapPut(range,5,50);"
            "Book10TestMapPut(range,9,90);"
            "if(MapRangeInput(range)!=301760||MapRangeKeys(range)!=16||"
            "MapRangeBreak(range)!=1||MapRangeContinue(range)!=201210||"
            "MapRangeInput(nullptr)!=0||MapRangeKeys(nullptr)!=0||"
            "MapRangeBreak(nullptr)!=0||MapRangeContinue(nullptr)!=0||"
            "MapRangeBuild()!=1206786||MapRangeMutation(range)!=302421)return 5;"
            "if(Book10MapMakes!=5||Book10MapLookups!=2||Book10MapInserts!=19||"
            "Book10MapLengths!=8||Book10MapDeletes!=7||Book10MapClears!=3||"
            "Book10MapRanges!=34)return 3;"
            "std::printf(\"map-builtins-ok make=%d lookup=%d insert=%d len=%d delete=%d clear=%d range=%d\\n\","
            "Book10MapMakes,Book10MapLookups,Book10MapInserts,Book10MapLengths,"
            "Book10MapDeletes,Book10MapClears,Book10MapRanges);return 0;}\n",
            encoding="utf-8")
        map_executable = artifact / "book10-map-run"
        map_linked = run([arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie",
                          "-fno-exceptions", "-fno-rtti", map_harness,
                          map_runtime_object, map_object_path, "-o", map_executable])
        require(map_linked.returncode == 0,
                "map builtin behavior harness link failed: " + map_linked.stderr)
        map_executed = run([map_executable])
        require(map_executed.returncode == 0 and
                map_executed.stdout ==
                "map-builtins-ok make=5 lookup=2 insert=19 len=8 delete=7 clear=3 range=34\n",
                "map builtin normal/nil/missing-key behavior mismatch: " +
                map_executed.stdout + map_executed.stderr)

        map_panic_cases = (
            ("make", "Book10MapMakeStatus", 4, map_symbols["workflow"], "()", 61),
            ("lookup", "Book10MapLookupStatus", 3, map_symbols["register"], "(7)", 62),
            ("insert", "Book10MapInsertStatus", 7, map_symbols["workflow"], "()", 63),
            ("delete", "Book10MapDeleteStatus", 7, map_symbols["delete_input"],
             "(nullptr,7)", 65),
            ("clear", "Book10MapClearStatus", 4, map_symbols["clear_input"],
             "(nullptr)", 66),
            ("range", "Book10MapRangeStatus", 1, map_symbols["range_input"],
             "(nullptr)", 67),
        )
        for case_name, status_name, status, function_symbol, invocation, expected_exit in map_panic_cases:
            result_type = "void" if case_name in ("delete", "clear") else "std::int64_t"
            parameters = ("void*,std::int64_t" if case_name == "delete" else
                          "void*" if case_name in ("length", "clear", "range") else
                          "std::int64_t" if case_name == "lookup" else "")
            case_harness = artifact / ("book10-map-" + case_name + "-status.cpp")
            case_harness.write_text(
                "#include <cstdint>\n#include <cstddef>\n"
                "extern \"C\" int " + status_name + ",Book10MapPanicExit;\n"
                "extern \"C\" " + result_type + " Probe(" + parameters +
                ") asm(\"" + function_symbol + "\");\n"
                "int main(){" + status_name + "=" + str(status) +
                ";Book10MapPanicExit=" + str(expected_exit) + ";Probe" +
                invocation + ";return 1;}\n",
                encoding="utf-8")
            case_executable = artifact / ("book10-map-" + case_name + "-status-run")
            case_linked = run([arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie",
                               "-fno-exceptions", "-fno-rtti", case_harness,
                               map_runtime_object, map_object_path, "-o", case_executable])
            require(case_linked.returncode == 0,
                    case_name + " map status harness link failed: " + case_linked.stderr)
            case_executed = run([case_executable])
            require(case_executed.returncode == expected_exit,
                    case_name + " map provider status did not reach exact Go panic frame")

        slice_clear_runtime = artifact / "book10-slice-clear-runtime.cpp"
        slice_clear_runtime.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdlib>\n#include <cstring>\n"
            "struct TypePrefix{std::uint32_t version;std::uint8_t kind,alignment;"
            "std::uint16_t reserved;std::uint32_t flags,padding;std::uint64_t size;};\n"
            "struct ClearFrame{std::uint32_t version,size;void*runtime;"
            "const TypePrefix*type;void*data;std::uintptr_t length;};\n"
            "struct PanicFrame{std::uint32_t version,size,reason,flags;"
            "std::int64_t value,bound;std::int32_t status;std::uint32_t reserved;};\n"
            "static_assert(sizeof(TypePrefix)==24&&offsetof(TypePrefix,size)==16&&"
            "sizeof(ClearFrame)==40&&sizeof(PanicFrame)==40);\n"
            "extern \"C\" int Book10SliceClearCalls=0,Book10SliceClearStatus=0,"
            "Book10SliceClearPanicExit=90;\n"
            "extern \"C\" std::int32_t SliceClear(void*) asm(\"lions.rt.v1.slice_clear\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*) "
            "asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" std::int32_t SliceClear(void*raw){auto*f=(ClearFrame*)raw;"
            "if(!f||f->version!=1||f->size!=sizeof(*f)||f->runtime||!f->type||"
            "!f->type->size||(f->length&&!f->data)||f->length>1024)return 14;"
            "if(Book10SliceClearStatus)return Book10SliceClearStatus;"
            "std::memset(f->data,0,f->length*f->type->size);++Book10SliceClearCalls;return 0;}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*raw){"
            "auto*f=(const PanicFrame*)raw;if(!f||f->version!=1||f->size!=sizeof(*f)||"
            "f->reason!=4||f->flags!=1||!f->status||f->reserved)std::_Exit(89);"
            "std::_Exit(Book10SliceClearPanicExit);}\n",
            encoding="utf-8")
        slice_clear_runtime_object = artifact / "book10-slice-clear-runtime.o"
        slice_clear_runtime_compiled = run([
            arguments.clang.resolve(), "-std=c++17", "-fno-exceptions", "-fno-rtti",
            "-c", slice_clear_runtime, "-o", slice_clear_runtime_object,
        ])
        require(slice_clear_runtime_compiled.returncode == 0,
                "slice-clear runtime adapter compile failed: " +
                slice_clear_runtime_compiled.stderr)

        slice_clear_harness = artifact / "book10-slice-clear-harness.cpp"
        slice_clear_harness.write_text(
            "#include <cstdint>\n#include <cstdio>\n"
            "struct Node{std::int64_t value;};\n"
            "extern \"C\" std::int64_t ClearInts(std::int64_t*,std::int64_t,std::int64_t) "
            "asm(\"" + slice_clear_symbols["ints"] + "\");\n"
            "extern \"C\" std::int64_t ClearPointers(Node**,std::int64_t,std::int64_t) "
            "asm(\"" + slice_clear_symbols["pointers"] + "\");\n"
            "extern \"C\" int Book10SliceClearCalls;\n"
            "int main(){std::int64_t values[4]{1,2,3,4};Node a{1},b{2};"
            "Node*pointers[2]{&a,&b};if(ClearInts(values,4,4)!=4||values[0]||values[1]||"
            "values[2]||values[3])return 1;if(ClearPointers(pointers,2,2)!=2||"
            "pointers[0]||pointers[1])return 2;if(ClearInts(nullptr,0,0)!=0)return 3;"
            "if(Book10SliceClearCalls!=1)return 4;"
            "std::printf(\"slice-clear-ok calls=%d\\n\",Book10SliceClearCalls);return 0;}\n",
            encoding="utf-8")
        slice_clear_executable = artifact / "book10-slice-clear-run"
        slice_clear_linked = run([
            arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
            "-fno-rtti", slice_clear_harness, slice_clear_runtime_object,
            slice_clear_object_path, "-o", slice_clear_executable,
        ])
        require(slice_clear_linked.returncode == 0,
                "slice-clear behavior harness link failed: " + slice_clear_linked.stderr)
        slice_clear_executed = run([slice_clear_executable])
        require(slice_clear_executed.returncode == 0 and
                slice_clear_executed.stdout == "slice-clear-ok calls=1\n",
                "slice-clear scalar/pointer/nil behavior mismatch: " +
                slice_clear_executed.stdout + slice_clear_executed.stderr)

        slice_clear_status_harness = artifact / "book10-slice-clear-status.cpp"
        slice_clear_status_harness.write_text(
            "#include <cstdint>\n"
            "extern \"C\" int Book10SliceClearStatus,Book10SliceClearPanicExit;\n"
            "struct Node{std::int64_t value;};\n"
            "extern \"C\" std::int64_t ClearPointers(Node**,std::int64_t,std::int64_t) "
            "asm(\"" + slice_clear_symbols["pointers"] + "\");\n"
            "int main(){Node first{1},second{2};Node*values[2]{&first,&second};"
            "Book10SliceClearStatus=4;Book10SliceClearPanicExit=67;"
            "ClearPointers(values,2,2);return 1;}\n",
            encoding="utf-8")
        slice_clear_status_executable = artifact / "book10-slice-clear-status-run"
        slice_clear_status_linked = run([
            arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
            "-fno-rtti", slice_clear_status_harness, slice_clear_runtime_object,
            slice_clear_object_path, "-o", slice_clear_status_executable,
        ])
        require(slice_clear_status_linked.returncode == 0,
                "slice-clear status harness link failed: " +
                slice_clear_status_linked.stderr)
        slice_clear_status_executed = run([slice_clear_status_executable])
        require(slice_clear_status_executed.returncode == 67,
                "slice-clear provider status did not reach exact Go panic frame")
        panic_cases = [
            ("index", 41,
             "#include <cstdint>\n"
             "extern \"C\" std::int64_t WriteVarint(std::uint8_t *, std::int64_t, std::int64_t, std::int64_t) asm(\"" + varint_symbol + "\");\n"
             "int main() { return int(WriteVarint(nullptr, 0, 0, 1)); }\n"),
            ("slice-high", 42,
             "#include <cstdint>\n"
             "extern \"C\" std::int64_t SliceSpan(std::uint8_t *, std::int64_t, std::int64_t, std::int64_t, std::int64_t) asm(\"" + slice_span_symbol + "\");\n"
             "int main() { std::uint8_t values[5]{}; return int(SliceSpan(values, 5, 5, 1, 6)); }\n"),
            ("slice-low", 43,
             "#include <cstdint>\n"
             "extern \"C\" std::int64_t SliceSpan(std::uint8_t *, std::int64_t, std::int64_t, std::int64_t, std::int64_t) asm(\"" + slice_span_symbol + "\");\n"
             "int main() { std::uint8_t values[5]{}; return int(SliceSpan(values, 5, 5, 4, 2)); }\n"),
            ("make-negative", 44,
             "#include <cstdint>\n"
             "extern \"C\" std::int64_t MakeBytes(std::int64_t) asm(\"" + make_bytes_symbol + "\");\n"
             "int main() { return int(MakeBytes(-1)); }\n"),
            ("allocate-status", 45,
             "#include <cstdint>\n"
             "extern \"C\" int Book10AllocationStatus;\n"
             "extern \"C\" std::int64_t MakeBytes(std::int64_t) asm(\"" + make_bytes_symbol + "\");\n"
             "int main() { Book10AllocationStatus = 4; return int(MakeBytes(4097)); }\n"),
            ("slice-maximum", 46,
             "#include <cstdint>\n"
             "struct Node { std::int64_t value; };\n"
             "extern \"C\" std::int64_t PointerArrayWindow(Node **, Node *, std::int64_t, std::int64_t, std::int64_t) asm(\"" + pointer_array_window_symbol + "\");\n"
             "int main() { Node value{1}; Node *values[4]{&value,&value,&value,&value}; return int(PointerArrayWindow(values, &value, 0, 4, 5)); }\n"),
            ("slice-high-maximum", 47,
             "#include <cstdint>\n"
             "struct Node { std::int64_t value; };\n"
             "extern \"C\" std::int64_t PointerArrayWindow(Node **, Node *, std::int64_t, std::int64_t, std::int64_t) asm(\"" + pointer_array_window_symbol + "\");\n"
             "int main() { Node value{1}; Node *values[4]{&value,&value,&value,&value}; return int(PointerArrayWindow(values, &value, 0, 4, 3)); }\n"),
            ("pointer-array-index", 48,
             "#include <cstdint>\n"
             "extern \"C\" bool BitmapGet(std::uint8_t *, std::int64_t) asm(\"" + bitmap_get_symbol + "\");\n"
             "int main() { std::uint8_t bits[1]{}; return BitmapGet(bits, 8) ? 1 : 0; }\n"),
            ("unsafe-slice-negative", 44,
             "#include <cstdint>\n"
             "extern \"C\" std::int64_t UnsafeSliceSpan(std::uint8_t *, std::int64_t, std::int64_t) asm(\"" + unsafe_slice_span_symbol + "\");\n"
             "int main() { std::uint8_t value{}; return int(UnsafeSliceSpan(&value, -1, 0)); }\n"),
            ("unsafe-slice-nil", 49,
             "#include <cstdint>\n"
             "extern \"C\" std::int64_t UnsafeSliceSpan(std::uint8_t *, std::int64_t, std::int64_t) asm(\"" + unsafe_slice_span_symbol + "\");\n"
             "int main() { return int(UnsafeSliceSpan(nullptr, 1, 0)); }\n"),
            ("unsafe-slice-reslice", 50,
             "#include <cstdint>\n"
             "extern \"C\" std::int64_t UnsafeSliceSpan(std::uint8_t *, std::int64_t, std::int64_t) asm(\"" + unsafe_slice_span_symbol + "\");\n"
             "int main() { std::uint8_t values[3]{}; return int(UnsafeSliceSpan(values, 3, 4)); }\n"),
        ]
        for case_name, expected_exit, case_source in panic_cases:
            case_harness = artifact / ("book10-" + case_name + ".cpp")
            case_harness.write_text(case_source, encoding="utf-8")
            case_executable = artifact / ("book10-" + case_name + "-run")
            case_linked = run([arguments.clang.resolve(), "-fuse-ld=lld", "-no-pie", "-fno-exceptions",
                               "-fno-rtti", case_harness, runtime_object, object_path,
                               "-o", case_executable])
            require(case_linked.returncode == 0,
                    case_name + " panic harness link failed: " + case_linked.stderr)
            case_executed = run([case_executable])
            require(case_executed.returncode == expected_exit,
                    case_name + " panic provider frame mismatch: expected " +
                    str(expected_exit) + ", got " + str(case_executed.returncode))
        report = {
            "schema_version": 1,
            "id": "book-10-string-slice-global-v1",
            "target": "linux/amd64",
            "keyed_elements": 3,
            "utf8_elements": 1,
            "slice_length": 3,
            "slice_capacity": 3,
            "empty_interface_globals": 1,
            "empty_interface_words": 2,
            "noescape_round_trips": 1,
            "interface_type_word_round_trips": 1,
            "varint_cases": 4,
            "varint_bounds_failures": 1,
            "fixed_array_slice_cases": 4,
            "dynamic_reslice_cases": 1,
            "dynamic_reslice_bounds_failures": 2,
            "pointer_slice_alias_cases": 2,
            "pointer_array_full_slice_cases": 1,
            "pointer_array_index_cases": 3,
            "opaque_function_field_layout_cases": 1,
            "unsafe_slice_alias_cases": 2,
            "unsafe_slice_zero_cases": 1,
            "unsafe_slice_panic_cases": 3,
            "aggregate_array_slice_cases": 1,
            "named_result_zero_cases": 5,
            "direct_method_call_cases": 2,
            "multi_result_method_call_cases": 1,
            "promoted_field_projection_cases": 1,
            "integer_switch_cases": 5,
            "shadow_scope_cases": 3,
            "three_index_slice_cases": 2,
            "three_index_bounds_failures": 2,
            "array_range_cases": 1,
            "pointer_array_range_cases": 1,
            "slice_range_cases": 3,
            "debug_print_frame_calls": 3,
            "debug_print_provider_relocations": 1,
            "capacity_cases": 3,
            "make_copy_aggregate_cases": 1,
            "append_reuse_cases": 1,
            "append_growth_cases": 1,
            "append_alias_writes": 2,
            "expanded_append_cases": 9,
            "expanded_append_overlap_cases": 4,
            "expanded_append_element_widths": [8, 64],
            "expanded_append_string_cases": 1,
            "pointer_bearing_expanded_append_cases": 2,
            "pointer_bearing_copy_cases": 1,
            "overlap_copy_cases": 4,
            "slice_copy_provider_relocations": 2,
            "typed_copy_provider_relocations": 1,
            "slice_copy_provider_failure_cases": 1,
            "expanded_append_allocate_relocations": 1,
            "expanded_append_pointer_free_make_relocations": 3,
            "expanded_append_go_panic_relocations": 22,
            "new_object_cases": 2,
            "new_object_zero_field_cases": 2,
            "addressed_composite_literal_cases": 1,
            "allocate_frame_calls": 2,
            "pointer_free_make_provider_calls": 1,
            "bounded_stack_slice_make_cases": 5,
            "pointer_free_make_provider_relocations": 3,
            "negative_make_length_failures": 1,
            "allocate_status_failures": 1,
            "go_panic_provider_cases": 19,
            "go_panic_provider_relocations": 1,
            "map_builtin_body_symbols": 13,
            "map_builtin_normal_nil_missing_cases": 10,
            "map_range_normal_nil_break_continue_growth_cases": 9,
            "map_range_mutation_cases": 1,
            "map_range_mutation_provider_calls": 4,
            "map_range_provider_version": 3,
            "map_builtin_provider_status_panics": len(map_panic_cases),
            "map_builtin_make_calls": 5,
            "map_builtin_lookup_calls": 2,
            "map_builtin_insert_calls": 19,
            "map_builtin_length_calls": 8,
            "map_builtin_delete_calls": 7,
            "map_builtin_clear_calls": 3,
            "map_range_next_calls": 34,
            "map_make_relocations": (
                expected_map_relocations["lions.rt.v2.map_make"] +
                expected_map_relocations["lions.rt.v2.map_make_stack"]),
            "map_lookup_relocations": expected_map_relocations[
                "lions.rt.v7.map_lookup_fast64x64"],
            "map_insert_relocations": expected_map_relocations[
                "lions.rt.v5.map_assign_fast64"] + expected_map_relocations[
                    "lions.rt.v6.map_assign_fast64_trusted"] + expected_map_relocations[
                    "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range"],
            "map_insert_word_v7_relocations": expected_map_relocations[
                "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range"],
            "map_insert_trusted_v6_relocations": expected_map_relocations[
                "lions.rt.v6.map_assign_fast64_trusted"],
            "map_length_relocations": expected_map_relocations["lions.rt.v2.map_length"],
            "map_delete_relocations": (
                expected_map_relocations["lions.rt.v1.map_delete"] +
                expected_map_relocations["lions.rt.v6.map_delete_fast64_trusted"]),
            "map_delete_trusted_v6_relocations": expected_map_relocations[
                "lions.rt.v6.map_delete_fast64_trusted"],
            "map_clear_relocations": expected_map_relocations["lions.rt.v1.map_clear"],
            "map_range_next_relocations": expected_map_relocations[
                "lions.rt.v3.map_range_next"],
            "slice_clear_body_symbols": 2,
            "slice_clear_normal_scalar_pointer_nil_cases": 3,
            "slice_clear_provider_status_panics": 1,
            "slice_clear_relocations": 1,
            "slice_clear_go_panic_relocations": 1,
            "string_switch_cases": 2,
            "string_switch_misses": 1,
            "deferred_provider_relocations": 0,
            "aggregate_struct_records": 2,
            "aggregate_map_globals": 1,
            "negative_cases": 17,
            "partial_objects": 0,
            "link_run_cases": 80,
            "stdout": executed.stdout.strip(),
            "variadic_stdout": variadic_executed.stdout.strip(),
            "map_stdout": map_executed.stdout.strip(),
            "slice_clear_stdout": slice_clear_executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 aggregate/pointer/string/map fixture: keyed globals, map len/delete/clear/range normal/nil/missing/break/continue/growth/status, slice clear/copy scalar/pointer/nil/status, NoEscape, TypeWord, varint loop, fixed/dynamic/pointer/three-index/unsafe slice, named-result zero values, direct/multi-result method, promoted field, integer switch, shadow scope, array/slice range, debug print, cap, make/copy/aggregate, append reuse/growth/typed-ellipsis-overlap, checked new object, string switch, 17 negatives")
        return 0
    except (OSError, ValueError) as error:
        print("FAIL Book 10 string-slice global: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project
"""Build and link-run the Book 10 production channel vertical slice."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def run(command, environment=None):
    completed = subprocess.run([str(item) for item in command], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True,
                               env=environment)
    if completed.returncode != 0:
        raise RuntimeError("command failed ({}):\n{}\n{}".format(
            completed.returncode, completed.stdout, completed.stderr))
    return completed


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def mangle(stable_name):
    result = "lions$"
    hexadecimal = "0123456789ABCDEF"
    for byte in stable_name.encode("utf-8"):
        character = chr(byte)
        if character.isascii() and (character.isalnum() or character == "_"):
            result += character
        else:
            result += "$" + hexadecimal[byte >> 4] + hexadecimal[byte & 15]
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cpp_byte_array(name, data):
    values = ",".join("std::byte{0x%02x}" % byte for byte in data)
    return "static constexpr std::byte %s[]={%s};\n" % (name, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--llvm-objdump", type=Path, required=True)
    parser.add_argument("--llvm-objcopy", type=Path, required=True)
    parser.add_argument("--include-root", type=Path, required=True)
    parser.add_argument("--runtime-library", type=Path, required=True)
    parser.add_argument("--sanitize-runtime", action="store_true")
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    sanitizer_environment = None
    if arguments.sanitize_runtime:
        sanitizer_environment = os.environ.copy()
        asan_options = sanitizer_environment.get("ASAN_OPTIONS", "")
        options = [option for option in asan_options.split(":") if option]
        if not any(option.startswith("detect_leaks=") for option in options):
            options.append("detect_leaks=0")
        sanitizer_environment["ASAN_OPTIONS"] = ":".join(options)
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(artifact)
        artifact.mkdir(parents=True)
        produced = run([arguments.producer.resolve(), artifact], sanitizer_environment)
        require("PRODUCED Book 10 channel production fixture: bodies=24, "
                "scalar/pointer/aggregate/interface/global make/send/receive/close/recover exact" in
                produced.stdout,
                "channel producer did not close the expected HIR/MIR fixture")
        stable_names = [line[5:] for line in produced.stdout.splitlines()
                        if line.startswith("BODY ")]
        expected_names = [
            "book10/channel-production.Make",
            "book10/channel-production.Measure",
            "book10/channel-production.Send",
            "book10/channel-production.Receive",
            "book10/channel-production.ReceiveOK",
            "book10/channel-production.Close",
            "book10/channel-production.ConsumeRecover",
            "book10/channel-production.MakeRecovered",
            "book10/channel-production.NilCloseRecovered",
            "book10/channel-production.DoubleCloseRecovered",
            "book10/channel-production.SendClosedRecovered",
            "book10/channel-production.BlockedSendRecovered",
            "book10/channel-production.MakePointer",
            "book10/channel-production.PointerStore",
            "book10/channel-production.PointerLoad",
            "book10/channel-production.PointerReceiveOK",
            "book10/channel-production.MakePayload",
            "book10/channel-production.PayloadStore",
            "book10/channel-production.PayloadLoad",
            "book10/channel-production.SetGlobalPointer",
            "book10/channel-production.GlobalPointerLoad",
            "book10/channel-production.HolderPointerLoad",
            "book10/channel-production.ArrayPointerLoad",
            "book10/channel-production.InterfaceKeep",
        ]
        require(stable_names == expected_names,
                "channel producer body order/identity changed")
        symbols = [mangle(name) for name in stable_names]
        object_path = artifact / "book10-channel-production.o"
        require(object_path.read_bytes()[:4] == b"\x7fELF",
                "channel producer did not publish an ELF object")
        inspected = run([arguments.llvm_readobj.resolve(), "--sections", "--symbols", "--relocations",
                         object_path])
        for symbol in symbols:
            require("Name: " + symbol in inspected.stdout,
                    "channel object lost body symbol " + symbol)
        provider_symbols = {
            "make": "lions.rt.v3.channel_make",
            "length": "lions.rt.v1.channel_length",
            "capacity": "lions.rt.v1.channel_capacity",
            "send": "lions.rt.v2.channel_send",
            "receive": "lions.rt.v1.channel_receive",
            "close": "lions.rt.v1.channel_close",
        }
        relocation_counts = {
            name: inspected.stdout.count("R_X86_64_PLT32 " + symbol)
            for name, symbol in provider_symbols.items()
        }
        require(relocation_counts == {
            "make": 4,
            "length": 1,
            "capacity": 1,
            "send": 5,
            "receive": 11,
            "close": 5,
        }, "channel provider relocation set/count is not exact: " +
                str(relocation_counts))
        require("Name: lions_gcroots_v1" in inspected.stdout and
                "Size: 32" in inspected.stdout and
                ".relalions_gcroots_v1" in inspected.stdout,
                "channel object lost its compiler-produced package-global root range")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require("ud2" not in disassembled.stdout,
                "channel production object retained a terminal trap")

        stackmap_relocations = []
        in_stackmap_relocations = False
        for line in inspected.stdout.splitlines():
            if ".rela.llvm_stackmaps {" in line:
                in_stackmap_relocations = True
                continue
            if in_stackmap_relocations and line.strip() == "}":
                break
            if not in_stackmap_relocations:
                continue
            match = re.match(r"\s*0x([0-9A-Fa-f]+)\s+R_X86_64_64\s+(\S+)\s+0x0$", line)
            require(match is not None,
                    "channel object has an unsupported LLVM stack-map relocation")
            offset = int(match.group(1), 16)
            require(offset == 0x10 + 24 * len(stackmap_relocations),
                    "LLVM stack-map function relocation order changed")
            stackmap_relocations.append(match.group(2))
        expected_stackmap_indices = [0, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14,
                                     15, 16, 17, 18, 20, 21, 22, 23]
        expected_stackmap_symbols = [symbols[index] for index in expected_stackmap_indices]
        require(stackmap_relocations == expected_stackmap_symbols,
                "LLVM stack-map function ownership changed: " + str(stackmap_relocations))

        physical_section_path = artifact / "book10-channel-production.llvm-stackmaps.bin"
        semantic_section_path = artifact / "book10-channel-production.lions-stackmaps.bin"
        run([arguments.llvm_objcopy.resolve(),
             "--dump-section=.llvm_stackmaps=" + str(physical_section_path), object_path])
        run([arguments.llvm_objcopy.resolve(),
             "--dump-section=.lions.stackmaps=" + str(semantic_section_path), object_path])
        physical_section = physical_section_path.read_bytes()
        semantic_section = semantic_section_path.read_bytes()
        require(len(physical_section) >= 16 and physical_section[0] == 3,
                "physical LLVM stack-map section is absent or malformed")
        physical_function_count = int.from_bytes(physical_section[4:8], "little")
        physical_record_count = int.from_bytes(physical_section[12:16], "little")
        require(physical_function_count == len(stackmap_relocations) and
                physical_record_count == 35,
                "physical LLVM stack-map scope changed")
        require(len(semantic_section) >= 24,
                "semantic Lions stack-map section is absent or malformed")
        semantic_site_count = int.from_bytes(semantic_section[16:20], "little")
        semantic_root_count = int.from_bytes(semantic_section[20:24], "little")
        relocation_site_count = sum(
            int.from_bytes(semantic_section[24 + index * 32 + 28:
                                            24 + index * 32 + 32], "little") == 1
            for index in range(semantic_site_count))
        require(semantic_site_count == physical_record_count and semantic_root_count == 28 and
                relocation_site_count == 16,
                "semantic stack-map site/root/relocation scope changed")

        stackmap_address_names = [
            "Make", "Send", "Receive", "ReceiveOK", "Close", "MakeRecovered",
            "NilCloseRecovered", "DoubleCloseRecovered", "SendClosedRecovered",
            "BlockedSendRecovered", "MakePointer", "PointerStore", "PointerLoad",
            "PointerReceiveOK", "MakePayload", "PayloadStore", "PayloadLoad",
            "GlobalPointerLoad", "HolderPointerLoad", "ArrayPointerLoad", "InterfaceKeep",
        ]
        embedded_stackmaps = (cpp_byte_array("physical_stackmap_bytes", physical_section) +
                              cpp_byte_array("semantic_stackmap_bytes", semantic_section))

        harness = artifact / "channel_harness.cpp"
        harness.write_text(
            "#include \"lions/Runtime/Channel.h\"\n"
            "#include \"lions/Runtime/Core.h\"\n"
            "#include \"lions/Runtime/Memory.h\"\n"
            "#include \"lions/Runtime/OperationABI.h\"\n"
            "#include \"lions/Runtime/Scheduler.h\"\n"
            "#include <cstddef>\n#include <cstdint>\n#include <cstdio>\n#include <cstdlib>\n"
            "#include <string>\n"
            "using lions::runtime::Channel;using lions::runtime::GoroutineRunResult;"
            "using lions::runtime::GoroutineStopReason;using lions::runtime::Scheduler;"
            "using lions::runtime::SchedulerStatus;using lions::runtime::Runtime;"
            "using lions::runtime::LLVMStackMap;using lions::runtime::SemanticStackMap;\n"
            "namespace abi=lions::runtime::abi;"
            "struct Node{std::int64_t value;};"
            "struct Payload{Node*pointer;std::int64_t tag;};"
            "struct ChannelHolder{Channel*channel;std::int64_t tag;};"
            "struct ChannelArray{Channel*values[2];};"
            "static Channel*harness_channel_root=nullptr;static constexpr std::uint8_t harness_root_bitmap[]={1};"
            "static const abi::RootRange harness_root_range{&harness_channel_root,sizeof(harness_channel_root),"
            "harness_root_bitmap,1};"
            "extern \"C\" Channel* Make(std::int64_t) asm(\"" + symbols[0] + "\");\n"
            "extern \"C\" std::int64_t Measure(Channel*) asm(\"" + symbols[1] + "\");\n"
            "extern \"C\" void Send(Channel*,std::int64_t) asm(\"" + symbols[2] + "\");\n"
            "extern \"C\" std::int64_t Receive(Channel*) asm(\"" + symbols[3] + "\");\n"
            "extern \"C\" bool ReceiveOK(Channel*) asm(\"" + symbols[4] + "\");\n"
            "extern \"C\" void Close(Channel*) asm(\"" + symbols[5] + "\");\n"
            "extern \"C\" std::int64_t MakeRecovered(std::int64_t) asm(\"" + symbols[7] + "\");\n"
            "extern \"C\" std::int64_t NilCloseRecovered(Channel*) asm(\"" + symbols[8] + "\");\n"
            "extern \"C\" std::int64_t DoubleCloseRecovered(Channel*) asm(\"" + symbols[9] + "\");\n"
            "extern \"C\" std::int64_t SendClosedRecovered(Channel*,std::int64_t) asm(\"" + symbols[10] + "\");\n"
            "extern \"C\" std::int64_t BlockedSendRecovered(Channel*,std::int64_t) asm(\"" + symbols[11] + "\");\n"
            "extern \"C\" Channel* MakePointer(std::int64_t) asm(\"" + symbols[12] + "\");\n"
            "extern \"C\" void PointerStore(Channel*,Node*) asm(\"" + symbols[13] + "\");\n"
            "extern \"C\" Node* PointerLoad(Channel*) asm(\"" + symbols[14] + "\");\n"
            "extern \"C\" bool PointerReceiveOK(Channel*) asm(\"" + symbols[15] + "\");\n"
            "extern \"C\" Channel* MakePayload(std::int64_t) asm(\"" + symbols[16] + "\");\n"
            "extern \"C\" void PayloadStore(Channel*,Payload) asm(\"" + symbols[17] + "\");\n"
            "extern \"C\" Payload PayloadLoad(Channel*) asm(\"" + symbols[18] + "\");\n"
            "extern \"C\" void SetGlobalPointer(Channel*) asm(\"" + symbols[19] + "\");\n"
            "extern \"C\" Node* GlobalPointerLoad() asm(\"" + symbols[20] + "\");\n"
            "extern \"C\" Node* HolderPointerLoad(ChannelHolder,Channel*) asm(\"" + symbols[21] + "\");\n"
            "extern \"C\" Node* ArrayPointerLoad(ChannelArray,Channel*) asm(\"" + symbols[22] + "\");\n"
            "extern \"C\" abi::EmptyInterface InterfaceKeep(abi::EmptyInterface,Channel*) asm(\"" + symbols[23] + "\");\n"
            "extern \"C\" abi::ModuleDescriptor __start_lions_modules_v0[];\n"
            "extern \"C\" abi::ModuleDescriptor __stop_lions_modules_v0[];\n"
            + embedded_stackmaps +
            "extern \"C\" [[noreturn]] void channelGoPanic(const void*) noexcept "
            "asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" [[noreturn]] void channelGoPanic(const void*) noexcept {std::_Exit(98);}\n"
            "static bool runOne(Scheduler&s,std::uint64_t m,GoroutineStopReason expected){"
            "GoroutineRunResult r;return s.run(m,r)==SchedulerStatus::Ok&&r.reason==expected;}\n"
            "struct MakeTask{std::int64_t capacity=0;Channel*channel=nullptr;};"
            "static void makeEntry(void*raw)noexcept{auto*t=static_cast<MakeTask*>(raw);"
            "t->channel=Make(t->capacity);}\n"
            "struct ReceiveTask{Channel*channel=nullptr;std::int64_t value=-1;bool returned=false;};"
            "static void receiveEntry(void*raw)noexcept{auto*t=static_cast<ReceiveTask*>(raw);"
            "t->value=Receive(t->channel);t->returned=true;}\n"
            "struct ReceiveOKTask{Channel*channel=nullptr;bool received=true;};"
            "static void receiveOKEntry(void*raw)noexcept{auto*t=static_cast<ReceiveOKTask*>(raw);"
            "t->received=ReceiveOK(t->channel);}\n"
            "struct SendTask{Channel*channel=nullptr;std::int64_t value=0;bool returned=false;};"
            "static void sendEntry(void*raw)noexcept{auto*t=static_cast<SendTask*>(raw);"
            "Send(t->channel,t->value);t->returned=true;}\n"
            "struct RecoverSendTask{Channel*channel=nullptr;std::int64_t value=0,result=-1;};"
            "static void recoverSendEntry(void*raw)noexcept{auto*t=static_cast<RecoverSendTask*>(raw);"
            "t->result=BlockedSendRecovered(t->channel,t->value);}\n"
            "struct PointerMakeTask{std::int64_t capacity=0;Channel*channel=nullptr;};"
            "static void pointerMakeEntry(void*raw)noexcept{auto*t=static_cast<PointerMakeTask*>(raw);"
            "t->channel=MakePointer(t->capacity);}\n"
            "struct PointerReceiveTask{Channel*channel=nullptr;Node*value=nullptr;bool returned=false;};"
            "static void pointerReceiveEntry(void*raw)noexcept{auto*t=static_cast<PointerReceiveTask*>(raw);"
            "t->value=PointerLoad(t->channel);t->returned=true;}\n"
            "struct PointerSendTask{Channel*channel=nullptr;Node*value=nullptr;bool returned=false;};"
            "static void pointerSendEntry(void*raw)noexcept{auto*t=static_cast<PointerSendTask*>(raw);"
            "PointerStore(t->channel,t->value);t->returned=true;}\n"
            "struct HolderTask{ChannelHolder holder{};Channel*blocker=nullptr;Node*value=nullptr;bool returned=false;};"
            "static void holderEntry(void*raw)noexcept{auto*t=static_cast<HolderTask*>(raw);"
            "t->value=HolderPointerLoad(t->holder,t->blocker);t->returned=true;}\n"
            "struct ArrayTask{ChannelArray channels{};Channel*blocker=nullptr;Node*value=nullptr;bool returned=false;};"
            "static void arrayEntry(void*raw)noexcept{auto*t=static_cast<ArrayTask*>(raw);"
            "t->value=ArrayPointerLoad(t->channels,t->blocker);t->returned=true;}\n"
            "struct InterfaceTask{abi::EmptyInterface value{};Channel*blocker=nullptr;"
            "abi::EmptyInterface result{};bool returned=false;};"
            "static void interfaceEntry(void*raw)noexcept{auto*t=static_cast<InterfaceTask*>(raw);"
            "t->result=InterfaceKeep(t->value,t->blocker);t->returned=true;}\n"
            "static Channel* makeOn(Scheduler&s,std::uint64_t m,std::int64_t capacity){"
            "MakeTask task{capacity};std::uint64_t g=0;if(s.spawn(makeEntry,&task,g,1)!=SchedulerStatus::Ok||"
            "!runOne(s,m,GoroutineStopReason::Finished))return nullptr;return task.channel;}\n"
            "static Channel* makePointerOn(Scheduler&s,std::uint64_t m,std::int64_t capacity){"
            "PointerMakeTask task{capacity};std::uint64_t g=0;if(s.spawn(pointerMakeEntry,&task,g,1)"
            "!=SchedulerStatus::Ok||!runOne(s,m,GoroutineStopReason::Finished))return nullptr;"
            "return task.channel;}\n"
            "static bool finishMark(Runtime&r){for(std::uint64_t step=0;step<4096;++step){"
            "std::uint64_t processed=0;if(r.markConcurrent(8,processed)!=abi::Status::Ok)return false;"
            "if(processed==0)return r.finishConcurrentMark()==abi::Status::Ok;}return false;}\n"
            "static abi::TypeDescriptor nodeType(){abi::TypeDescriptor type;"
            "type.kind=abi::TypeKind::Int;type.alignment=alignof(Node);"
            "type.flags=abi::TypeComparable|abi::TypeRegularMemory|abi::TypeDirectInterface;"
            "type.size=sizeof(Node);type.type_hash=0x10c103;type.name=\"channel.Node\";return type;}\n"
            "static bool rootChannel(Runtime&,Channel*&channel,std::uint64_t&token){"
            "harness_channel_root=channel;token=1;return true;}"
            "static void unrootChannel(Runtime&,std::uint64_t){harness_channel_root=nullptr;}"
            "static bool reap(Runtime&r){return r.collectStopTheWorld()==abi::Status::Ok&&"
            "r.runFinalizers()==abi::Status::Ok&&r.collectStopTheWorld()==abi::Status::Ok;}"
            "static bool reap(Runtime&r,Scheduler&s){return r.collectStopTheWorld(s)==abi::Status::Ok&&"
            "r.runFinalizers()==abi::Status::Ok&&r.collectStopTheWorld(s)==abi::Status::Ok;}\n"
            "int main(){Channel*buffered=Make(2);if(!buffered||Measure(buffered)!=2)return 2;"
            "Send(buffered,73);if(Measure(buffered)!=12)return 3;Close(buffered);"
            "if(Receive(buffered)!=73||ReceiveOK(buffered)||Measure(buffered)!=2)return 4;"
            "buffered=nullptr;if(MakeRecovered(-1)!=61||NilCloseRecovered(nullptr)!=31)return 5;"
            "Channel*twice=Make(1);if(!twice||DoubleCloseRecovered(twice)!=41)return 6;twice=nullptr;"
            "Channel*closed=Make(1);if(!closed||SendClosedRecovered(closed,17)!=51)return 7;"
            "closed=nullptr;auto&runtime=abi::defaultRuntime();"
            "auto compiler_module_count=static_cast<std::uintptr_t>(__stop_lions_modules_v0-__start_lions_modules_v0);"
            "abi::ModuleDescriptor harness_module;"
            "harness_module.module_name=\"book10.channel-production-harness-roots\";"
            "harness_module.roots=&harness_root_range;harness_module.root_count=1;"
            "if(compiler_module_count!=1||__start_lions_modules_v0[0].root_count!=1||"
            "runtime.registerLinkedModules(__start_lions_modules_v0,compiler_module_count)!=abi::Status::Ok||"
            "runtime.registerModule(harness_module)!=abi::Status::Ok||!reap(runtime))return 21;"
            "auto baseline=runtime.allocationStats().live_bytes;auto node_type=nodeType();"
            "Channel*global_channel=MakePointer(1);if(!global_channel)return 67;"
            "void*global_raw=nullptr;if(runtime.allocate(node_type,1,global_raw)!=abi::Status::Ok)return 68;"
            "auto*global_target=static_cast<Node*>(global_raw);global_target->value=181;"
            "PointerStore(global_channel,global_target);SetGlobalPointer(global_channel);"
            "global_channel=nullptr;global_target=nullptr;global_raw=nullptr;"
            "auto global_rooted=runtime.allocationStats().live_bytes;"
            "if(runtime.collectStopTheWorld()!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=global_rooted)return 69;"
            "Node*global_received=GlobalPointerLoad();"
            "if(!global_received||global_received->value!=181)return 70;"
            "SetGlobalPointer(nullptr);global_received=nullptr;"
            "if(!reap(runtime)||runtime.allocationStats().live_bytes!=baseline)return 71;"
            "Channel*pointer_channel=MakePointer(1);if(!pointer_channel)return 22;"
            "std::uint64_t pointer_channel_root=0;if(!rootChannel(runtime,pointer_channel,pointer_channel_root))return 60;"
            "void*pointer_raw=nullptr;if(runtime.allocate(node_type,1,pointer_raw)!=abi::Status::Ok)return 23;"
            "auto*pointer_target=static_cast<Node*>(pointer_raw);pointer_target->value=109;"
            "PointerStore(pointer_channel,pointer_target);auto pointer_rooted=runtime.allocationStats().live_bytes;"
            "if(pointer_rooted<=baseline||runtime.collectStopTheWorld()!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=pointer_rooted)return 24;"
            "Node*pointer_received=PointerLoad(pointer_channel);"
            "if(pointer_received!=pointer_target||pointer_received->value!=109)return 25;"
            "std::int64_t pointer_value=pointer_received->value;"
            "Close(pointer_channel);if(PointerReceiveOK(pointer_channel))return 26;"
            "unrootChannel(runtime,pointer_channel_root);pointer_channel=nullptr;"
            "if(!reap(runtime)||"
            "runtime.allocationStats().live_bytes!=baseline)return 27;"
            "Channel*payload_channel=MakePayload(1);if(!payload_channel)return 28;"
            "std::uint64_t payload_channel_root=0;if(!rootChannel(runtime,payload_channel,payload_channel_root))return 61;"
            "void*payload_raw=nullptr;if(runtime.allocate(node_type,1,payload_raw)!=abi::Status::Ok)return 29;"
            "auto*payload_target=static_cast<Node*>(payload_raw);payload_target->value=127;"
            "PayloadStore(payload_channel,Payload{payload_target,37});"
            "auto payload_rooted=runtime.allocationStats().live_bytes;"
            "if(payload_rooted<=baseline||runtime.collectStopTheWorld()!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=payload_rooted)return 30;"
            "Payload payload_received=PayloadLoad(payload_channel);"
            "if(payload_received.pointer!=payload_target||payload_received.pointer->value!=127||"
            "payload_received.tag!=37)return 31;std::int64_t payload_value=payload_received.pointer->value;"
            "std::int64_t payload_tag=payload_received.tag;Close(payload_channel);"
            "Payload payload_zero=PayloadLoad(payload_channel);"
            "if(payload_zero.pointer||payload_zero.tag)return 32;"
            "unrootChannel(runtime,payload_channel_root);payload_channel=nullptr;"
            "if(!reap(runtime)||"
            "runtime.allocationStats().live_bytes!=baseline)return 33;"
            "LLVMStackMap physical_stackmap;SemanticStackMap semantic_stackmap;std::string stackmap_error;"
            "if(lions::runtime::parseLLVMStackMap(physical_stackmap_bytes,sizeof(physical_stackmap_bytes),"
            "physical_stackmap,stackmap_error)!=lions::runtime::MemoryStatus::Ok)return 56;"
            "if(lions::runtime::parseSemanticStackMap(semantic_stackmap_bytes,sizeof(semantic_stackmap_bytes),"
            "semantic_stackmap,stackmap_error)!=lions::runtime::MemoryStatus::Ok)return 57;"
            "std::uintptr_t stackmap_addresses[]={" +
            ",".join("reinterpret_cast<std::uintptr_t>(&%s)" % name
                     for name in stackmap_address_names) + "};"
            "if(physical_stackmap.functions.size()!=sizeof(stackmap_addresses)/sizeof(stackmap_addresses[0]))"
            "return 58;for(std::size_t i=0;i<physical_stackmap.functions.size();++i)"
            "physical_stackmap.functions[i].address=stackmap_addresses[i];"
            "Scheduler mark_scheduler;std::uint64_t mark_machine=0;"
            "if(mark_scheduler.installStackMaps(physical_stackmap,semantic_stackmap)"
            "!=SchedulerStatus::Ok){std::fprintf(stderr,\"install stack maps: %s\\n\","
            "mark_scheduler.lastError().c_str());return 59;}"
            "if(mark_scheduler.registerMachine(mark_machine)!=SchedulerStatus::Ok||"
            "mark_scheduler.acquireProcessor(mark_machine,1)!=SchedulerStatus::Ok)return 34;"
            "Channel*holder_channel=makePointerOn(mark_scheduler,mark_machine,1);"
            "Channel*holder_blocker=makeOn(mark_scheduler,mark_machine,1);"
            "if(!holder_channel||!holder_blocker)return 72;"
            "HolderTask holder_task{{holder_channel,17},holder_blocker};std::uint64_t holder_g=0;"
            "if(mark_scheduler.spawn(holderEntry,&holder_task,holder_g,1)!=SchedulerStatus::Ok||"
            "!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Parked))return 73;"
            "lions::runtime::ParkedRootSnapshot aggregate_roots;"
            "auto holder_live=runtime.allocationStats().live_bytes;"
            "if(mark_scheduler.snapshotParkedRoots(aggregate_roots)!=SchedulerStatus::Ok||"
            "aggregate_roots.waiting_goroutines!=1||aggregate_roots.roots.size()!=2||"
            "!aggregate_roots.dynamic_roots.empty()||"
            "runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=holder_live)return 74;"
            "void*holder_raw=nullptr;if(runtime.allocate(node_type,1,holder_raw)!=abi::Status::Ok)return 75;"
            "auto*holder_target=static_cast<Node*>(holder_raw);holder_target->value=191;"
            "PointerStore(holder_channel,holder_target);Send(holder_blocker,1);"
            "if(!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Finished)||"
            "!holder_task.returned||holder_task.value!=holder_target||holder_task.value->value!=191)return 76;"
            "holder_task={};holder_channel=nullptr;holder_blocker=nullptr;holder_target=nullptr;holder_raw=nullptr;"
            "if(!reap(runtime,mark_scheduler)||runtime.allocationStats().live_bytes!=baseline)return 77;"
            "Channel*array_channel=makePointerOn(mark_scheduler,mark_machine,1);"
            "Channel*array_spare=makePointerOn(mark_scheduler,mark_machine,1);"
            "Channel*array_blocker=makeOn(mark_scheduler,mark_machine,1);"
            "if(!array_channel||!array_spare||!array_blocker)return 78;"
            "ArrayTask array_task{{{array_spare,array_channel}},array_blocker};std::uint64_t array_g=0;"
            "if(mark_scheduler.spawn(arrayEntry,&array_task,array_g,1)!=SchedulerStatus::Ok||"
            "!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Parked))return 79;"
            "auto array_live=runtime.allocationStats().live_bytes;aggregate_roots={};"
            "if(mark_scheduler.snapshotParkedRoots(aggregate_roots)!=SchedulerStatus::Ok||"
            "aggregate_roots.waiting_goroutines!=1||aggregate_roots.roots.size()!=3||"
            "!aggregate_roots.dynamic_roots.empty()||"
            "runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=array_live)return 80;"
            "void*array_raw=nullptr;if(runtime.allocate(node_type,1,array_raw)!=abi::Status::Ok)return 81;"
            "auto*array_target=static_cast<Node*>(array_raw);array_target->value=193;"
            "PointerStore(array_channel,array_target);Send(array_blocker,1);"
            "if(!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Finished)||"
            "!array_task.returned||array_task.value!=array_target||array_task.value->value!=193)return 82;"
            "array_task={};array_channel=nullptr;array_spare=nullptr;array_blocker=nullptr;"
            "array_target=nullptr;array_raw=nullptr;"
            "if(!reap(runtime,mark_scheduler)||runtime.allocationStats().live_bytes!=baseline)return 83;"
            "Channel*interface_channel=makePointerOn(mark_scheduler,mark_machine,0);"
            "Channel*interface_blocker=makeOn(mark_scheduler,mark_machine,1);"
            "if(!interface_channel||!interface_blocker)return 84;"
            "InterfaceTask interface_task{{&node_type,interface_channel},interface_blocker};"
            "std::uint64_t interface_g=0;if(mark_scheduler.spawn(interfaceEntry,&interface_task,interface_g,1)"
            "!=SchedulerStatus::Ok||!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Parked))return 85;"
            "auto interface_live=runtime.allocationStats().live_bytes;aggregate_roots={};"
            "if(mark_scheduler.snapshotParkedRoots(aggregate_roots)!=SchedulerStatus::Ok||"
            "aggregate_roots.waiting_goroutines!=1||aggregate_roots.roots.size()!=1||"
            "aggregate_roots.dynamic_roots.size()!=1||"
            "aggregate_roots.dynamic_roots[0]!=interface_channel||"
            "runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=interface_live)return 86;"
            "Send(interface_blocker,1);if(!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Finished)||"
            "!interface_task.returned||interface_task.result.type!=&node_type||"
            "interface_task.result.data!=interface_channel)return 87;"
            "interface_task={};interface_channel=nullptr;interface_blocker=nullptr;"
            "if(!reap(runtime,mark_scheduler)||runtime.allocationStats().live_bytes!=baseline)return 88;"
            "Channel*mark_receive=makePointerOn(mark_scheduler,mark_machine,0);if(!mark_receive)return 35;"
            "PointerReceiveTask mark_receiver{mark_receive};std::uint64_t mark_receiver_g=0;"
            "if(mark_scheduler.spawn(pointerReceiveEntry,&mark_receiver,mark_receiver_g,1)"
            "!=SchedulerStatus::Ok)return 36;"
            "if(runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::InvalidArgument)return 66;"
            "if(!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Parked))return 36;"
            "if(mark_scheduler.growParkedStack(mark_receiver_g,128U*1024U)"
            "!=SchedulerStatus::Ok)return 55;lions::runtime::ParkedRootSnapshot parked_roots;"
            "auto managed_parked=runtime.allocationStats().live_bytes;"
            "if(mark_scheduler.snapshotParkedRoots(parked_roots)!=SchedulerStatus::Ok||"
            "parked_roots.waiting_goroutines!=1||parked_roots.matched_frames!=1||"
            "parked_roots.roots.size()!=1||parked_roots.roots[0]!=mark_receive||"
            "Runtime{}.collectStopTheWorld(mark_scheduler)!=abi::Status::InvalidArgument||"
            "runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=managed_parked||"
            "runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=managed_parked)return 62;"
            "std::uint64_t mark_receive_root=0;if(!rootChannel(runtime,mark_receive,mark_receive_root)||"
            "runtime.beginConcurrentMark()!=abi::Status::Ok)return 37;"
            "void*mark_receive_raw=nullptr;if(runtime.allocate(node_type,1,mark_receive_raw)"
            "!=abi::Status::Ok)return 38;auto*mark_receive_target=static_cast<Node*>(mark_receive_raw);"
            "mark_receive_target->value=149;PointerStore(mark_receive,mark_receive_target);"
            "if(!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Finished))return 39;"
            "if(!mark_receiver.returned)return 51;if(mark_receiver.value!=mark_receive_target){"
            "std::fprintf(stderr,\"active-mark receive mismatch expected=%p actual=%p\\n\","
            "static_cast<void*>(mark_receive_target),static_cast<void*>(mark_receiver.value));return 52;}"
            "if(mark_receiver.value->value!=149)return 53;if(!finishMark(runtime))return 54;"
            "unrootChannel(runtime,mark_receive_root);mark_receive=nullptr;"
            "if(!reap(runtime,mark_scheduler)||"
            "runtime.allocationStats().live_bytes!=baseline)return 40;"
            "Channel*mark_send=makePointerOn(mark_scheduler,mark_machine,0);if(!mark_send)return 41;"
            "void*mark_send_raw=nullptr;if(runtime.allocate(node_type,1,mark_send_raw)"
            "!=abi::Status::Ok)return 42;auto*mark_send_target=static_cast<Node*>(mark_send_raw);"
            "mark_send_target->value=163;PointerSendTask mark_sender{mark_send,mark_send_target};"
            "std::uint64_t mark_send_root=0;"
            "std::uint64_t mark_sender_g=0;if(mark_scheduler.spawn(pointerSendEntry,&mark_sender,"
            "mark_sender_g,1)!=SchedulerStatus::Ok||"
            "!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Parked))return 43;"
            "auto committed_send_live=runtime.allocationStats().live_bytes;aggregate_roots={};"
            "if(mark_scheduler.snapshotParkedRoots(aggregate_roots)!=SchedulerStatus::Ok||"
            "aggregate_roots.waiting_goroutines!=1||aggregate_roots.roots.size()!=1||"
            "!aggregate_roots.dynamic_roots.empty()){std::fprintf(stderr,"
            "\"committed send roots waiting=%llu strict=%zu dynamic=%zu\\n\","
            "static_cast<unsigned long long>(aggregate_roots.waiting_goroutines),"
            "aggregate_roots.roots.size(),aggregate_roots.dynamic_roots.size());return 89;}"
            "if(runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=committed_send_live){std::fprintf(stderr,"
            "\"committed send first STW before=%llu after=%llu\\n\","
            "static_cast<unsigned long long>(committed_send_live),"
            "static_cast<unsigned long long>(runtime.allocationStats().live_bytes));return 90;}"
            "if(runtime.collectStopTheWorld(mark_scheduler)!=abi::Status::Ok||"
            "runtime.allocationStats().live_bytes!=committed_send_live){std::fprintf(stderr,"
            "\"committed send second STW before=%llu after=%llu\\n\","
            "static_cast<unsigned long long>(committed_send_live),"
            "static_cast<unsigned long long>(runtime.allocationStats().live_bytes));return 91;}"
            "if("
            "!rootChannel(runtime,mark_send,mark_send_root)||"
            "runtime.beginConcurrentMark()!=abi::Status::Ok)return 43;"
            "Node*mark_send_received=PointerLoad(mark_send);"
            "if(mark_send_received!=mark_send_target||mark_send_received->value!=163||"
            "!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Finished)||"
            "!mark_sender.returned||!finishMark(runtime))return 44;"
            "unrootChannel(runtime,mark_send_root);mark_send=nullptr;"
            "if(!reap(runtime,mark_scheduler)||"
            "runtime.allocationStats().live_bytes!=baseline)return 45;"
            "Channel*mark_close=makePointerOn(mark_scheduler,mark_machine,0);if(!mark_close)return 46;"
            "std::uint64_t mark_close_root=0;if(!rootChannel(runtime,mark_close,mark_close_root))return 64;"
            "PointerReceiveTask mark_close_receiver{mark_close};std::uint64_t mark_close_g=0;"
            "if(mark_scheduler.spawn(pointerReceiveEntry,&mark_close_receiver,mark_close_g,1)"
            "!=SchedulerStatus::Ok||!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Parked)||"
            "runtime.beginConcurrentMark()!=abi::Status::Ok)return 47;Close(mark_close);"
            "if(!runOne(mark_scheduler,mark_machine,GoroutineStopReason::Finished)||"
            "!mark_close_receiver.returned||mark_close_receiver.value||!finishMark(runtime))return 48;"
            "unrootChannel(runtime,mark_close_root);mark_close=nullptr;if(!reap(runtime,mark_scheduler)||"
            "runtime.allocationStats().live_bytes!=baseline)return 49;auto mark_stats=mark_scheduler.stats();"
            "if(mark_stats.parks!=6||mark_stats.wait_nodes_woken!=6||"
            "mark_stats.parked_stack_relocations!=1)return 50;"
            "Scheduler scheduler;std::uint64_t machine=0;"
            "if(scheduler.registerMachine(machine)!=SchedulerStatus::Ok||"
            "scheduler.acquireProcessor(machine,1)!=SchedulerStatus::Ok)return 8;"
            "Channel*handoff=makeOn(scheduler,machine,0);if(!handoff)return 9;"
            "ReceiveTask receiver{handoff};std::uint64_t receiver_g=0;"
            "if(scheduler.spawn(receiveEntry,&receiver,receiver_g,1)!=SchedulerStatus::Ok||"
            "!runOne(scheduler,machine,GoroutineStopReason::Parked))return 10;"
            "SendTask sender{handoff,83};std::uint64_t sender_g=0;"
            "if(scheduler.spawn(sendEntry,&sender,sender_g,1)!=SchedulerStatus::Ok||"
            "!runOne(scheduler,machine,GoroutineStopReason::Finished)||"
            "!runOne(scheduler,machine,GoroutineStopReason::Finished)||receiver.value!=83||"
            "!receiver.returned||!sender.returned)return 11;"
            "handoff=nullptr;Channel*close_receive=makeOn(scheduler,machine,0);if(!close_receive)return 12;"
            "ReceiveOKTask receive_ok{close_receive};std::uint64_t receive_ok_g=0;"
            "if(scheduler.spawn(receiveOKEntry,&receive_ok,receive_ok_g,1)!=SchedulerStatus::Ok||"
            "!runOne(scheduler,machine,GoroutineStopReason::Parked))return 13;Close(close_receive);"
            "if(!runOne(scheduler,machine,GoroutineStopReason::Finished)||receive_ok.received)return 14;"
            "close_receive=nullptr;Channel*close_send=makeOn(scheduler,machine,0);if(!close_send)return 15;"
            "RecoverSendTask recover_sender{close_send,97};std::uint64_t recover_sender_g=0;"
            "if(scheduler.spawn(recoverSendEntry,&recover_sender,recover_sender_g,1)!=SchedulerStatus::Ok||"
            "!runOne(scheduler,machine,GoroutineStopReason::Parked))return 16;Close(close_send);"
            "if(!runOne(scheduler,machine,GoroutineStopReason::Finished)||recover_sender.result!=71)return 17;"
            "close_send=nullptr;Scheduler nil_scheduler;std::uint64_t nil_machine=0;"
            "if(nil_scheduler.registerMachine(nil_machine)!=SchedulerStatus::Ok||"
            "nil_scheduler.acquireProcessor(nil_machine,1)!=SchedulerStatus::Ok)return 18;"
            "ReceiveTask nil_receiver;SendTask nil_sender{nullptr,109};"
            "std::uint64_t nil_receiver_g=0,nil_sender_g=0;"
            "if(nil_scheduler.spawn(receiveEntry,&nil_receiver,nil_receiver_g,1)!=SchedulerStatus::Ok||"
            "nil_scheduler.spawn(sendEntry,&nil_sender,nil_sender_g,1)!=SchedulerStatus::Ok||"
            "!runOne(nil_scheduler,nil_machine,GoroutineStopReason::Parked)||"
            "!runOne(nil_scheduler,nil_machine,GoroutineStopReason::Parked))return 19;"
            "auto nil_stats=nil_scheduler.stats();auto nil_metrics=nil_scheduler.metrics();"
            "if(nil_receiver.returned||nil_sender.returned||nil_receiver.value!=-1||"
            "nil_metrics.waiting!=2||nil_metrics.runnable||nil_stats.wait_nodes_prepared!=2||"
            "nil_stats.wait_nodes_committed!=2||nil_stats.wait_nodes_woken||"
            "nil_stats.wait_nodes_consumed||!nil_scheduler.detectDeadlock())return 20;"
            "if(!reap(runtime)||runtime.allocationStats().live_bytes!=baseline)return 65;"
            "auto stats=scheduler.stats();"
            "std::printf(\"channel-production-ok buffered=73 nil=31 double=41 closed-send=51 pointer=%lld payload=%lld/%lld rooted-stw=2 released=2 active-mark=3 frame-relocations=1 mark-parks=%llu mark-wakes=%llu handoff=%lld closed-receive=0 blocked-send=%lld parks=%llu wakes=%llu nil-parks=%llu nil-wakes=%llu nil-waiting=%llu deadlock=1\\n\","
            "static_cast<long long>(pointer_value),static_cast<long long>(payload_value),"
            "static_cast<long long>(payload_tag),static_cast<unsigned long long>(mark_stats.parks),"
            "static_cast<unsigned long long>(mark_stats.wait_nodes_woken),"
            "static_cast<long long>(receiver.value),static_cast<long long>(recover_sender.result),"
            "static_cast<unsigned long long>(stats.parks),static_cast<unsigned long long>(stats.wait_nodes_woken),"
            "static_cast<unsigned long long>(nil_stats.parks),static_cast<unsigned long long>(nil_stats.wait_nodes_woken),"
            "static_cast<unsigned long long>(nil_metrics.waiting));"
            "return 0;}\n",
            encoding="utf-8")
        executable = artifact / "channel-production"
        link_command = [arguments.clang.resolve(), "-std=c++20", "-O2", "-fno-exceptions",
                        "-fno-rtti", "-I", arguments.include_root.resolve(), harness,
                        object_path, arguments.runtime_library.resolve(), "-lstdc++", "-lm",
                        "-pthread"]
        if arguments.sanitize_runtime:
            link_command.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        link_command.extend(["-o", executable])
        run(link_command)
        executed = run([executable], sanitizer_environment)
        expected_prefix = ("channel-production-ok buffered=73 nil=31 double=41 "
                           "closed-send=51 pointer=109 payload=127/37 rooted-stw=2 released=2 "
                           "active-mark=3 frame-relocations=1 mark-parks=6 mark-wakes=6 "
                           "handoff=83 closed-receive=0 blocked-send=71 ")
        require(executed.stdout.startswith(expected_prefix) and
                "parks=3 wakes=3 nil-parks=2 nil-wakes=0 nil-waiting=2 deadlock=1\n" in
                executed.stdout,
                "channel production link-run result changed: " + executed.stdout)

        report = {
            "schema_version": 1,
            "id": "book-10-channel-production-v1",
            "object_sha256": digest(object_path),
            "executable_sha256": digest(executable),
            "body_symbols": stable_names,
            "provider_relocations": relocation_counts,
            "managed_channel_make_v2": True,
            "stack_maps": {
                "physical_functions": physical_function_count,
                "physical_records": physical_record_count,
                "semantic_sites": semantic_site_count,
                "semantic_roots": semantic_root_count,
                "relocation_sites": relocation_site_count,
                "runtime_installed": True,
                "exact_parked_roots": 1,
                "parked_frames_matched": 1,
            },
            "behavior": {
                "buffered_value": 73,
                "unbuffered_handoff": 83,
                "closed_receive_ok": False,
                "nil_close_recovery": 31,
                "double_close_recovery": 41,
                "send_closed_recovery": 51,
                "blocked_send_recovery": 71,
                "pointer_payload_value": 109,
                "aggregate_payload_value": 127,
                "aggregate_payload_tag": 37,
                "pointer_payload_stw_retained": True,
                "aggregate_payload_stw_retained": True,
                "drained_payload_roots_released": 2,
                "active_mark_pointer_handoffs": 3,
                "parked_stack_relocations": 1,
                "parked_managed_handle_stw_retained": 2,
                "committed_pointer_send_stack_roots": 1,
                "committed_pointer_send_managed_staging_root": True,
                "committed_pointer_send_stw_cycles": 2,
                "compiler_global_root_ranges": 1,
                "compiler_global_channel_stw_retained": True,
                "aggregate_struct_channel_stw_retained": True,
                "aggregate_array_channels_stw_retained": 2,
                "interface_dynamic_channel_stw_retained": True,
                "aggregate_interface_root_parks": 3,
                "runnable_collection_rejected": True,
                "wrong_runtime_collection_rejected": True,
                "managed_handles_finalized_and_reclaimed": True,
                "active_mark_parks": 3,
                "active_mark_wakes": 3,
                "parks": 3,
                "wakes": 3,
                "nil_send_receive_parks": 2,
                "nil_send_receive_wakes": 0,
                "nil_send_receive_waiting": 2,
                "nil_send_receive_deadlock_visible": True,
            },
            "trap_instructions": 0,
            "passed": True,
        }
        arguments.report.resolve().parent.mkdir(parents=True, exist_ok=True)
        arguments.report.resolve().write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("PASS Book 10 channel production: make/len/cap/send/receive/close, "
              "pointer/aggregate buffered roots survive STW, active-mark unbuffered staging "
              "delivers and releases, nil blocking, "
              "nil/double/send-closed recover, buffered/unbuffered and wakeups exact")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print("FAIL Book 10 channel production: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Build and link-run the pinned Go 1.24.6 internal/coverage/rtcov package."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "config" / "quality" / "book-10-inventory.json"
BOOTSTRAP = ROOT / "config" / "quality" / "book-10-bootstrap.json"
PACKAGE = "internal/coverage/rtcov"
SOURCE = "src/internal/coverage/rtcov/rtcov.go"
EXPECTED_SUCCESS = "PROBE status=success packages=2 root=internal/coverage/rtcov"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(command):
    return subprocess.run([str(item) for item in command], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def symbol(name):
    encoded = ""
    for byte in (PACKAGE + "." + name).encode("utf-8"):
        character = chr(byte)
        encoded += character if character.isalnum() or character == "_" else "${:02X}".format(byte)
    return "lions$" + encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--go-root", type=Path, required=True)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--llvm-readobj", type=Path, required=True)
    parser.add_argument("--llvm-objdump", type=Path, required=True)
    parser.add_argument("--artifact-directory", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        artifact = arguments.artifact_directory.resolve()
        if artifact.exists():
            shutil.rmtree(str(artifact))
        source_root = artifact / "source"
        package_root = source_root / "internal" / "coverage" / "rtcov"
        unsafe_root = source_root / "unsafe"
        package_root.mkdir(parents=True)
        unsafe_root.mkdir(parents=True)
        go_root = arguments.go_root.resolve()
        require((go_root / "VERSION").read_text(encoding="utf-8").startswith("go1.24.6\n"),
                "internal/coverage/rtcov probe requires Go 1.24.6")
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        package = next(item for item in inventory["packages"]
                       if item["import_path"] == PACKAGE)
        require(package["normal_dependencies"] == ["unsafe"] and
                package["providers"] == [] and package["go_files"] == [SOURCE],
                "internal/coverage/rtcov inventory closure changed")
        record = next(item for item in package["source_records"]
                      if item["path"] == SOURCE)
        source = go_root / SOURCE
        require(source.is_file() and sha256(source) == record["sha256"],
                "internal/coverage/rtcov source digest changed")
        shutil.copyfile(str(source), str(package_root / "rtcov.go"))
        unsafe_package = next(item for item in inventory["packages"]
                              if item["import_path"] == "unsafe")
        require(unsafe_package["go_files"] == ["src/unsafe/unsafe.go"],
                "unsafe source closure changed")
        shutil.copyfile(str(go_root / unsafe_package["go_files"][0]),
                        str(unsafe_root / "unsafe.go"))

        bootstrap = json.loads(BOOTSTRAP.read_text(encoding="utf-8"))
        publication = next(item for item in bootstrap["packages"]
                           if item["import_path"] == PACKAGE)
        require(publication["status"] == "portable-compiled" and
                publication["provider_count"] == 0 and
                publication["evidence_id"] ==
                "stdlib.internal-coverage-rtcov-production-probe" and
                publication["archive_built"] and publication["sdk_publishable"],
                "internal/coverage/rtcov publication record is incomplete or contradictory")

        archive = artifact / "internal-coverage-rtcov.lia"
        object_path = artifact / "internal-coverage-rtcov.o"
        completed = run([arguments.probe.resolve(), source_root, PACKAGE, archive,
                         artifact / "cache", arguments.linker.resolve(), object_path])
        require(completed.returncode == 0 and completed.stdout.strip() == EXPECTED_SUCCESS,
                "internal/coverage/rtcov production build failed: " +
                completed.stdout + completed.stderr)
        require(archive.is_file() and archive.stat().st_size > 0 and
                object_path.read_bytes()[:4] == b"\x7fELF",
                "production build did not publish a Lions archive and primary ELF object")
        add_meta = symbol("AddMeta")
        meta = symbol("Meta")
        inspected = run([arguments.llvm_readobj.resolve(), "--symbols", "--relocations",
                         object_path])
        providers = ("lions.rt.v0.allocate", "lions.rt.v0.typed_copy",
                     "lions.rt.v2.map_make", "lions.rt.v0.map_lookup",
                     "lions.rt.v0.map_insert", "lions.rt.v1.go_panic")
        require(inspected.returncode == 0 and add_meta in inspected.stdout and
                meta in inspected.stdout and all(item in inspected.stdout for item in providers),
                "internal/coverage/rtcov object lost AddMeta, Meta, or a provider relocation")
        disassembled = run([arguments.llvm_objdump.resolve(), "--disassemble", object_path])
        require(disassembled.returncode == 0 and "ud2" not in disassembled.stdout,
                "internal/coverage/rtcov object retained an llvm.trap instruction")

        adapter = artifact / "internal-coverage-rtcov-adapter.ll"
        adapter.write_text(
            "%Hash = type [16 x i8]\n"
            "%String = type {{ ptr, i64 }}\n"
            "declare i32 @\"{}\"(ptr, i32, %Hash, %String, i64, i8, i8)\n"
            "define i32 @Book10AddMeta(ptr %p, i32 %dlen, ptr %hash, ptr %path, "
            "i64 %pathlen, i64 %pkgid, i8 %cmode, i8 %cgran) {{\n"
            "  %h = load %Hash, ptr %hash, align 1\n"
            "  %s0 = insertvalue %String poison, ptr %path, 0\n"
            "  %s = insertvalue %String %s0, i64 %pathlen, 1\n"
            "  %r = call i32 @\"{}\"(ptr %p, i32 %dlen, %Hash %h, %String %s, "
            "i64 %pkgid, i8 %cmode, i8 %cgran)\n"
            "  ret i32 %r\n"
            "}}\n".format(add_meta, add_meta), encoding="utf-8")
        adapter_object = artifact / "internal-coverage-rtcov-adapter.o"
        compiled_adapter = run([arguments.clang.resolve(), "-c", adapter, "-o", adapter_object])
        require(compiled_adapter.returncode == 0,
                "internal/coverage/rtcov ABI adapter compile failed: " +
                compiled_adapter.stderr)

        runtime = artifact / "internal-coverage-rtcov-runtime.cpp"
        runtime.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n"
            "struct TypePrefix { std::uint32_t version; std::uint8_t kind, alignment; "
            "std::uint16_t reserved; std::uint32_t flags; std::uint32_t padding; "
            "std::uint64_t size; };\n"
            "struct Header { std::uint32_t version, size, operation, reserved; void *runtime; };\n"
            "struct AllocateFrame { Header header; const TypePrefix *type; std::uintptr_t count; void **result; };\n"
            "struct TypedCopyFrame { Header header; const TypePrefix *type; void *destination; const void *source; };\n"
            "struct MakeFrame { std::uint32_t version, size; void *runtime; const TypePrefix *key; const TypePrefix *value; void **result; };\n"
            "struct LookupFrame { Header header; void *map; const void *key; void *value; bool *found; };\n"
            "struct InsertFrame { Header header; void *map; const void *key; const void *value; };\n"
            "struct PanicFrame { std::uint32_t version, size, reason, flags; std::int64_t value, bound; std::int32_t status; std::uint32_t reserved; };\n"
            "struct TestMap { std::int64_t keys[32],values[32]; bool used[32]; };\n"
            "static_assert(sizeof(TypePrefix)==24 && offsetof(TypePrefix,size)==16);\n"
            "static_assert(sizeof(AllocateFrame)==48 && sizeof(TypedCopyFrame)==48 && "
            "sizeof(MakeFrame)==40 && sizeof(LookupFrame)==56 && sizeof(InsertFrame)==48);\n"
            "extern \"C\" int Book10Allocations=0, Book10TypedCopies=0, Book10MapMakes=0, Book10MapLookups=0, Book10MapInserts=0;\n"
            "extern \"C\" int Book10AllocateStatus=0, Book10MapMakeStatus=0, Book10MapLookupStatus=0, Book10MapInsertStatus=0, Book10PanicExit=90;\n"
            "extern \"C\" std::int32_t Allocate(void*) asm(\"lions.rt.v0.allocate\");\n"
            "extern \"C\" void TypedCopy(void*) asm(\"lions.rt.v0.typed_copy\");\n"
            "extern \"C\" std::int32_t MapMake(void*) asm(\"lions.rt.v2.map_make\");\n"
            "extern \"C\" std::int32_t MapLookup(void*) asm(\"lions.rt.v0.map_lookup\");\n"
            "extern \"C\" std::int32_t MapInsert(void*) asm(\"lions.rt.v0.map_insert\");\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void*) asm(\"lions.rt.v1.go_panic\");\n"
            "extern \"C\" std::int32_t HashString(...) asm(\"lions.rt.v0.hash_string\");\n"
            "extern \"C\" std::int32_t EqualString(...) asm(\"lions.rt.v0.equal_string\");\n"
            "extern \"C\" std::int32_t HashString(...){return 0;}\n"
            "extern \"C\" std::int32_t EqualString(...){return 0;}\n"
            "static bool header(const Header&h,std::uint32_t size,std::uint32_t op){return h.version==0&&h.size==size&&h.operation==op&&h.reserved==0&&h.runtime==nullptr;}\n"
            "extern \"C\" std::int32_t Allocate(void *raw){auto*f=(AllocateFrame*)raw;if(!f||!header(f->header,sizeof(*f),0)||!f->type||!f->type->size||!f->result)return 14;if(Book10AllocateStatus)return Book10AllocateStatus;if(f->count>1024||f->type->size>1024)return 5;*f->result=std::calloc(f->count?f->count:1,f->type->size);if(!*f->result)return 4;++Book10Allocations;return 0;}\n"
            "extern \"C\" void TypedCopy(void *raw){auto*f=(TypedCopyFrame*)raw;if(!f||!header(f->header,sizeof(*f),1)||!f->type||!f->destination||!f->source||!f->type->size)std::_Exit(81);std::memcpy(f->destination,f->source,f->type->size);++Book10TypedCopies;}\n"
            "extern \"C\" std::int32_t MapMake(void *raw){auto*f=(MakeFrame*)raw;if(!f||f->version!=2||f->size!=sizeof(*f)||f->runtime||!f->key||!f->value||!f->result||f->key->size!=8||f->value->size!=8)return 14;if(Book10MapMakeStatus)return Book10MapMakeStatus;auto*m=static_cast<TestMap*>(std::calloc(1,sizeof(TestMap)));if(!m)return 4;*f->result=m;++Book10MapMakes;return 0;}\n"
            "extern \"C\" std::int32_t MapLookup(void *raw){auto*f=(LookupFrame*)raw;if(!f||!header(f->header,sizeof(*f),2)||!f->key||!f->value||!f->found)return 14;if(Book10MapLookupStatus)return Book10MapLookupStatus;++Book10MapLookups;*f->found=false;*static_cast<std::int64_t*>(f->value)=0;if(!f->map)return 0;auto*m=static_cast<TestMap*>(f->map);auto key=*static_cast<const std::int64_t*>(f->key);for(int i=0;i<32;++i)if(m->used[i]&&m->keys[i]==key){*f->found=true;*static_cast<std::int64_t*>(f->value)=m->values[i];break;}return 0;}\n"
            "extern \"C\" std::int32_t MapInsert(void *raw){auto*f=(InsertFrame*)raw;if(!f||!header(f->header,sizeof(*f),3)||!f->key||!f->value)return 14;if(Book10MapInsertStatus)return Book10MapInsertStatus;if(!f->map)return 7;++Book10MapInserts;auto*m=static_cast<TestMap*>(f->map);auto key=*static_cast<const std::int64_t*>(f->key);auto value=*static_cast<const std::int64_t*>(f->value);for(int i=0;i<32;++i)if(m->used[i]&&m->keys[i]==key){m->values[i]=value;return 0;}for(int i=0;i<32;++i)if(!m->used[i]){m->used[i]=true;m->keys[i]=key;m->values[i]=value;return 0;}return 4;}\n"
            "extern \"C\" bool Book10MapValue(void*raw,std::int64_t key,std::int64_t*out){if(!raw||!out)return false;auto*m=static_cast<TestMap*>(raw);for(int i=0;i<32;++i)if(m->used[i]&&m->keys[i]==key){*out=m->values[i];return true;}return false;}\n"
            "extern \"C\" [[noreturn]] void GoPanic(const void *raw){auto*f=(const PanicFrame*)raw;if(!f||f->version!=1||f->size!=sizeof(*f)||f->reason!=4||f->flags!=1||f->status==0||f->reserved)std::_Exit(82);if(Book10PanicExit==90)std::fprintf(stderr,\"unexpected panic status=%d alloc=%d copy=%d make=%d lookup=%d insert=%d\\n\",f->status,Book10Allocations,Book10TypedCopies,Book10MapMakes,Book10MapLookups,Book10MapInserts);std::_Exit(Book10PanicExit);}\n",
            encoding="utf-8")
        runtime_object = artifact / "internal-coverage-rtcov-runtime.o"
        compiled_runtime = run([arguments.clang.resolve(), "-std=c++17", "-fno-exceptions",
                                "-fno-rtti", "-c", runtime, "-o", runtime_object])
        require(compiled_runtime.returncode == 0,
                "internal/coverage/rtcov runtime adapter compile failed: " +
                compiled_runtime.stderr)

        harness = artifact / "internal-coverage-rtcov-harness.cpp"
        harness.write_text(
            "#include <cstddef>\n#include <cstdint>\n#include <cstdio>\n#include <cstring>\n"
            "struct String{const char*data;std::int64_t length;};\n"
            "struct Hash{std::uint8_t bytes[16];};\n"
            "struct Blob{std::uint8_t*p;std::uint32_t length;Hash hash;String path;std::int64_t pkgid;std::uint8_t mode,granularity;};\n"
            "struct Slice{Blob*data;std::int64_t length,capacity;};\n"
            "struct MetaState{Slice list;void*pkgmap;bool dirty;};\n"
            "static_assert(sizeof(Blob)==64&&offsetof(Blob,length)==8&&offsetof(Blob,hash)==12&&offsetof(Blob,path)==32&&offsetof(Blob,pkgid)==48&&offsetof(Blob,mode)==56);\n"
            "static_assert(sizeof(MetaState)==40&&offsetof(MetaState,pkgmap)==24&&offsetof(MetaState,dirty)==32);\n"
            "extern \"C\" std::uint32_t Book10AddMeta(void*,std::uint32_t,const Hash*,const char*,std::int64_t,std::int64_t,std::uint8_t,std::uint8_t);\n"
            "extern \"C\" MetaState Meta asm(\"" + meta + "\");\n"
            "extern \"C\" int Book10Allocations,Book10TypedCopies,Book10MapMakes,Book10MapLookups,Book10MapInserts;\n"
            "extern \"C\" bool Book10MapValue(void*,std::int64_t,std::int64_t*);\n"
            "static bool same(const String&s,const char*p){return s.length==std::int64_t(std::strlen(p))&&!std::memcmp(s.data,p,s.length);}\n"
            "int main(){std::uint8_t payloads[4]={1,2,3,4};Hash hashes[4]{};for(int i=0;i<4;++i)for(int j=0;j<16;++j)hashes[i].bytes[j]=std::uint8_t(i*16+j);\n"
            "const std::uint32_t ids[]={Book10AddMeta(&payloads[0],11,&hashes[0],\"first\",5,-1,1,2),Book10AddMeta(&payloads[1],12,&hashes[1],\"second\",6,7,2,3),Book10AddMeta(&payloads[2],13,&hashes[2],\"duplicate\",9,7,3,4),Book10AddMeta(&payloads[3],14,&hashes[3],\"fourth\",6,8,4,5)};\n"
            "if(ids[0]!=1||ids[1]!=2||ids[2]!=0||ids[3]!=4||Meta.list.length!=4||Meta.list.capacity<4||!Meta.list.data||!Meta.pkgmap||Meta.dirty)return 1;\n"
            "const char*paths[]={\"first\",\"second\",\"duplicate\",\"fourth\"};const std::int64_t pkgids[]={-1,7,7,8};for(int i=0;i<4;++i){const Blob&b=Meta.list.data[i];if(b.p!=&payloads[i]||b.length!=std::uint32_t(11+i)||!same(b.path,paths[i])||b.pkgid!=pkgids[i]||b.mode!=i+1||b.granularity!=i+2||std::memcmp(&b.hash,&hashes[i],16))return 2+i;}\n"
            "std::int64_t value=-1;if(!Book10MapValue(Meta.pkgmap,7,&value)||value!=1||!Book10MapValue(Meta.pkgmap,8,&value)||value!=3||Book10MapValue(Meta.pkgmap,-1,&value))return 7;\n"
            "if(Book10MapMakes!=1||Book10MapLookups!=3||Book10MapInserts!=2||Book10Allocations<1||Book10TypedCopies<4)return 8;\n"
            "std::printf(\"rtcov-ok allocations=%d copies=%d\\n\",Book10Allocations,Book10TypedCopies);return 0;}\n",
            encoding="utf-8")
        executable = artifact / "internal-coverage-rtcov-run"
        linked = run([arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie",
                      "-fno-exceptions", "-fno-rtti", harness, adapter_object,
                      runtime_object, object_path, "-o", executable])
        require(linked.returncode == 0,
                "internal/coverage/rtcov harness link failed: " + linked.stderr)
        executed = run([executable])
        require(executed.returncode == 0 and executed.stdout.startswith("rtcov-ok "),
                "internal/coverage/rtcov AddMeta vectors failed: " +
                executed.stdout + executed.stderr + " exit=" + str(executed.returncode))

        panic_cases = (
            ("allocate", "Book10AllocateStatus", 4, 61, -1),
            ("map-make", "Book10MapMakeStatus", 4, 62, 7),
            ("map-lookup", "Book10MapLookupStatus", 3, 63, 7),
            ("map-insert", "Book10MapInsertStatus", 7, 64, 7),
        )
        for name, status_name, status, expected_exit, pkgid in panic_cases:
            case = artifact / ("internal-coverage-rtcov-" + name + ".cpp")
            case.write_text(
                "#include <cstdint>\nstruct Hash{std::uint8_t bytes[16];};\n"
                "extern \"C\" std::uint32_t Book10AddMeta(void*,std::uint32_t,const Hash*,const char*,std::int64_t,std::int64_t,std::uint8_t,std::uint8_t);\n"
                "extern \"C\" int " + status_name + ",Book10PanicExit;\n"
                "int main(){std::uint8_t p=1;Hash h{};" + status_name + "=" + str(status) +
                ";Book10PanicExit=" + str(expected_exit) +
                ";return Book10AddMeta(&p,1,&h,\"x\",1," + str(pkgid) + ",1,1);}\n",
                encoding="utf-8")
            case_executable = artifact / ("internal-coverage-rtcov-" + name + "-run")
            case_linked = run([arguments.clang.resolve(), "-std=c++17", "-fuse-ld=lld", "-no-pie",
                               "-fno-exceptions", "-fno-rtti", case, adapter_object,
                               runtime_object, object_path, "-o", case_executable])
            require(case_linked.returncode == 0,
                    name + " provider-status harness link failed: " + case_linked.stderr)
            case_executed = run([case_executable])
            require(case_executed.returncode == expected_exit,
                    name + " provider status did not reach Go panic frame: expected " +
                    str(expected_exit) + ", got " + str(case_executed.returncode))

        report = {
            "schema_version": 1,
            "id": "book-10-internal-coverage-rtcov-production-probe-v1",
            "go_version": "go1.24.6",
            "target": "linux/amd64",
            "root_package": PACKAGE,
            "dependencies": 1,
            "provider_requirements": 0,
            "production_archive_built": True,
            "publication_status": publication["status"],
            "publication_evidence_id": publication["evidence_id"],
            "sdk_publishable": publication["sdk_publishable"],
            "aggregate_global_size": 40,
            "cov_meta_blob_size": 64,
            "add_meta_vectors": 4,
            "duplicate_id_vectors": 1,
            "map_make_vectors": 1,
            "map_lookup_vectors": 3,
            "map_insert_vectors": 2,
            "provider_status_panics": len(panic_cases),
            "provider_relocations": len(providers),
            "llvm_traps": 0,
            "partial_objects": 0,
            "stdout": executed.stdout.strip(),
        }
        arguments.report.resolve().write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PASS Book 10 internal/coverage/rtcov: production archive, AddMeta aggregate append, map make/lookup/insert, 4 provider-status panics")
        return 0
    except (OSError, StopIteration, ValueError, json.JSONDecodeError) as error:
        print("FAIL Book 10 internal/coverage/rtcov: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

set -euo pipefail

usage() {
  echo "usage: $0 <llvm-project-source> <build-dir> <install-dir> [--configure-only]" >&2
}

if [[ $# -lt 3 || $# -gt 4 ]]; then
  usage
  exit 64
fi

if [[ ! -d "$1" ]]; then
  echo "error: LLVM source directory does not exist: $1" >&2
  exit 66
fi

llvm_source=$(realpath -e "$1")
llvm_build=$(realpath -m "$2")
llvm_install=$(realpath -m "$3")
mode=${4:-build-and-install}

if [[ "$mode" != "build-and-install" && "$mode" != "--configure-only" ]]; then
  usage
  exit 64
fi

if [[ ! -f "$llvm_source/llvm/CMakeLists.txt" ]]; then
  echo "error: not an llvm-project source root: $llvm_source" >&2
  exit 66
fi

for output_path in "$llvm_build" "$llvm_install"; do
  if [[ "$output_path" == "/" || "$output_path" == "$llvm_source" ||
        "$output_path" == "$llvm_source/"* ]]; then
    echo "error: build/install path must be outside the LLVM source tree: $output_path" >&2
    exit 64
  fi
done
if [[ "$llvm_build" == "$llvm_install" ]]; then
  echo "error: LLVM build and install directories must be distinct" >&2
  exit 64
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(realpath "$script_dir/../..")
python_program=${LIONS_PYTHON:-python3}
provenance_file="$repo_root/config/provenance/reference-sources.json"
if ! command -v "$python_program" >/dev/null 2>&1; then
  echo "error: baseline Python not found: $python_program" >&2
  exit 69
fi
expected_revision=$(
  "$python_program" -c \
    'import json,sys; data=json.load(open(sys.argv[1])); print(next(x["revision"] for x in data["sources"] if x["id"] == "llvm-clang-23"))' \
    "$provenance_file"
)

actual_revision=$(git -C "$llvm_source" rev-parse HEAD)
if [[ "$actual_revision" != "$expected_revision" ]]; then
  echo "error: LLVM revision mismatch" >&2
  echo "  expected: $expected_revision" >&2
  echo "  actual:   $actual_revision" >&2
  exit 65
fi

source_status=$(git -C "$llvm_source" status --porcelain)
if [[ -n "$source_status" ]]; then
  echo "error: LLVM source tree is not clean" >&2
  echo "$source_status" | sed -n '1,20p' >&2
  exit 65
fi

cmake_program=${CMAKE:-cmake}
bootstrap_cc=${CC:-gcc}
bootstrap_cxx=${CXX:-g++}
bootstrap_generator=${LIONS_LLVM_GENERATOR:-Unix Makefiles}

for program in "$python_program" "$cmake_program" "$bootstrap_cc" "$bootstrap_cxx"; do
  if ! command -v "$program" >/dev/null 2>&1; then
    echo "error: required bootstrap tool not found: $program" >&2
    exit 69
  fi
done

generator_arguments=(-G "$bootstrap_generator")
if [[ "$bootstrap_generator" == "Ninja" ]]; then
  build_program=${NINJA:-ninja}
elif [[ "$bootstrap_generator" == "Unix Makefiles" ]]; then
  build_program=${MAKE:-make}
else
  echo "error: unsupported LIONS_LLVM_GENERATOR: $bootstrap_generator" >&2
  exit 64
fi

if ! command -v "$build_program" >/dev/null 2>&1; then
  echo "error: generator program not found: $build_program" >&2
  exit 69
fi

"$cmake_program" -S "$llvm_source/llvm" -B "$llvm_build" "${generator_arguments[@]}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER="$bootstrap_cc" \
  -DCMAKE_CXX_COMPILER="$bootstrap_cxx" \
  -DCMAKE_INSTALL_PREFIX="$llvm_install" \
  -DCMAKE_MAKE_PROGRAM="$build_program" \
  -DLLVM_ENABLE_PROJECTS="clang;lld" \
  -DLLVM_ENABLE_RUNTIMES="compiler-rt" \
  -DCOMPILER_RT_SANITIZERS_TO_BUILD="asan;ubsan_minimal" \
  -DCOMPILER_RT_BUILD_LIBFUZZER=OFF \
  -DCOMPILER_RT_BUILD_MEMPROF=OFF \
  -DCOMPILER_RT_BUILD_ORC=OFF \
  -DCOMPILER_RT_BUILD_PROFILE=OFF \
  -DCOMPILER_RT_BUILD_XRAY=OFF \
  -DLLVM_TARGETS_TO_BUILD="X86;AArch64" \
  -DLLVM_ENABLE_ASSERTIONS=ON \
  -DLLVM_ENABLE_EH=OFF \
  -DLLVM_ENABLE_RTTI=OFF \
  -DLLVM_BUILD_LLVM_DYLIB=ON \
  -DLLVM_LINK_LLVM_DYLIB=ON \
  -DLLVM_INCLUDE_TESTS=OFF \
  -DLLVM_INCLUDE_EXAMPLES=OFF \
  -DLLVM_INCLUDE_BENCHMARKS=OFF \
  -DLLVM_ENABLE_BINDINGS=OFF \
  -DLLVM_ENABLE_LIBEDIT=OFF \
  -DLLVM_ENABLE_LIBXML2=OFF \
  -DLLVM_ENABLE_ZLIB=OFF \
  -DLLVM_ENABLE_ZSTD=OFF \
  -DLLVM_INSTALL_UTILS=ON

if [[ "$mode" == "--configure-only" ]]; then
  echo "configured LLVM 23 build: $llvm_build"
  exit 0
fi

build_jobs=${LIONS_BUILD_JOBS:-$(nproc)}
"$cmake_program" --build "$llvm_build" --target install --parallel "$build_jobs"

echo "installed LLVM 23 SDK: $llvm_install"
if [[ "$llvm_install" == "$repo_root/out/toolchains/llvm23" ]]; then
  echo "next: cmake --fresh --preset book-01-debug"
else
  echo "next: cmake --fresh --preset book-01-debug -DCMAKE_CXX_COMPILER=$llvm_install/bin/clang++ -DLLVM_DIR=$llvm_install/lib/cmake/llvm"
fi

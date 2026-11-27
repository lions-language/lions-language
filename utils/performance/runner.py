#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

"""Capture correctness-qualified raw performance samples from a JSON plan."""

import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from common import (
    HARNESS_VERSION,
    REPO_ROOT,
    SCHEMA_VERSION,
    HarnessError,
    execute,
    file_sha256,
    load_json,
    materialize_command,
    object_sha256,
    parse_go_benchmark_output,
    schedule_variants,
    utc_now,
    validate_command_manifest,
    validate_environment_record,
    validate_plan,
    write_json,
)


PROVENANCE_FILE = REPO_ROOT / "config/provenance/reference-sources.json"
REFERENCE_MACHINE_ROOT = REPO_ROOT / "docs/performance/reference-machines"
PERFORMANCE_SCRATCH_ROOT = REPO_ROOT / "out/tmp/performance"


def run_probe(argv, environment=None):
    if environment is None:
        probe_scratch = PERFORMANCE_SCRATCH_ROOT / "probe"
        probe_scratch.mkdir(parents=True, exist_ok=True)
        environment = os.environ.copy()
        environment["TMPDIR"] = str(probe_scratch)
    try:
        completed = subprocess.run(
            argv,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"argv": argv, "exit_code": 127, "stdout": "", "stderr": str(error)}
    return {
        "argv": argv,
        "exit_code": completed.returncode,
        "stdout": completed.stdout.strip(),
        "stderr": completed.stderr.strip(),
    }


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def first_cpuinfo_value(name):
    text = read_text("/proc/cpuinfo") or ""
    prefix = name + "\t"
    for line in text.splitlines():
        if line.startswith(prefix) or line.startswith(name + " "):
            _, _, value = line.partition(":")
            return value.strip() or None
    return None


def parse_lscpu(text):
    values = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            values[key.strip()] = value.strip()
    return values


def format_cpu_list(cpus):
    ordered = sorted(cpus)
    if not ordered:
        return ""
    ranges = []
    start = previous = ordered[0]
    for cpu in ordered[1:]:
        if cpu == previous + 1:
            previous = cpu
            continue
        ranges.append(str(start) if start == previous else "{}-{}".format(start, previous))
        start = previous = cpu
    ranges.append(str(start) if start == previous else "{}-{}".format(start, previous))
    return ",".join(ranges)


def memory_total_bytes():
    text = read_text("/proc/meminfo") or ""
    match = re.search(r"^MemTotal:\s+(\d+)\s+kB$", text, flags=re.MULTILINE)
    return int(match.group(1)) * 1024 if match else None


def cgroup_memory_limit_bytes():
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        value = read_text(path)
        if value and value != "max" and value.isdigit():
            parsed = int(value)
            if parsed < (1 << 60):
                return parsed
    return None


def collect_frequency_policy(allowed_cpus):
    governors = {}
    for cpu in sorted(allowed_cpus):
        value = read_text("/sys/devices/system/cpu/cpu{}/cpufreq/scaling_governor".format(cpu))
        if value is not None:
            governors[str(cpu)] = value
    return governors


def collect_base_environment(go_root, output_root, variant_environment=None):
    subprocess_scratch = PERFORMANCE_SCRATCH_ROOT / "subprocess"
    subprocess_scratch.mkdir(parents=True, exist_ok=True)
    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(subprocess_scratch),
        "GOROOT": str(go_root),
        "GOENV": "off",
        "GOTOOLCHAIN": "local",
        "GOCACHE": str(output_root / "cache/go-build"),
        "GOMODCACHE": str(output_root / "cache/go-mod"),
    }
    if variant_environment:
        reserved = sorted(
            set(variant_environment) & {"TMPDIR", "GOCACHE", "GOMODCACHE"}
        )
        if reserved:
            raise HarnessError(
                "variant environment cannot override repository-owned paths: {}".format(
                    ", ".join(reserved)
                )
            )
        environment.update(variant_environment)
    return environment


def resolve_go_baseline(plan):
    provenance = load_json(PROVENANCE_FILE)
    source = next(
        (item for item in provenance["sources"] if item["id"] == plan["go_baseline"]["source_id"]),
        None,
    )
    if source is None:
        raise HarnessError("Go source_id is not present in provenance registry")
    configured = os.environ.get(source["environment"])
    go_root = Path(configured).expanduser().resolve() if configured else (REPO_ROOT / source["default_path"]).resolve()
    if not go_root.is_dir():
        raise HarnessError("pinned Go source root does not exist: {}".format(go_root))
    expected_revision = plan["go_baseline"]["revision"]
    if source["revision"] != expected_revision:
        raise HarnessError("plan/provenance Go revision mismatch")

    revision_probe = run_probe(["git", "-C", str(go_root), "rev-parse", "HEAD"])
    actual_revision = revision_probe["stdout"]
    if revision_probe["exit_code"] != 0 or actual_revision != expected_revision:
        raise HarnessError(
            "Go revision mismatch: expected {}, actual {}".format(expected_revision, actual_revision or "<probe failed>")
        )
    dirty_probe = run_probe(["git", "-C", str(go_root), "status", "--porcelain"])
    if dirty_probe["exit_code"] != 0 or dirty_probe["stdout"]:
        raise HarnessError("pinned Go source tree must be clean for baseline capture")
    version_file = go_root / source["version_file"]
    version_line = (read_text(version_file) or "").splitlines()[0] if version_file.is_file() else ""
    if version_line != plan["go_baseline"]["version"]:
        raise HarnessError("Go VERSION mismatch: {}".format(version_line or "<missing>"))
    go_binary = go_root / "bin/go"
    if not go_binary.is_file():
        raise HarnessError("pinned Go binary is missing: {}".format(go_binary))

    identity_environment = collect_base_environment(
        go_root, PERFORMANCE_SCRATCH_ROOT / "identity"
    )
    version_probe = run_probe([str(go_binary), "version"], identity_environment)
    env_probe = run_probe(
        [str(go_binary), "env", "GOROOT", "GOVERSION", "GOHOSTOS", "GOHOSTARCH", "GOOS", "GOARCH", "GOTOOLDIR"],
        identity_environment,
    )
    env_lines = env_probe["stdout"].splitlines()
    go_tool_dir = go_root / "pkg/tool/linux_amd64"
    expected_lines = [str(go_root), "go1.24.6", "linux", "amd64", "linux", "amd64", str(go_tool_dir)]
    if version_probe["exit_code"] != 0 or version_probe["stdout"] != "go version go1.24.6 linux/amd64":
        raise HarnessError("unexpected pinned Go tool identity: {}".format(version_probe["stdout"]))
    if env_probe["exit_code"] != 0 or env_lines != expected_lines:
        raise HarnessError("pinned Go environment mismatch: {}".format(env_lines))
    tool_binaries = {}
    for tool_name in ("compile", "link"):
        tool_path = go_tool_dir / tool_name
        if not tool_path.is_file():
            raise HarnessError("pinned Go {} tool is missing: {}".format(tool_name, tool_path))
        tool_binaries[tool_name] = {"path": str(tool_path), "sha256": file_sha256(tool_path)}
    return {
        "source_id": source["id"],
        "source_root": str(go_root),
        "source_revision": actual_revision,
        "source_clean": True,
        "version": version_line,
        "binary": str(go_binary),
        "binary_sha256": file_sha256(go_binary),
        "binary_provenance": "prebuilt bin/go inside the clean pinned source checkout; build command unavailable; Book 1 control only",
        "version_output": version_probe["stdout"],
        "go_env": dict(zip(("GOROOT", "GOVERSION", "GOHOSTOS", "GOHOSTARCH", "GOOS", "GOARCH", "GOTOOLDIR"), env_lines)),
        "tool_binaries": tool_binaries,
    }


def workload_digest(root):
    root = Path(root)
    digest_input = []
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        digest_input.append({"path": str(path.relative_to(root)), "sha256": file_sha256(path)})
    return {"files": digest_input, "tree_sha256": object_sha256(digest_input)}


def lions_checkout_identity():
    top = run_probe(["git", "-C", str(REPO_ROOT), "rev-parse", "--show-toplevel"])
    revision = run_probe(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"])
    status = run_probe(["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--", "."])
    return {
        "source_root": str(REPO_ROOT),
        "git_toplevel": top["stdout"] if top["exit_code"] == 0 else None,
        "revision": revision["stdout"] if revision["exit_code"] == 0 else None,
        "status_porcelain": status["stdout"] if status["exit_code"] == 0 else None,
        "clean": status["exit_code"] == 0 and status["stdout"] == "",
    }


def load_reference_machine(path, actual):
    if path is None:
        return None, [
            "no registered reference-machine file was supplied",
            "exclusive CPU ownership is not proven",
            "fixed NUMA placement is not proven",
        ]
    path = Path(path).resolve()
    try:
        path.relative_to(REFERENCE_MACHINE_ROOT.resolve())
    except ValueError:
        raise HarnessError("reference-machine file must be inside docs/performance/reference-machines")
    machine = load_json(path)
    required = (
        "schema_version",
        "machine_id",
        "authority_enabled",
        "hostname",
        "exclusive_cpuset",
        "numa_policy",
        "owner",
        "expected_governor",
        "expected_turbo",
        "hardware",
        "software",
        "maintenance",
    )
    missing = [key for key in required if key not in machine]
    if missing:
        raise HarnessError("reference-machine file missing: {}".format(", ".join(missing)))
    reasons = []
    if machine["schema_version"] != 1 or machine["authority_enabled"] is not True:
        reasons.append("machine authority is not enabled")
    if machine.get("schema_id") != "lions.performance.reference-machine.v1":
        reasons.append("reference-machine schema id does not match")
    if machine["hostname"] != actual["hostname"]:
        reasons.append("hostname does not match registered machine")
    if machine["exclusive_cpuset"] != actual["allowed_cpu_list"]:
        reasons.append("process affinity does not match registered exclusive cpuset")
    if not actual["governors"] or any(value != machine["expected_governor"] for value in actual["governors"].values()):
        reasons.append("CPU governor is unavailable or does not match registration")
    if actual["turbo"] is None or actual["turbo"] != machine["expected_turbo"]:
        reasons.append("turbo state is unavailable or does not match registration")
    if (
        machine["numa_policy"] in (None, "unproven", "")
        or actual["numa_probe"]["exit_code"] != 0
        or machine["numa_policy"] not in actual["numa_probe"]["stdout"]
    ):
        reasons.append("registered NUMA policy is not fixed")
    hardware = machine["hardware"]
    missing_hardware = [
        key
        for key in (
            "cpu_model",
            "microcode",
            "sockets",
            "logical_cpu_count",
            "smt",
            "ram_bytes",
            "numa_nodes",
            "storage",
            "thermal_frequency_qualification",
            "load_generator_placement",
        )
        if key not in hardware
    ]
    if missing_hardware:
        reasons.append("hardware registration is incomplete: {}".format(", ".join(missing_hardware)))
    hardware_checks = (
        ("CPU model", hardware.get("cpu_model"), actual["lscpu"].get("Model name")),
        ("microcode", hardware.get("microcode"), actual["microcode"]),
        ("socket count", str(hardware.get("sockets")), actual["lscpu"].get("Socket(s)")),
        ("logical CPU count", str(hardware.get("logical_cpu_count")), actual["lscpu"].get("CPU(s)")),
        ("NUMA node count", str(hardware.get("numa_nodes")), actual["lscpu"].get("NUMA node(s)")),
        ("RAM size", hardware.get("ram_bytes"), actual["memory_total_bytes"]),
        ("SMT state", hardware.get("smt"), actual["smt"]),
    )
    for label, expected, observed in hardware_checks:
        if expected != observed:
            reasons.append("{} does not match registration".format(label))
    software = machine["software"]
    missing_software = [key for key in ("kernel", "glibc", "container_image_digest") if key not in software]
    if missing_software:
        reasons.append("software registration is incomplete: {}".format(", ".join(missing_software)))
    software_checks = (
        ("kernel", software.get("kernel"), actual["kernel"]),
        ("glibc", software.get("glibc"), actual["libc"]),
        ("container image digest", software.get("container_image_digest"), actual["container_image_digest"]),
    )
    for label, expected, observed in software_checks:
        if not observed or expected != observed:
            reasons.append("{} is unavailable or does not match registration".format(label))
    missing_maintenance = [
        key
        for key in ("environment_version", "last_noise_qualification", "overlap_series")
        if key not in machine["maintenance"]
    ]
    if missing_maintenance:
        reasons.append("maintenance registration is incomplete: {}".format(", ".join(missing_maintenance)))
    if not machine["maintenance"].get("last_noise_qualification"):
        reasons.append("noise qualification is not recorded")
    return machine, reasons


def collect_environment(plan, go_identity, output_root, reference_machine=None):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise HarnessError("Book 1 performance harness requires Linux x86-64")
    allowed_cpus = set(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else set(range(os.cpu_count() or 1))
    allowed_cpu_list = format_cpu_list(allowed_cpus)
    lscpu_probe = run_probe(["lscpu"])
    lscpu_values = parse_lscpu(lscpu_probe["stdout"])
    governors = collect_frequency_policy(allowed_cpus)
    no_turbo = read_text("/sys/devices/system/cpu/intel_pstate/no_turbo")
    turbo = None if no_turbo not in ("0", "1") else no_turbo == "0"
    libc_probe = run_probe(["getconf", "GNU_LIBC_VERSION"])
    numa_probe = run_probe(["numactl", "--show"]) if shutil.which("numactl") else {
        "argv": ["numactl", "--show"], "exit_code": 127, "stdout": "", "stderr": "numactl not found"
    }
    microcode = first_cpuinfo_value("microcode")
    host_memory = memory_total_bytes()
    smt_text = read_text("/sys/devices/system/cpu/smt/active")
    actual_authority = {
        "hostname": socket.gethostname(),
        "allowed_cpu_list": allowed_cpu_list,
        "governors": governors,
        "turbo": turbo,
        "numa_probe": numa_probe,
        "lscpu": lscpu_values,
        "microcode": microcode,
        "memory_total_bytes": host_memory,
        "smt": smt_text == "1",
        "kernel": platform.release(),
        "libc": libc_probe["stdout"] if libc_probe["exit_code"] == 0 else None,
        "container_image_digest": os.environ.get("LIONS_CONTAINER_IMAGE_DIGEST"),
    }
    machine, reasons = load_reference_machine(reference_machine, actual_authority)
    classification = "authoritative" if machine is not None and not reasons else "trend-only"
    if plan["claims"]["required_classification"] == "authoritative" and classification != "authoritative":
        raise HarnessError("authoritative run requested but preflight failed: {}".format("; ".join(reasons)))

    load_average = read_text("/proc/loadavg")
    base_environment = collect_base_environment(Path(go_identity["source_root"]), output_root)
    record = {
        "schema_id": "lions.performance.environment.v1",
        "schema_version": SCHEMA_VERSION,
        "captured_at_utc": utc_now(),
        "classification": classification,
        "authority": {
            "registered": machine is not None,
            "machine_id": machine["machine_id"] if machine else None,
            "registry_file": str(Path(reference_machine).resolve()) if reference_machine else None,
            "qualification_reasons": reasons,
        },
        "host": {
            "system": platform.system(),
            "kernel_release": platform.release(),
            "architecture": platform.machine(),
            "hostname": socket.gethostname(),
            "virtualization": lscpu_values.get("Virtualization type"),
            "hypervisor_vendor": lscpu_values.get("Hypervisor vendor"),
            "container_image_digest": actual_authority["container_image_digest"],
            "cgroup": read_text("/proc/self/cgroup"),
        },
        "cpu": {
            "model": lscpu_values.get("Model name") or first_cpuinfo_value("model name"),
            "vendor": lscpu_values.get("Vendor ID") or first_cpuinfo_value("vendor_id"),
            "microcode": microcode,
            "online_cpu_list": read_text("/sys/devices/system/cpu/online"),
            "process_affinity_cpu_list": allowed_cpu_list,
            "process_affinity_count": len(allowed_cpus),
            "socket_count": lscpu_values.get("Socket(s)"),
            "core_count_per_socket": lscpu_values.get("Core(s) per socket"),
            "threads_per_core": lscpu_values.get("Thread(s) per core"),
            "smt_active": smt_text,
            "governors_by_cpu": governors,
            "turbo_enabled": turbo,
            "lscpu_probe": lscpu_probe,
        },
        "memory": {
            "host_total_bytes": host_memory,
            "cgroup_limit_bytes": cgroup_memory_limit_bytes(),
        },
        "numa": {
            "online_nodes": read_text("/sys/devices/system/node/online"),
            "policy_probe": numa_probe,
            "fixed_policy_proven": classification == "authoritative",
        },
        "software": {
            "libc": libc_probe["stdout"] if libc_probe["exit_code"] == 0 else None,
            "python": platform.python_version(),
            "go": go_identity,
            "harness_version": HARNESS_VERSION,
            "lions_checkout": lions_checkout_identity(),
        },
        "process_environment": base_environment,
        "noise_probe": {
            "proc_loadavg": load_average,
            "load_average_1_5_15": list(os.getloadavg()) if hasattr(os, "getloadavg") else None,
        },
    }
    validate_environment_record(record)
    return record


def command_template_for_variant(plan, variant, phase):
    overrides = variant.get("commands", {})
    return overrides.get(phase, plan["commands"][phase])


def materialize_commands(plan, go_identity, output_root):
    workload_root = (REPO_ROOT / plan["workload"]["root"]).resolve()
    if not workload_root.is_dir():
        raise HarnessError("workload root does not exist: {}".format(workload_root))
    commands = []
    by_variant = {}
    for variant in plan["variants"]:
        variant_id = variant["id"]
        binary = output_root / "bin" / (variant_id + ".test")
        variables = {
            "repo_root": str(REPO_ROOT),
            "workload_root": str(workload_root),
            "output_root": str(output_root),
            "binary": str(binary),
            "go": go_identity["binary"],
            "variant_id": variant_id,
        }
        variables.update(variant.get("variables", {}))
        environment = collect_base_environment(
            Path(go_identity["source_root"]), output_root, variant["environment"]
        )
        phase_commands = {}
        for phase in ("build", "correctness", "benchmark"):
            materialized = materialize_command(command_template_for_variant(plan, variant, phase), variables)
            command_id = "{}:{}".format(phase, variant_id)
            record = {
                "command_id": command_id,
                "phase": phase,
                "variant_id": variant_id,
                "argv": materialized["argv"],
                "cwd": materialized["cwd"],
                "timeout_seconds": materialized["timeout_seconds"],
                "environment": environment,
            }
            record["command_sha256"] = object_sha256(record)
            commands.append(record)
            phase_commands[phase] = record
        by_variant[variant_id] = {
            "binary": binary,
            "environment": environment,
            "commands": phase_commands,
        }
    manifest = {
        "schema_id": "lions.performance.command-manifest.v1",
        "schema_version": SCHEMA_VERSION,
        "plan_id": plan["plan_id"],
        "environment_policy": {
            "inherit_parent": False,
            "description": "Only the recorded environment map is passed to subprocesses.",
        },
        "commands": commands,
    }
    validate_command_manifest(manifest)
    return manifest, by_variant, workload_root


def execute_command_record(record):
    command = {
        "argv": record["argv"],
        "cwd": record["cwd"],
        "timeout_seconds": record["timeout_seconds"],
    }
    return execute(command, record["environment"])


def initialize_output(path):
    path = Path(path).resolve()
    if path.exists() and any(path.iterdir()):
        raise HarnessError("output directory must be absent or empty: {}".format(path))
    path.mkdir(parents=True, exist_ok=True)
    (path / "raw/warmup").mkdir(parents=True, exist_ok=True)
    (path / "raw/measurement").mkdir(parents=True, exist_ok=True)
    (path / "bin").mkdir(parents=True, exist_ok=True)
    return path


def capture(plan_path, output_path, reference_machine=None):
    plan_path = Path(plan_path).resolve()
    plan = validate_plan(load_json(plan_path))
    output_root = initialize_output(output_path)
    series_id = "{}-{}".format(plan["plan_id"], utc_now().replace(":", "").replace("-", ""))
    series = {
        "schema_id": "lions.performance.series.v1",
        "schema_version": SCHEMA_VERSION,
        "series_id": series_id,
        "plan_id": plan["plan_id"],
        "plan_path": str(plan_path),
        "source_plan_sha256": file_sha256(plan_path),
        "plan_sha256": None,
        "started_at_utc": utc_now(),
        "completed_at_utc": None,
        "status": "running",
        "result_classification": None,
        "performance_conclusion_allowed": plan["claims"]["performance_conclusion"],
        "phase_order": ["preflight", "build", "correctness", "warmup", "measurement", "analysis"],
        "failure": None,
    }
    write_json(output_root / "plan.json", plan)
    series["plan_sha256"] = file_sha256(output_root / "plan.json")
    write_json(output_root / "series.json", series)
    try:
        go_identity = resolve_go_baseline(plan)
        environment = collect_environment(plan, go_identity, output_root, reference_machine)
        series["result_classification"] = environment["classification"]
        series["performance_conclusion_allowed"] = (
            plan["claims"]["performance_conclusion"] and environment["classification"] == "authoritative"
        )
        write_json(output_root / "environment.json", environment)

        command_manifest, variants, workload_root = materialize_commands(plan, go_identity, output_root)
        write_json(output_root / "commands.json", command_manifest)
        source_record = workload_digest(workload_root)
        source_record.update({"workload_id": plan["workload"]["id"], "root": str(workload_root)})
        write_json(output_root / "workload-source.json", source_record)

        build_entries = []
        binary_lines = []
        for variant in plan["variants"]:
            variant_id = variant["id"]
            command = variants[variant_id]["commands"]["build"]
            execution = execute_command_record(command)
            entry = {
                "variant_id": variant_id,
                "command_id": command["command_id"],
                "command_sha256": command["command_sha256"],
                "execution": execution,
                "binary": str(variants[variant_id]["binary"]),
                "binary_sha256": None,
            }
            if execution["exit_code"] != 0 or execution["timed_out"]:
                build_entries.append(entry)
                write_json(output_root / "build.json", {"schema_version": 1, "entries": build_entries})
                raise HarnessError("build failed for variant {}".format(variant_id))
            binary = variants[variant_id]["binary"]
            if not binary.is_file():
                raise HarnessError("build did not produce binary: {}".format(binary))
            entry["binary_sha256"] = file_sha256(binary)
            build_entries.append(entry)
            binary_lines.append("{}  {}".format(entry["binary_sha256"], binary.relative_to(output_root)))
        write_json(output_root / "build.json", {"schema_version": 1, "entries": build_entries})
        (output_root / "binaries.sha256").write_text("\n".join(sorted(binary_lines)) + "\n", encoding="utf-8")

        correctness_entries = []
        for variant in plan["variants"]:
            variant_id = variant["id"]
            command = variants[variant_id]["commands"]["correctness"]
            execution = execute_command_record(command)
            ok = execution["exit_code"] == 0 and not execution["timed_out"]
            correctness_entries.append(
                {
                    "variant_id": variant_id,
                    "command_id": command["command_id"],
                    "command_sha256": command["command_sha256"],
                    "ok": ok,
                    "execution": execution,
                }
            )
            if not ok:
                correctness = {"schema_version": 1, "all_ok": False, "entries": correctness_entries}
                write_json(output_root / "correctness.json", correctness)
                raise HarnessError("correctness failed for variant {}".format(variant_id))
        correctness = {"schema_version": 1, "all_ok": True, "entries": correctness_entries}
        correctness_sha256 = object_sha256(correctness)
        correctness["record_sha256"] = correctness_sha256
        write_json(output_root / "correctness.json", correctness)

        variant_ids = [variant["id"] for variant in plan["variants"]]
        warmup_schedule = schedule_variants(
            variant_ids,
            plan["sampling"]["warmups_per_variant"],
            plan["sampling"]["seed"] ^ 0xA5A5A5A5A5A5A5A5,
        )
        measurement_schedule = schedule_variants(
            variant_ids,
            plan["sampling"]["valid_samples_per_variant"],
            plan["sampling"]["seed"],
        )
        write_json(
            output_root / "schedule.json",
            {
                "schema_version": 1,
                "algorithm": "xorshift64star-fisher-yates-per-pair-v1",
                "seed": plan["sampling"]["seed"],
                "warmup": warmup_schedule,
                "measurement": measurement_schedule,
            },
        )

        def run_schedule(phase, schedule):
            phase_root = output_root / "raw" / phase
            for sequence, item in enumerate(schedule):
                variant_id = item["variant_id"]
                command = variants[variant_id]["commands"]["benchmark"]
                execution = execute_command_record(command)
                valid = execution["exit_code"] == 0 and not execution["timed_out"]
                benchmark_result = None
                failure = None
                if valid:
                    try:
                        benchmark_result = parse_go_benchmark_output(
                            execution["stdout"], plan["workload"]["benchmark_name"]
                        )
                        if plan["workload"]["primary_metric"] not in benchmark_result["metrics"]:
                            raise HarnessError(
                                "primary metric {} missing".format(plan["workload"]["primary_metric"])
                            )
                    except HarnessError as error:
                        valid = False
                        failure = str(error)
                else:
                    failure = "benchmark command exited {}{}".format(
                        execution["exit_code"], " after timeout" if execution["timed_out"] else ""
                    )
                sample = {
                    "schema_id": "lions.performance.raw-sample.v1",
                    "schema_version": SCHEMA_VERSION,
                    "sample_id": "{}-{:04d}".format(phase, sequence),
                    "plan_id": plan["plan_id"],
                    "variant_id": variant_id,
                    "phase": phase,
                    "included_in_analysis": phase == "measurement" and valid,
                    "valid": valid,
                    "failure": failure,
                    "pair_index": item["pair_index"],
                    "order_index": item["order_index"],
                    "command_id": command["command_id"],
                    "command_sha256": command["command_sha256"],
                    "execution": execution,
                    "benchmark_result": benchmark_result,
                    "correctness_sha256": correctness_sha256,
                }
                write_json(phase_root / (sample["sample_id"] + ".json"), sample)
                if not valid:
                    raise HarnessError("invalid raw sample {}: {}".format(sample["sample_id"], failure))

        run_schedule("warmup", warmup_schedule)
        run_schedule("measurement", measurement_schedule)
        series["status"] = "captured"
        series["completed_at_utc"] = utc_now()
        write_json(output_root / "series.json", series)
        return output_root
    except Exception as error:
        series["status"] = "failed"
        series["completed_at_utc"] = utc_now()
        series["failure"] = str(error)
        write_json(output_root / "series.json", series)
        if isinstance(error, HarnessError):
            raise
        raise HarnessError(str(error))


def preflight(plan_path, output_path, reference_machine=None):
    plan = validate_plan(load_json(plan_path))
    go_identity = resolve_go_baseline(plan)
    output_path = Path(output_path).resolve()
    environment = collect_environment(plan, go_identity, output_path.parent, reference_machine)
    write_json(output_path, environment)
    return environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    preflight_parser = subparsers.add_parser("preflight", help="validate and record the runner environment")
    preflight_parser.add_argument("--plan", required=True, type=Path)
    preflight_parser.add_argument("--output", required=True, type=Path)
    preflight_parser.add_argument("--reference-machine", type=Path)
    capture_parser = subparsers.add_parser("capture", help="build, verify, and collect raw samples")
    capture_parser.add_argument("--plan", required=True, type=Path)
    capture_parser.add_argument("--output", required=True, type=Path)
    capture_parser.add_argument("--reference-machine", type=Path)
    arguments = parser.parse_args()
    try:
        if arguments.command == "preflight":
            environment = preflight(arguments.plan, arguments.output, arguments.reference_machine)
            print("CLASSIFICATION {}".format(environment["classification"]))
            for reason in environment["authority"]["qualification_reasons"]:
                print("WARN {}".format(reason))
            print("ENVIRONMENT {}".format(arguments.output.resolve()))
        else:
            output = capture(arguments.plan, arguments.output, arguments.reference_machine)
            print("CAPTURED {}".format(output))
        return 0
    except HarnessError as error:
        print("ERROR {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

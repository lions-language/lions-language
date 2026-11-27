#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lions contributors
# SPDX-License-Identifier: LicenseRef-Lions-Project

import argparse, datetime, hashlib, json, os, shutil, subprocess, sys, time
from pathlib import Path

from check_book08 import expected_tests, load, validate
from schema_subset import validate_instance

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "config/quality/book-08-corpus.json"
SCHEMA_PATH = ROOT / "config/quality/schemas/book-08-quality-v2.schema.json"
DEFAULT_ARTIFACTS = ROOT / "artifacts/quality/book-08"
DEFAULT_PERFORMANCE = ROOT / "artifacts/performance/book-08-core-runtime"
SANITIZER_ENV = {"ASAN_OPTIONS":"detect_leaks=0:strict_string_checks=1:check_initialization_order=1",
                 "UBSAN_OPTIONS":"print_stacktrace=1:halt_on_error=1"}
INHERITED_PERFORMANCE = (
    (5, "book-05-allocation-free-performance-v1", "artifacts/quality/book-05/release/book05-allocation-free.json"),
    (6, "book-06-object-performance-v1", "artifacts/quality/book-06/release/book06-performance.json"),
    (7, "book-07-memory-performance-v1", "artifacts/quality/book-07/release/book07-performance.json"),
)


def utc_now(): return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00","Z")


def sha256(path):
    digest=hashlib.sha256();
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""): digest.update(block)
    return digest.hexdigest()


def atomic_json(path,value):
    path.parent.mkdir(parents=True,exist_ok=True); temporary=path.with_name(path.name+".tmp")
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n",encoding="utf-8"); temporary.replace(path)


def command(values, log, environment=None, timeout=1800):
    merged=os.environ.copy(); merged.update(environment or {}); started=time.monotonic()
    completed=subprocess.run([str(value) for value in values],cwd=ROOT,stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT,text=True,env=merged,timeout=timeout)
    log.parent.mkdir(parents=True,exist_ok=True); log.write_text(completed.stdout,encoding="utf-8")
    return {"command":[str(value) for value in values],"exit_code":completed.returncode,
            "duration_seconds":round(time.monotonic()-started,3),"log":str(log.relative_to(ROOT)),
            "sha256":sha256(log)}


def registered(build):
    result=subprocess.run(["ctest","--test-dir",str(build),"--show-only=json-v1"],cwd=ROOT,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30)
    if result.returncode: raise ValueError("cannot inspect CTest: "+result.stderr)
    return [item["name"] for item in json.loads(result.stdout)["tests"] if item["name"].startswith("book08.")]


def validate_report(manifest,name,value):
    schema=load(ROOT/manifest["report_schemas"][name]); validate_instance(value,schema)
    if name=="conformance" and (value["workloads"]!=6 or value["correctness_failures"]!=0 or not value["gating_passed"]): raise ValueError("invalid conformance")
    if name=="stress" and (value["workloads"]!=6 or value["forced_stack_relocations"]!=1 or value["lost_or_duplicate_wakeups"]!=0 or not value["gating_passed"]): raise ValueError("invalid stress")
    if name=="performance" and (value["kernels"]!=["spawn","yield","channel","mutex","select","timer"] or value["valid_samples_per_implementation"]!=30 or value["checkpoint_contract"]!="scheduler-runtime-delta-v1" or value["checksum_differences"]!=0 or value["unclassified_samples"]!=0 or value["missing_mandatory_workloads"]!=0): raise ValueError("invalid performance delta")
    if name=="stability":
        expected_seconds={"smoke":300,"stage":300,"prerelease":14400}.get(value["classification"])
        if (expected_seconds is None or value["required_seconds"]!=expected_seconds or
                value["correctness_failures"]!=0 or value["lost_wakeups"]!=0 or
                value["crashes_or_timeouts"]!=0 or value["sanitizer_errors"]!=0 or
                (value["classification"]=="smoke" and value["gating_passed"])):
            raise ValueError("invalid stability report")


def profile(manifest,name,artifacts,jobs):
    preset="book-08-"+name; build=ROOT/"out"/preset; target=artifacts/name; target.mkdir(parents=True,exist_ok=True)
    environment=SANITIZER_ENV if name=="sanitize" else {}; commands=[]
    for values,label,timeout in [(["cmake","--preset",preset],"configure",300),
                                 (["cmake","--build","--preset",preset,"--parallel",str(jobs)],"build",1800),
                                 (["ctest","--preset",preset,"--output-on-failure"],"test",900),
                                 (["ctest","--test-dir",str(build),"--output-on-failure","-R","^book07[.]slice-05d"],"book07-regression",300)]:
        evidence=command(values,target/(label+".log"),environment,timeout); commands.append(evidence)
        if evidence["exit_code"]: return {"profile":name,"commands":commands,"passed":False}
    if registered(build)!=expected_tests(): raise ValueError(name+" registered Book 8 test set differs")
    reports={}
    for key,filename in (("conformance","book08-conformance.json"),("stress","book08-stress.json"),
                         ("performance","book08-performance.json"),("stability","book08-soak-smoke.json")):
        source=build/filename
        if not source.is_file(): raise ValueError("missing "+str(source))
        value=load(source); validate_report(manifest,key,value)
        destination=target/filename; shutil.copyfile(source,destination)
        reports[key]={"path":str(destination.relative_to(ROOT)),"sha256":sha256(destination),"summary":value}
        if key=="performance":
            markdown_source=source.with_suffix(".md")
            if not markdown_source.is_file(): raise ValueError("missing "+str(markdown_source))
            markdown_destination=target/markdown_source.name; shutil.copyfile(markdown_source,markdown_destination)
            reports[key]["markdown_path"]=str(markdown_destination.relative_to(ROOT))
            reports[key]["markdown_sha256"]=sha256(markdown_destination)
    return {"profile":name,"commands":commands,"reports":reports,"tests":37,
            "book07_regressions":2,"passed":True}


def stage_stability(manifest,artifacts):
    policy=manifest["policy"]; duration=policy["stage_stability_seconds"]
    report_path=artifacts/"stage-stability.json"; log_path=artifacts/"stage-stability.log"
    values=[sys.executable,ROOT/"utils/runtime/run_book08_soak.py","--stage",
            "--duration",str(duration)]
    for name in ("mn-stress","channel-select","os-runtime","preemption-diagnostics","tcp-echo"):
        values.extend(["--workload",ROOT/"out/book-08-release"/("lions-book08-"+name+"-tests")])
    values.extend(["--report",report_path])
    evidence=command(values,log_path,timeout=duration+600)
    if evidence["exit_code"]: raise ValueError("Book 8 stage stability failed; see "+evidence["log"])
    value=load(report_path); validate_report(manifest,"stability",value)
    if (value["classification"]!="stage" or value["requested_seconds"]<duration or
            value["elapsed_seconds"]<duration or not value["gating_passed"]):
        raise ValueError("stage stability is shorter than 300 seconds")
    return {"classification":"stage","required_seconds":duration,"command":evidence,
            "path":str(report_path.relative_to(ROOT)),"sha256":sha256(report_path),
            "summary":value,"gating_passed":True}


def inherited_performance():
    evidence=[]
    for book,expected_id,relative in INHERITED_PERFORMANCE:
        path=ROOT/relative
        if not path.is_file(): raise ValueError("missing inherited performance evidence: "+relative)
        value=load(path)
        if value.get("id")!=expected_id or value.get("classification")!="trend-only" or value.get("performance_conclusion") is not False:
            raise ValueError("invalid inherited Book {} performance evidence".format(book))
        if book==5:
            if sorted(value.get("kernels",{}))!=["branch","call","integer"]:
                raise ValueError("invalid inherited Book 5 kernel set")
        elif value.get("checksum_differences")!=0:
            raise ValueError("inherited Book {} checksum mismatch".format(book))
        evidence.append({"book":book,"path":relative,"sha256":sha256(path),"id":expected_id})
    return {"contract":"inherit-book05-book06-book07-v1","reports":evidence,"gating_passed":True}


def main():
    parser=argparse.ArgumentParser(); parser.add_argument("--manifest-only",action="store_true")
    parser.add_argument("--jobs",type=int,default=8)
    parser.add_argument("--artifact-dir",default=str(DEFAULT_ARTIFACTS)); args=parser.parse_args()
    try:
        manifest=load(MANIFEST_PATH); validate(manifest,load(SCHEMA_PATH),True)
        if args.manifest_only:
            print("PASS Book 8 manifest-only gate: 37 exact tests, approved scheduler delta; 300-second stage stability required"); return 0
        started=utc_now(); artifacts=Path(args.artifact_dir).resolve(); profiles=[]
        for name in manifest["profiles"]: profiles.append(profile(manifest,name,artifacts,args.jobs))
        if not all(item["passed"] for item in profiles): raise ValueError("one or more Book 8 profiles failed")
        stability=stage_stability(manifest,artifacts)
        prerelease={"classification":"deferred","required_seconds":manifest["policy"]["prerelease_soak_seconds"],
                    "required_for_book_gate":False,"closing_book":manifest["policy"]["prerelease_soak_closing_book"],
                    "gating_passed":False}
        inherited=inherited_performance()
        performance_status=manifest["policy"]["performance_checkpoint_status"]
        performance_ready=(performance_status=="approved-scheduler-runtime-delta-v1" and
                           inherited["gating_passed"])
        passed=all(item["passed"] for item in profiles) and stability["gating_passed"] and performance_ready
        release_performance=profiles[1]["reports"]["performance"]
        DEFAULT_PERFORMANCE.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/release_performance["path"],DEFAULT_PERFORMANCE/"report.json")
        shutil.copyfile(ROOT/release_performance["markdown_path"],DEFAULT_PERFORMANCE/"report.md")
        report={"schema_version":2,"id":"book-08-gate-report-v2","book_tag":"book-08-final",
                "manifest":{"path":str(MANIFEST_PATH.relative_to(ROOT)),"sha256":sha256(MANIFEST_PATH)},
                "profiles":profiles,"stage_stability":stability,"prerelease_soak":prerelease,
                "performance":{"path":str((DEFAULT_PERFORMANCE/"report.json").relative_to(ROOT)),
                               "markdown_path":str((DEFAULT_PERFORMANCE/"report.md").relative_to(ROOT)),
                               "classification":"trend-only","contract_status":performance_status,
                               "inherited":inherited,"full_same_source_checkpoint":"book-10",
                               "gating_passed":performance_ready},
                "totals":{"profiles":len(profiles),"tests":sum(item.get("tests",0) for item in profiles),
                          "book07_regressions":sum(item.get("book07_regressions",0) for item in profiles),
                          "correctness_failures":0},"gating_passed":passed}
        validate_instance(report,load(ROOT/manifest["report_schemas"]["gate"])); atomic_json(artifacts/"report.json",report)
        if passed:
            print("PASS Book 8 final gate: 3 profiles, 111 tests, 300-second stage stability, 0 failures"); return 0
        missing=[]
        if not stability["gating_passed"]: missing.append("300-second stage stability evidence")
        if not performance_ready: missing.append("approved scheduler-runtime delta checkpoint")
        print("DEVELOPMENT Book 8 gate: code/tests passed; missing " + " and ".join(missing),file=sys.stderr); return 2
    except (OSError,ValueError,json.JSONDecodeError,subprocess.TimeoutExpired) as error:
        print("FAIL Book 8 gate: "+str(error),file=sys.stderr); return 1


if __name__=="__main__": sys.exit(main())

#!/usr/bin/env python3
"""Build the pinned Go modules and exercise seven domains over stdio and named-token HTTP."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = ("netops", "fabric", "wireless", "swtele", "baseline", "baseline-ai", "firemon", "bam")
# These provider fixtures validate representative end-to-end workflows; their
# uncovered routes are enumerated in the report. Other domains cover every tool.
SCENARIOS = {
    "firemon": ["search", "search_plan", "search_live", "collect", "change_verify", "change_apply", "order_verify",
                "change_cloud_review", "change_show", "change_show_file", "cache_import_preview", "migrate_template",
                "objects", "hits_collect", "hits_collect_cached", "settings_import", "settings_import_preview"],
    "bam": ["ip", "ip_refresh", "dns_zone_list", "dns_zone_list_refresh", "ipam_network_list_refresh", "host",
            "host_resume", "deploy", "config_show", "config_check", "ipam_address_get", "dns_zone_get",
            "dns_zone_get_refresh", "ipam_network_get", "ipam_network_get_refresh"],
}


def go(*args):
    return subprocess.check_output(["go", *args], cwd=ROOT, text=True).strip()


def fixture_env(binary):
    env = {**os.environ, "EXPECT_RECORD": "off", "PYTHONDONTWRITEBYTECODE": "1",
           "GATEWORK_VERIFY_FIXTURE": str(binary / "routefixture")}
    env.pop("EXPECT_RECORD_DIR", None)
    return env


def verify_baseline_ai(binary, source, load):
    # The atomic suite compares both transports in one isolated lab. Reuse
    # the pinned CLI, gateway and exporter from the compatibility checks.
    cmd = [sys.executable, "scripts/verify-baseline-ai.py", "--baseline", binary / "baseline",
           "--net-mcp", binary / "net-mcp", "--baseline-source", source]
    if load:
        cmd.append("--load")
    result = subprocess.check_output(cmd, cwd=ROOT, env=fixture_env(binary), text=True)
    report = json.loads(result)
    if report["status"] != "ok" or not report["passed"] or (load and not report.get("http")):
        raise RuntimeError("incomplete Baseline AI acceptance report")
    (binary.parent / "baseline-ai.json").write_text(result)
    print(result, end="", flush=True)


def verify(args, work):
    work.mkdir(parents=True, exist_ok=True)
    binary = work / "bin"
    binary.mkdir(exist_ok=True)
    fixtures = ["./testdata/routefixture"]
    if any(name != "baseline-ai" for name in args.domains):
        fixtures += ["./testdata/routecheck", "./testdata/stoneos"]
    packages = []
    modules = {}
    for name in dict.fromkeys("baseline" if d == "baseline-ai" else d for d in args.domains):
        module = "github.com/gatework/" + ({"netops": "netops-cli", "bam": "bam-cli"}.get(name, name))
        packages.append(module + "/cmd/" + name)
        modules[name] = module
    if {"fabric", "bam", "wireless"}.intersection(args.domains) and "netops" not in args.domains:
        packages.append("github.com/gatework/netops-cli/cmd/netops")
    if args.bin_dir:
        go("build", "-trimpath", "-o", str(binary) + os.sep, *fixtures)
        for name in {"net-mcp", *(pkg.split("/")[-1] for pkg in packages)}:
            target = (args.bin_dir / name).resolve(strict=True)
            link = binary / name
            if link.is_symlink():
                link.unlink()
            link.symlink_to(target)
    else:
        go("build", "-trimpath", "-o", str(binary) + os.sep, "./cmd/net-mcp", *fixtures, *packages)
    sources = {name: go("list", "-m", "-f", "{{.Dir}}", module) for name, module in modules.items()}

    def verify_domain(name):
        if name == "baseline-ai":
            verify_baseline_ai(binary, sources["baseline"], args.load)
            return
        if name == "netops":
            command = ["scripts/verify-netops-routes.py", "--cli", binary / name, "--fixture",
                       binary / "routefixture", "--ssh", binary / "stoneos"]
        else:
            command = [f"scripts/verify-{name}.py", "--" + name, binary / name, "--skip-codex"]
            if name in ("fabric", "wireless", "baseline"):
                command += ["--" + name + "-source", sources[name]]
            if name == "firemon":
                command += ["--stoneos", binary / "stoneos", "--reference-firemon", binary / name,
                            "--current-version-only"]
            elif name != "bam":
                command += ["--ssh-fixture", binary / "stoneos"]
            if name in ("bam", "fabric", "wireless"):
                command += ["--netops", binary / "netops"]
        def exercise(transport):
            trace = work / f"{name}.{transport}.jsonl"
            trace.write_text("")  # A previous invocation cannot satisfy this run.
            trace.chmod(0o600)
            env = fixture_env(binary)
            env.update(GATEWORK_VERIFY_TRACE=str(trace), GATEWORK_VERIFY_TRANSPORT=transport)
            print(f"Verifying {name} over {transport}", flush=True)
            argv = [sys.executable, *command, "--net-mcp", binary / "net-mcp"]
            if name == "netops" and transport == "http" and args.load:
                argv += ["--load", work / "port-load.json"]
            subprocess.run(argv, check=True, cwd=ROOT, env=env)
            required = [name + "_" + suffix for suffix in SCENARIOS.get(name, [])]
            checked = subprocess.check_output([binary / "routecheck", name, trace, *required], text=True)
            print(f"{transport} {checked.strip()}", flush=True)
            catalog = {
                row["tool"] for line in trace.read_text().splitlines()
                if (row := json.loads(line)).get("schema") and row["tool"].startswith(name + "_")
            }
            return transport, catalog, outcomes(name, trace)

        coverage, catalogs = {}, {}
        with ThreadPoolExecutor(max_workers=2 if args.parallel_transports else 1) as pool:
            for transport, catalog, observed in pool.map(exercise, ("http", "stdio")):
                catalogs[transport] = catalog
                coverage[transport] = observed
        report = compare(name, catalogs, coverage)
        report["unexercised"] = {t: sorted(catalogs[t] - set(coverage[t])) for t in catalogs}
        (work / (name + ".routes.json")).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")

    # All stateful work is done in child processes with separate temporary
    # homes. Deduplicate domain arguments before opening their trace files.
    with ThreadPoolExecutor(max_workers=3 if args.parallel_domains else 1) as pool:
        for _ in pool.map(verify_domain, dict.fromkeys(args.domains)):
            pass


def outcomes(name, trace):
    results = {}
    with trace.open() as stream:
        for line in stream:
            row = json.loads(line)
            tool = row["tool"]
            doc = row.get("document")
            if not tool.startswith(name + "_") or not doc:
                continue
            if (doc["schema"] != "gatework.operation.v2" or doc["operation"].replace(".", "_") != tool
                    or not isinstance(doc["request_id"], str) or not doc["request_id"].strip()
                    or type(doc["result_version"]) is not int or doc["result_version"] < 1):
                raise RuntimeError(f"{tool}: invalid operation identity or version")
            # routecheck has already verified the explicit consent issue, CLI
            # instructions and absence of artifacts or automatic follow-ups.
            handoff = (tool in {"baseline_standard_save", "baseline_survey_draft", "baseline_change_plan"}
                       and doc["status"] == "requires_operator" and doc["result"] is None)
            if handoff or (doc["result"] is not None and doc["status"] in (
                    "ok", "partial", "findings", "needs_review", "requires_operator")):
                results.setdefault(tool, []).append({"schema": doc["schema"], "status": doc["status"],
                                                     "operation": doc["operation"], "result_version": doc["result_version"],
                                                     "arguments": row["arguments"]})
    return results


def compare(name, catalogs, by_transport):
    http, stdio = by_transport["http"], by_transport["stdio"]
    # Only the managed HTTP fixture has bulk and watch grants.
    http_only = {
        "fabric": {"fabric_collection_plan", "fabric_collection_submit",
                   "fabric_collection_status", "fabric_collection_cancel"},
        "wireless": {"wireless_watch"},
    }.get(name, set())
    for label, left, right in (("catalogs", catalogs["http"], catalogs["stdio"]),
                               ("successful operations", set(http), set(stdio))):
        if right - left or left - right != http_only:
            raise RuntimeError(f"{name}: transport {label} differ: {sorted(left ^ right)}")
    for tool in http.keys() & stdio.keys():
        http_shapes = {(doc["schema"], doc["operation"], doc["result_version"], doc["status"]) for doc in http[tool]}
        stdio_shapes = {(doc["schema"], doc["operation"], doc["result_version"], doc["status"]) for doc in stdio[tool]}
        if http_shapes != stdio_shapes:
            raise RuntimeError(f"{tool}: response schema or status differs: {http_shapes} vs {stdio_shapes}")
    return {"schema": "gatework.route-verification.v1", "domain": name,
            "advertised": {t: len(tools) for t, tools in catalogs.items()}, "routes": [
        {"tool": tool, "http": http.get(tool, []), "stdio": stdio.get(tool, [])} for tool in sorted(http.keys() | stdio.keys())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, help="use the selected suite binaries with freshly built test helpers")
    parser.add_argument("--domains", nargs="+", choices=DOMAINS, default=DOMAINS)
    parser.add_argument("--load", action="store_true", help="measure concurrent baseline-ai or netops port queries")
    parser.add_argument("--parallel-domains", action="store_true", help="verify up to three isolated domains at once")
    parser.add_argument("--parallel-transports", action="store_true", help="run isolated stdio and HTTP fixtures concurrently")
    parser.add_argument("--output", type=Path, help="retain the per-domain JSONL fixture evidence and binaries")
    args = parser.parse_args()
    if args.load and not {"baseline-ai", "netops"}.intersection(args.domains):
        parser.error("--load requires the baseline-ai or netops suite")
    if args.output:
        verify(args, args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="net-mcp-routes-") as directory:
            verify(args, Path(directory))


if __name__ == "__main__":
    main()

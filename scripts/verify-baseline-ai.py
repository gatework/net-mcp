#!/usr/bin/env python3
"""Offline Baseline acceptance against native CLI, stdio and loopback HTTP."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import threading
import time

import stdio_client

ROOT = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(ROOT / "scripts/verify-baseline.py"))
common = fixture["common"]
require = common["require"]
RULE = "clock.timezone"
HOST, IP = fixture["HOST"], fixture["IP"]
KEY = hashlib.sha256("\0".join([HOST, IP, "h3c", ""]).encode()).hexdigest()
UNKNOWN = "f" * 64
TOOLS = {"baseline_" + suffix for suffix in (
    "assess", "collections", "compare", "current", "diagnose", "findings", "gaps",
    "members", "model", "patrol", "recheck", "refresh_one", "rules")}
FORBIDDEN = [HOST, IP, fixture["NTP"], "sysname ", "snmp-agent community", "clock timezone ",
             "07:00:00", "08:00:00", "policy.yml", "devices.yml", "report-00000.part"]


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def record(cases, name, condition):
    require(condition, name)
    require(name not in cases, "duplicate case " + name)
    cases.append(name)


def prepare(binary, directory):
    """Build two independent observations and an inventory with a missing member."""
    cases = []
    ids = fixture["seed"](binary, directory)
    record(cases, "independent_snapshots", len(set(ids.values())) == 3 and all(map(digest, ids.values())))
    work = fixture["artifacts"](directory)
    bundle = work / "audit"

    def native(*args):
        return fixture["native"](binary, directory, *args)["result"]

    artifact = native("report", "--snapshot", ids["before"], "--select", HOST, "--bundle", bundle)
    report = json.loads((bundle / "report-00000.part").read_bytes())["result"]
    device, = report["devices"]
    record(cases, "formal_bundle", artifact["parts"] == 1 and report["schema_version"] == 6
           and report["policy_basis"] == "formal" and report["environment"] == "lab"
           and device["source"]["snapshot_id"] == ids["before"] and device["device"]["id"] == HOST)

    def recheck(snapshot):
        row, = native("recheck", "--report", bundle, "--check", RULE, "--snapshot", ids[snapshot])
        return row

    previous = recheck("before")
    record(cases, "cli_still_open", previous["state"] == "still_open" and previous["open_count"] == 1)
    current = recheck("after")
    before, after = current["before_evidence"], current["after_evidence"]
    record(cases, "cli_positive_closure", current["state"] == "config_resolved"
           and current["object_key"] == previous["object_key"] and before["snapshot_id"] == ids["before"]
           and after["snapshot_id"] == ids["after"] and before["observed_at"] < after["observed_at"]
           and before["policy_digest"] == after["policy_digest"] and digest(after["policy_digest"]))

    output = work / "review"
    plan = native("change", "--plan", "--snapshot", ids["before"], "--select", HOST,
                  "--check", "ntp.servers", "--output", output)
    retry = native("change", "--plan", "--resume", plan["digest"], "--output", output)
    record(cases, "cli_manual_handoff", plan["waves"] == 0 and plan["readiness"] == "review_only"
           and retry["digest"] == plan["digest"] and retry["publication"]["completed"]
           and retry["publication"]["exported"] and retry["publication"]["issued"])
    return cases, ids, current


@contextlib.contextmanager
def stdio(binary, directory, env, *, grants="collect,sensitive_read"):
    args = [binary, "--catalog", "baseline-ai"]
    if grants:
        args.extend(["--allow", grants])
    with tempfile.TemporaryFile() as log, subprocess.Popen(
        args, cwd=directory, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True,
    ) as proc:
        try:
            session = stdio_client.Session(proc)
            yield session.rpc, {k: v["inputSchema"] for k, v in session.catalog.items()}
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        require(proc.returncode == 0 and not proc.stdout.read(), "extra output on stdio")


def protected(reply, directory):
    raw = json.dumps(reply, ensure_ascii=False, separators=(",", ":"))
    require(not any(marker in raw for marker in [*FORBIDDEN, str(directory)]),
            "raw configuration, identity or local path in MCP response")
    doc = reply["structuredContent"]
    size = len(json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode())
    require(size <= 64 * 1024, "structured response exceeded 64 KiB")
    return doc, size


def exercise(send, schemas, directory, ids, native, personal):
    cases, answers, sizes = [], {}, []
    props = schemas["baseline_refresh_one"]["properties"]
    expected = {"device_key", "environment"} if personal else {"device_key"}
    record(cases, "restricted_catalog", set(schemas) == TOOLS and set(props) == expected
           and schemas["baseline_refresh_one"]["required"] == ["device_key"])

    def call(name, *, reject=False, **args):
        reply = send("tools/call", {"name": "baseline_" + name, "arguments": args})
        doc, size = protected(reply, directory)
        sizes.append(size)
        if reject:
            require(reply.get("isError") and not doc.get("result") and doc.get("issues"),
                    name + " was not rejected")
            return doc["issues"][0]["code"]
        require(not reply.get("isError") and doc["status"] in {"ok", "findings", "partial"},
                name + " unexpected status " + str(doc.get("status")))
        return doc

    def page(name, **args):
        doc = call(name, **args)
        result = doc["result"]
        require(isinstance(result, dict) and digest(result["revision"])
                and len(result["rows"]) <= args.get("limit", 20), name + " invalid page")
        # Compare evidence and object rows between transports, omitting request IDs.
        answers[len(answers)] = (doc["status"], result, doc["evidence"])
        return result

    def invalid(name, **args):
        return call(name, reject=True, **args) in {"invalid_arguments", "revision_changed"}

    patrol = call("patrol")
    report, = patrol["result"]["reports"]
    record(cases, "no_patrol_from_snapshot_alone", patrol["operation"] == "baseline.patrol"
           and patrol["result_version"] == 1 and report["module"] == "baseline"
           and not report["comparable"] and not patrol["result"]["changes"]
           and "regular_pair_unverified" in report["gaps"])
    answers[len(answers)] = (patrol["status"], report, patrol["evidence"])
    first = page("rules", limit=1)
    record(cases, "rule_discovery", first["total"] > 1 and first["next_offset"] == 1
           and first["rows"][0]["requires"])
    rest = page("rules", offset=1, revision=first["revision"], limit=100)
    record(cases, "stable_rule_pagination", rest["revision"] == first["revision"]
           and rest["total"] == first["total"] and rest["offset"] == 1
           and len({row["rule"] for row in first["rows"] + rest["rows"]}) == first["total"])
    record(cases, "missing_revision", invalid("rules", offset=1))
    record(cases, "stale_revision", invalid("rules", offset=1, revision=UNKNOWN))
    record(cases, "page_limits", invalid("rules", limit=101) and invalid("rules", limit=0))

    members = send("tools/call", {"name": "baseline_members", "arguments": {"snapshot_id": ids["before"]}})
    roster = members["structuredContent"]["result"]
    require(roster["snapshot_id"] == ids["before"]
            and [m["device_key"] for m in roster["members"] if m["device_id"] == HOST] == [KEY],
            "offline device key is not discoverable")
    earlier = {"snapshot_id": ids["before"], "device_key": KEY}
    later = {"snapshot_id": ids["after"], "device_key": KEY}
    before = page("assess", **earlier, rule=RULE)
    after = page("assess", **later, rule=RULE)
    record(cases, "observed_failure", before["summary"]["open"] == 1 and before["rows"][0]["complete"]
           and before["rows"][0]["status"] == "fail")
    record(cases, "observed_pass", after["summary"]["open"] == 0 and after["rows"][0]["complete"]
           and after["rows"][0]["status"] == "pass")

    def missing(**args):
        doc = call("assess", device_key=KEY, **args)
        return (doc["status"] == "partial" and doc["result"] is None
                and doc["issues"][0]["code"] == "evidence_unavailable"
                and doc["next_actions"][0]["operation"] == "baseline.current")

    record(cases, "missing_collection", missing(collection_id="missing"))
    absent = call("assess", device_key=KEY, snapshot_id=ids["missing"], rule=RULE)
    record(cases, "missing_snapshot_member", absent["status"] == "partial"
           and absent["issues"][0]["code"] == "incomplete_assessment"
           and absent["result"]["summary"]["gaps"] > 0 and absent["result"]["total"] == 1
           and absent["result"]["rows"][0]["status"] == "error"
           and not absent["result"]["rows"][0]["complete"]
           and any(a["operation"] == "baseline.current" for a in absent["next_actions"]))
    record(cases, "unpinned_input", invalid("assess", device_key=KEY))
    record(cases, "ambiguous_input", invalid("assess", **earlier, collection_id="ambiguous"))
    record(cases, "invalid_identity", invalid("assess", device_key="short", snapshot_id=ids["before"]))

    first = page("findings", **earlier)
    second = page("findings", **earlier, offset=first["next_offset"], revision=first["revision"])
    all_rows = first["rows"] + second["rows"]
    record(cases, "finding_pagination", first["next_offset"] == 20 and second["revision"] == first["revision"]
           and len({r["finding_id"] for r in all_rows}) == first["total"]
           and all(r["device_key"] == KEY and digest(r["object_key"]) and digest(r["finding_id"]) for r in all_rows))
    risk, = page("findings", report="audit", rule=RULE)["rows"]
    record(cases, "artifact_snapshot_agreement", risk in all_rows and risk["open"] and digest(risk["evidence_ref"]))
    gaps = page("gaps", report="audit")
    record(cases, "explicit_coverage_gaps", gaps["summary"]["gaps"] == gaps["total"] > 0
           and all(r["reason_code"] and r["next_step"] for r in gaps["rows"]))
    find = {"report": "audit", "finding_id": risk["finding_id"], "device_key": KEY}
    detail, = page("diagnose", **find)["rows"]
    record(cases, "diagnosis_provenance", detail["finding"] == risk and detail["evidence_complete"]
           and detail["policy_sha256"] == native["before_evidence"]["policy_digest"]
           and detail["fact"] == {"property":"utc_offset", "expected":"+08:00", "observed":"+07:00"}
           and detail["object_kind"] == "clock" and risk["line"] in detail["lines"])
    record(cases, "wrong_finding", invalid("diagnose", report="audit", device_key=KEY, finding_id=UNKNOWN))
    comparison = page("compare", report="audit", **later, limit=100)
    clock, = [r for r in comparison["rows"] if r["rule"] == RULE]
    record(cases, "comparison_is_observation", clock["state"] == "observed_pass"
           and clock["before"] == "fail" and clock["after"] == "pass" and clock["object_key"] == risk["object_key"])
    old, = page("recheck", **find, snapshot_id=ids["before"])["rows"]
    record(cases, "same_evidence_open", old["state"] == "still_open" and old["service_recovery"] == "not_verified")
    new, = page("recheck", **find, snapshot_id=ids["after"])["rows"]
    record(cases, "independent_configuration_closure", new["state"] == native["state"]
           and new["service_recovery"] == "not_verified" and new["object_key"] == risk["object_key"]
           and new["finding_id"] == risk["finding_id"] and new["before_policy"] == new["after_policy"]
           and new["after_policy"] == native["after_evidence"]["policy_digest"])
    record(cases, "recheck_requires_observation", invalid("recheck", **find))
    # No valid collection request ever reaches the provider.
    record(cases, "unknown_refresh_target", call("refresh_one", reject=True, device_key=UNKNOWN) == "permission_denied")
    extra = {"select": ["id=unknown"], "all": False, "exclude": ["id=unknown"], "dimension": ["configuration"]}
    if not personal:
        extra["environment"] = "lab"
    record(cases, "refresh_scope_is_fixed", all(invalid("refresh_one", device_key=UNKNOWN, **{k: v})
                                                for k, v in extra.items()))
    record(cases, "bounded_redacted_responses", len(sizes) >= 25 and max(sizes) <= 64 * 1024)
    return cases, answers, max(sizes)


def benchmark(url, token, directory, ids):
    """Measure 40 checked queries on eight independent local HTTP sessions."""
    count, rounds = 8, 5
    barrier = threading.Barrier(count, timeout=60)

    def worker(_):
        client = common["MCP"](url, token)
        barrier.wait()
        times = []
        for i in range(rounds):
            source, want = ("before", "fail") if i % 2 == 0 else ("after", "pass")
            params = {"device_key": KEY, "snapshot_id": ids[source], "rule": RULE}
            start = time.perf_counter()
            reply = client.send("tools/call", {"name": "baseline_assess", "arguments": params})
            times.append((time.perf_counter() - start) * 1000)
            doc, _ = protected(reply, directory)
            require(not reply.get("isError") and doc["result"]["rows"][0]["status"] == want,
                    "unexpected concurrent assessment")
        return times

    with ThreadPoolExecutor(max_workers=count) as pool:
        samples = sorted(ms for group in pool.map(worker, range(count)) for ms in group)
    return {"workers": count, "queries": len(samples), "p95_ms": round(samples[math.ceil(.95 * len(samples)) - 1], 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", "--mcp", type=Path, default=ROOT.parent / "bin/net-mcp")
    parser.add_argument("--baseline", type=Path, default=ROOT.parent / "bin/baseline")
    parser.add_argument("--baseline-source", type=Path, default=ROOT.parent / "baseline")
    parser.add_argument("--load", action="store_true", help="time eight concurrent HTTP clients")
    args = parser.parse_args()
    os.environ.pop("GATEWORK_VERIFY_TRANSPORT", None)
    os.environ.pop("GATEWORK_VERIFY_TRACE", None)
    mcp = args.net_mcp.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="bai-", dir="/tmp") as temp:
        directory = Path(temp).resolve() / "lab"
        env = fixture["setup"](directory, args.baseline_source.resolve(strict=True))
        cases, ids, native = prepare(args.baseline.resolve(strict=True), directory)
        public = {"baseline_rules", "baseline_current", "baseline_collections", "baseline_members"}
        for grants, expected in (("", public), ("sensitive_read", TOOLS - {"baseline_refresh_one"})):
            with stdio(mcp, directory, env, grants=grants) as (_, schemas):
                require(set(schemas) == expected, "unexpected personal Baseline grants")
        with stdio(mcp, directory, env) as (send, schemas):
            names, answers, max_stdio = exercise(send, schemas, directory, ids, native, True)
        with common["server"](mcp, directory, env, module="baseline") as (address, token):
            url = address.removesuffix("firemon") + "baseline"
            client = common["MCP"](url, token)
            again, actual, max_http = exercise(client.send, client.tool_schemas(), directory, ids, native, False)
            require(names == again and answers == actual, "HTTP and stdio business results diverged")
            cases.extend(names)
            require(len(cases) == 31, "business case inventory changed")
            result = {"status": "ok", "passed": len(cases), "cases": cases, "transports": ["cli", "stdio", "http"],
                      "max_structured_bytes": max(max_stdio, max_http)}
            if args.load:
                result["http"] = benchmark(url, token, directory, ids)
            print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()

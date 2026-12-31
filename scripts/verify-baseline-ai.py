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
import shutil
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
HISTORY = {"legacy": "config_resolved", "unbound": "insufficient_evidence",
           "claimed": "insufficient_evidence", "relabeled": "insufficient_evidence"}
TOOLS = {"baseline_" + suffix for suffix in (
    "assess", "collections", "compare", "current", "diagnose", "findings", "gaps",
    "members", "model", "patrol", "review", "recheck", "refresh_one", "rules")}
GOVERNANCE = {"baseline_standard_explain", "baseline_finding_repair_preview"}
DISCOVERY = {"baseline_device_resolve", "baseline_sources"}
REPORTS = {"baseline_report_list", "baseline_risk_compare"}
FORBIDDEN = [HOST, IP, fixture["NTP"], "sysname ", "snmp-agent community", "clock timezone ",
             "07:00:00", "08:00:00", "policy.yml", "devices.yml", "report-00000.part"]


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def record(cases, name, condition):
    require(condition, name)
    require(name not in cases, "duplicate case " + name)
    cases.append(name)


def prepare(binary, directory, time_basis):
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

    if time_basis:
        # A copied, newer file contains the fix but proves no independent observation.
        copy = work / "mtime"
        shutil.copytree(work / "after", copy, ignore=shutil.ignore_patterns("summary.json"))
        for path in copy.glob("*.txt"):
            os.utime(path, (1_768_001_800, 1_768_001_800))
        ids["mtime"] = native("cache", "import", copy)["snapshot"]
        weak = recheck("mtime")
        record(cases, "cli_file_time_unverified", weak["state"] == "insufficient_evidence"
               and weak["reason"] == "observation_time_unverified"
               and weak["after_evidence"]["time_basis"] == "file_mtime"
               and weak["after_evidence"]["observed_at"] > after["observed_at"]
               and before["time_basis"] == after["time_basis"] == "observation")

        # Same original bytes and timestamp, but from an independent file-only
        # import. Relabeling its report must not manufacture a valid receipt.
        early = work / "plain"
        shutil.copytree(work / "before", early, ignore=shutil.ignore_patterns("summary.json"))
        plain = native("cache", "import", early)["snapshot"]
        legacy = json.loads((bundle / "report-00000.part").read_bytes())
        src = legacy["result"]["devices"][0]["source"]
        del src["time_basis"]
        for name, state in HISTORY.items():
            if name == "unbound":
                src["snapshot_id"] = UNKNOWN
            if name in ("claimed", "relabeled"):
                src["time_basis"] = "observation"
                src["snapshot_id"] = UNKNOWN if name == "claimed" else plain
            path = work / (name + ".json")
            original = json.dumps(legacy).encode()
            path.write_bytes(original)
            row, = native("recheck", "--report", path, "--check", RULE, "--snapshot", ids["after"])
            record(cases, "cli_" + name + "_v6", row["state"] == state and path.read_bytes() == original)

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


def exercise(send, schemas, directory, ids, native, personal, tools):
    cases, answers, sizes = [], {}, []
    aliases, params = {}, {}
    while True:
        listed = send("tools/list", params)
        if REPORTS <= tools:
            require(len(json.dumps(listed, separators=(",", ":"), ensure_ascii=False).encode()) < 64 * 1024,
                    "oversized discovery page")
        for tool in listed["tools"]:
            operation = tool["_meta"]["gatework.dev/operation"]
            require(operation not in aliases, "duplicate operation")
            aliases[operation] = tool["name"]
            if operation in {"baseline.patrol", "baseline.review"}:
                uri = tool["_meta"]["gatework.dev/output_schema"]
                require(uri == "gatework://patrol/schemas/" + operation, "unexpected schema reference")
                resource, = send("resources/read", {"uri": uri})["contents"]
                full = json.loads(resource["text"])["anyOf"][0]["properties"]
                fields = full["result"]["anyOf"][0]["properties"]
                brief = tool["outputSchema"]["properties"]["result"]["anyOf"][0]["properties"]
                require(resource["uri"] == uri and full["operation"]["const"] == operation and
                        "items" in fields["reports"] and
                        brief == {key: {"type": value["type"]} for key, value in fields.items()},
                        "incomplete patrol schema projection")
        if not listed.get("nextCursor"):
            break
        params = {"cursor": listed["nextCursor"]}
    require(set(aliases.values()) == tools, "directory mismatch")
    props = schemas["baseline_refresh_one"]["properties"]
    expected = {"device_key", "environment"} if personal else {"device_key"}
    record(cases, "restricted_catalog", set(schemas) == tools and set(props) == expected
           and schemas["baseline_refresh_one"]["required"] == ["device_key"])

    def call(name, *, reject=False, operation=None, **args):
        wire_name = aliases[operation] if operation else "baseline_" + name
        reply = send("tools/call", {"name": wire_name, "arguments": args})
        doc, size = protected(reply, directory)
        sizes.append(size)
        if reject:
            require(reply.get("isError") and not doc.get("result") and doc.get("issues"),
                    name + " was not rejected")
            return doc["issues"][0]["code"]
        require(not reply.get("isError") and doc["status"] in {"ok", "findings", "partial"},
                name + " unexpected status " + str(doc.get("status")))
        if operation:
            require(doc["operation"] == operation, "action returned a different operation")
            answers[len(answers)] = (doc["status"], doc["result"], doc["evidence"], doc["issues"], doc["next_actions"])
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

    review = call("review")
    record(cases, "offline_review", review["operation"] == "baseline.review"
           and not review["result"]["current_failures"] and not review["result"]["items"])
    patrol = call("patrol")
    report, = patrol["result"]["reports"]
    record(cases, "no_patrol_from_snapshot_alone", patrol["operation"] == "baseline.patrol"
           and patrol["result_version"] == 1 and report["module"] == "baseline"
           and not report["comparable"] and not patrol["result"]["changes"]
           and "regular_pair_unverified" in report["gaps"])
    answers[len(answers)] = (patrol["status"], report, patrol["evidence"])
    if DISCOVERY <= tools:
        def follow(doc, name):
            action = next(a for a in doc["next_actions"] if a["operation"] == "baseline." + name)
            return call(name, operation=action["operation"], **action["arguments"])

        # Start with a user-facing name. All other references come from
        # prior results, never from the fixture's file names or ID constants.
        resolved = call("device_resolve", target=HOST)
        key = resolved["result"]["device_key"]
        sources = follow(resolved, "sources")
        rows = sources["result"]["rows"]
        report_ref, = {c["report_ref"] for c in rows if c["kind"] == "report"}
        record(cases, "resolve_and_discover", digest(key) and digest(report_ref)
               and all(c["device_key"] == key for c in rows) and "audit" not in json.dumps(sources))
        initial = min((c for c in rows if c["eligible"]), key=lambda c: c["observed_at"])
        assessment = call("assess", device_key=key, snapshot_id=initial["snapshot_id"], rule=RULE)
        risks = follow(assessment, "findings")
        detail = follow(risks, "diagnose")
        record(cases, "five_read_diagnosis", detail["result"]["rows"][0]["finding"] == risks["result"]["rows"][0]
               and assessment["result"]["summary"]["coverage"]["assessed"] == 1)
        missing = call("device_resolve", target="UNLISTED-DEVICE")
        record(cases, "unresolved_device", missing["status"] == "partial" and not missing["next_actions"]
               and "UNLISTED-DEVICE" not in json.dumps(missing) and not missing["result"].get("device_key"))
        grouped = call("findings", report_ref=report_ref, group_by="rule", rule=RULE)
        row, = grouped["result"]["rows"]
        explanation = follow(grouped, "diagnose")
        record(cases, "grouped_diagnosis", row["affected_devices"] == row["open_objects"] == 1
               and row["finding_id"] == explanation["result"]["rows"][0]["finding"]["finding_id"])
        if GOVERNANCE <= tools:
            standard = page("standard_explain", device_key=key, report_ref=report_ref, rule=RULE)["rows"][0]
            record(cases, "standard_origin", standard["basis"] == "recorded"
                   and standard["requirement"] == explanation["result"]["rows"][0]["requirement"])
            preview = follow(explanation, "finding.repair_preview")["result"]["rows"][0]
            record(cases, "scoped_preview", preview["finding_id"] == row["finding_id"]
                   and not preview["write_qualified"] and preview["state"] == "manual_design")
            record(cases, "preview_requires_pinned_report",
                   invalid("finding_repair_preview", device_key=key, finding_id=row["finding_id"], snapshot_id=ids["before"]))
        next_sources = follow(explanation, "sources")
        receipt = follow(next_sources, "finding.recheck")
        record(cases, "discovered_recheck", receipt["result"]["rows"][0]["state"] == "config_resolved"
               and receipt["result"]["rows"][0]["service_recovery"] == "not_verified")
        record(cases, "wrong_manifest", invalid("findings", report_ref=UNKNOWN)
               and invalid("findings", report_ref=report_ref, report="audit"))
        record(cases, "trusted_latest", page("sources", device_key=key, latest=True)["rows"][0]["snapshot_id"] == ids["after"])
        first_group = call("findings", report_ref=report_ref, group_by="site", limit=1)
        record(cases, "stable_grouping", first_group["result"]["rows"][0]["group_by"] == "site"
               and invalid("findings", report_ref=report_ref, group_by="device",
                           revision=first_group["result"]["revision"], offset=1))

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
    # A fully supported report can have no gaps. Check its accounting and
    # force a real evidence gap with the snapshot missing this exact device.
    archived = page("gaps", report="audit")
    gaps = page("gaps", device_key=KEY, snapshot_id=ids["missing"], rule=RULE)
    record(cases, "explicit_coverage_gaps", archived["summary"]["gaps"] == archived["total"]
           and gaps["summary"]["gaps"] == gaps["total"] > 0 and gaps["rows"]
           and all(r["reason_code"] and r["next_step"] for r in archived["rows"] + gaps["rows"]))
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
    if "mtime" in ids:
        weak, = page("recheck", **find, snapshot_id=ids["mtime"])["rows"]
        record(cases, "file_copy_cannot_close", weak["state"] == "insufficient_evidence"
               and weak["reason_code"] == "observation_time_unverified"
               and weak["service_recovery"] == "not_verified")
        for name, state in HISTORY.items():
            query = dict(find, report=name + ".json")
            row, = page("recheck", **query, snapshot_id=ids["after"])["rows"]
            record(cases, name + "_v6", row["state"] == state and row["service_recovery"] == "not_verified")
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


def benchmark(url, token, directory, ids, rounds):
    """Measure checked queries on eight independent local HTTP sessions."""
    count = 8
    # The real server admits eight calls per actor and 30 requests/s. Preserve
    # the short burst test. Pace sustained trials before timing each request.
    interval = 0.30 if rounds > 5 else 0.0
    barrier = threading.Barrier(count, timeout=60)

    def worker(_):
        client = common["MCP"](url, token)
        barrier.wait()
        times = []
        ready = time.perf_counter()
        for i in range(rounds):
            if (delay := ready - time.perf_counter()) > 0:
                time.sleep(delay)
            source, want = ("before", "fail") if i % 2 == 0 else ("after", "pass")
            params = {"device_key": KEY, "snapshot_id": ids[source], "rule": RULE}
            start = time.perf_counter()
            ready = start + interval
            reply = client.send("tools/call", {"name": "baseline_assess", "arguments": params})
            times.append((time.perf_counter() - start) * 1000)
            doc, _ = protected(reply, directory)
            require(not reply.get("isError") and doc["result"]["rows"][0]["status"] == want,
                    "unexpected concurrent assessment")
        return times

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=count) as pool:
        samples = sorted(ms for group in pool.map(worker, range(count)) for ms in group)
    return {"workers": count, "queries": len(samples), "interval_per_client_ms": int(interval * 1000),
            "wall_seconds": round(time.perf_counter() - started, 3),
            "p50_ms": round(samples[math.ceil(.50 * len(samples)) - 1], 2),
            "p95_ms": round(samples[math.ceil(.95 * len(samples)) - 1], 2),
            "p99_ms": round(samples[math.ceil(.99 * len(samples)) - 1], 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", "--mcp", type=Path, default=ROOT.parent / "bin/net-mcp")
    parser.add_argument("--baseline", type=Path, default=ROOT.parent / "bin/baseline")
    parser.add_argument("--baseline-source", type=Path, default=ROOT.parent / "baseline")
    parser.add_argument("--load", action="store_true", help="time eight concurrent HTTP clients")
    parser.add_argument("--rounds", type=int, default=5, help="queries per HTTP client with --load")
    parser.add_argument("--check-time-basis", action="store_true",
                        help="require independent device timestamps and pinned v6 history recovery")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    os.environ.pop("GATEWORK_VERIFY_TRANSPORT", None)
    os.environ.pop("GATEWORK_VERIFY_TRACE", None)
    mcp = args.net_mcp.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="bai-", dir="/tmp") as temp:
        directory = Path(temp).resolve() / "lab"
        env = fixture["setup"](directory, args.baseline_source.resolve(strict=True))
        cases, ids, native = prepare(args.baseline.resolve(strict=True), directory, args.check_time_basis)
        tools = TOOLS | DISCOVERY if args.check_time_basis or (args.baseline_source / "operator/atomic_discovery.go").is_file() else TOOLS
        if (args.baseline_source / "operator/atomic_reports.go").is_file():
            tools = tools | REPORTS
        if (args.baseline_source / "operator/atomic_governance.go").is_file():
            tools = tools | GOVERNANCE
        public = {"baseline_rules", "baseline_current", "baseline_collections", "baseline_members"}
        for grants, expected in (("", public), ("sensitive_read", tools - {"baseline_refresh_one"})):
            with stdio(mcp, directory, env, grants=grants) as (_, schemas):
                require(set(schemas) == expected, "unexpected personal Baseline grants")
        with stdio(mcp, directory, env) as (send, schemas):
            names, answers, max_stdio = exercise(send, schemas, directory, ids, native, True, tools)
        with common["server"](mcp, directory, env, module="baseline") as (address, token):
            url = address.removesuffix("firemon") + "baseline"
            client = common["MCP"](url, token)
            again, actual, max_http = exercise(client.send, client.tool_schemas(), directory, ids, native, False, tools)
            require(names == again and answers == actual, "HTTP and stdio business results diverged")
            cases.extend(names)
            require(len(cases) == (42 if args.check_time_basis else 32) + (8 if DISCOVERY <= tools else 0) + (3 if GOVERNANCE <= tools else 0), f"business case inventory changed: {len(cases)}")
            result = {"status": "ok", "passed": len(cases), "cases": cases, "transports": ["cli", "stdio", "http"],
                      "max_structured_bytes": max(max_stdio, max_http)}
            if args.load:
                result["http"] = benchmark(url, token, directory, ids, args.rounds)
            print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()

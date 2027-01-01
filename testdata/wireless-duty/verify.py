#!/usr/bin/env python3
"""Verify offline CLI, stdio and scoped HTTP ticket workflows."""
import argparse
from contextlib import contextmanager
import json
import os
import runpy
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile

from demo import check_recovery, lab, query, ticket_lab

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from stdio_client import Session

READ = "ip,mac,hostname,interface_description"
LOGIN = "fixture-private-user"


def require(value, message):
    if not value:
        raise RuntimeError(message)


@contextmanager
def server(bins, env, grant):
    argv = [bins / "net-mcp", "--catalog", "compact"]
    if grant:
        argv.extend(["--allow", grant])
    p = subprocess.Popen(argv, cwd=env["HOME"], env=env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        yield Session(p)
    finally:
        p.stdin.close()
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            raise


def tool(session, name, args, expect_error=False):
    send = session.rpc if isinstance(session, Session) else session.send
    response = send("tools/call", {"name": name, "arguments": args})
    require(LOGIN not in json.dumps(response), "private login in reply")
    require(bool(response.get("isError")) == expect_error, f"{name} returned unexpected error status")
    return response["structuredContent"]


def ticket(session):
    doc = tool(session, "netops_operation_search", {"query": "今天接班，无线用户 192.0.2.10 频繁掉线"})
    return doc["matches"][0]


def first_page(session, missing):
    hit = ticket(session)
    require(hit["operation"] == "wireless.client.associations" and hit["resolve_collection"],
            "expected visible associations and discovery")
    request = {"operation": hit["operation"], "resolve_collection": True, "arguments": {"target": "192.0.2.10"}}
    for invalid, reason in (({"target": "invalid-address"}, "invalid_value"), ({}, "required")):
        failure = tool(session, hit["tool"], dict(request, arguments=invalid), True)
        issue = failure["issues"][0]
        require(issue.get("field") == "target" and issue["reason"] == reason and "MAC" in issue["field_description"]
                and "collection_id" not in json.dumps(issue) and "invalid-address" not in json.dumps(failure),
                "first-page error must ask for the station only")
    doc = tool(session, hit["tool"], request)
    if missing:
        require(doc["operation"] == "wireless.collection.resolve" and doc["status"] == "partial" and
                not any(row["recommended"] for row in doc["result"]["rows"]), "incomplete coverage was accepted")
        return
    require(doc["operation"] == hit["operation"] and doc["result"]["total"] == 1, "missing station")
    scope = doc["result"]["scope"]
    require(scope["collection_id"] == "wireless-ticket" and scope["environment"] == "lab", "wrong receipt")
    args = dict(request["arguments"], collection_id=scope["collection_id"])
    replay = tool(session, hit["tool"], {"operation": hit["operation"], "arguments": args})
    require(replay["result"] == doc["result"], "pinned replay drift")
    for invalid in (args, dict(request["arguments"], offset=1)):
        tool(session, hit["tool"], dict(request, arguments=invalid), True)


def managed(bins, seed, missing):
    # Reuse the project's loopback-only service and its wireless viewer.
    routing = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/verify-routing.py"))
    root = seed.with_name(seed.name + "-http")
    with routing["service"](bins / "net-mcp", seed, root, []) as (base, issue, audit):
        viewer = routing["MCP"](base, issue("viewer"))
        first_page(viewer, missing)
        calls = [e["operation"] for e in audit("viewer") if e["decision"] == "started"
                 and e["operation"] != "netops.operation.search"]
        expected = ["wireless.collection.resolve"] + ([] if missing else ["wireless.client.associations"] * 2)
        require(calls == expected, f"unexpected managed reads {calls}")
        require(routing["domain_state"](root) == routing["domain_state"](seed), "changed evidence")


def inspect_ap(bins, root):
    env, config = lab(root, """  - {id: ac1, platform: h3c_wireless, mgmt: 198.51.100.1}
  - {id: ac2, platform: h3c_wireless, mgmt: 198.51.100.2}
""", "redundancy: [{mode: dual, devices: [ac1, ac2]}]\n")
    cli = bins / "wireless"
    empty = subprocess.run([cli, "inspect", "ap", "list", "--json"], cwd=root, env=env,
                           text=True, capture_output=True, timeout=30)
    require(empty.returncode == 1 and json.loads(empty.stdout)["issues"][0]["code"] == "insufficient_evidence",
            "empty lab must explain missing evidence")
    subprocess.run([bins / ".fixtures/wireless", env["GATEWORK_HOME"], config / "devices.yml"],
                   env=env, cwd=root, check=True, timeout=30)

    def read(*args):
        return query(env, cli, "inspect", "ap", *args)["result"]

    require(read("list", "--collection-id", "paired")["total"] == 1, "lost verified pair")
    current = read("list")
    require(current["total"] == 2 and current["scope"]["collection_id"] == "conflict", "hidden role conflict")
    require(read("get", "3", "--ac", "198.51.100.1")["total"] == 1, "lost AP anchor")
    peers = read("peers", "--ap", "3", "--ac", "198.51.100.1")
    require(peers["scope"]["devices"] == 2 and peers["rows"][0]["relation"] == "role_conflict",
            "peer lookup incorrectly restricted to the anchor")


def coverage_commands(bins, env):
    """Execute both forms of the generated read against the same synthetic lab."""
    def run(args):
        proc = subprocess.run([bins / "netops", *args], cwd=env["HOME"], env=env,
                              capture_output=True, text=True, timeout=60)
        require(proc.returncode in (0, 1) and LOGIN not in proc.stdout + proc.stderr,
                "unexpected exit status or account disclosure")
        return proc.stdout

    args = ["diagnose", "--account", LOGIN, "--symptom", "connect", "--select", "site=campus"]
    text = run(args)
    line, = [line for line in text.splitlines() if line.startswith("核对 AC 覆盖")]
    hint = shlex.split(line.split("  ", 1)[1])
    require(hint[0] in ("netops", str(bins / "netops")) and hint[1:3] == ["wireless", "coverage"]
            and "建议补采" not in text, "expected an offline coverage hint")
    action, = json.loads(run([*args, "--json"]))["next_actions"]
    require(action["operation"] == "wireless.coverage"
            and action["cli"][:4] == ["netops", "evidence", "--json", "wireless.coverage"],
            "expected an executable coverage action")
    for command in ([*hint[1:], "--json"], action["cli"][1:]):
        reply = json.loads(run(command))
        scope = reply["result"]["scope"]
        row, = reply["result"]["rows"]
        require(reply["operation"] == "wireless.coverage" and scope["environment"] == "lab"
                and scope["devices"] == 1 and row["device_key"] == action["arguments"]["device_key"],
                "coverage command did not use the missing controller")


def check_incident(session, hit, target, missing):
    props = hit["input_schema"]["properties"]
    require({"since", "until"} <= set(props), "station history inaccessible")
    args = dict(target, symptom="disconnect", select=["site=campus"])
    single = tool(session, hit["tool"], args)
    require(single["result"]["symptom_assessment"]["state"] == "unverified" and
            not any("collect" in a["operation"] for a in single.get("next_actions", [])),
            "single snapshot inferred outage or prompted for new data")
    doc = tool(session, hit["tool"], dict(args, since="30m"))
    result = doc["result"]
    window = result["window"]
    require(doc["status"] == "partial" and not doc.get("next_actions")
            and result["symptom_assessment"]["state"] == "unverified"
            and window["rounds"] == 1 and window["incomplete"] == missing,
            "unsafe single-round incident")
    if missing:
        require("wireless.window_incomplete" in result["gaps"] and not result["evidence"]
                and not window["events"], "unverified identity disclosed a station")
    else:
        require(window["associations"] == 1 and window["roams"] == 0
                and "wireless.disconnect_history_unverified" in result["gaps"], "missing single-round caveat")
        replay = tool(session, hit["tool"], dict(args, since=window["start"], until=window["end"]))
        require(replay["result"] == result, "explicit incident replay drift")
    empty = tool(session, hit["tool"], dict(args, since="30m", until="2001-01-01T00:00:00Z"))
    require(empty["result"]["gaps"] == ["wireless.window_empty"] and not empty.get("next_actions")
            and not empty["result"]["evidence"], "out-of-window fallback")
    tool(session, hit["tool"], dict(args, since="25h"), True)


def check_movement(bins, root):
    env = ticket_lab(root, bins, movement=True)
    with server(bins, env, READ) as session:
        hit = ticket(session)
        args = {"target": "192.0.2.10", "symptom": "disconnect", "since": "30m"}
        doc = tool(session, hit["tool"], args)
        result = doc["result"]
        window = result["window"]
        require(window["roams"] == 1 and not window["incomplete"]
                and result["symptom_assessment"]["state"] == "clues"
                and [e["kind"] for e in window["events"]] == ["association", "roam"]
                and not doc.get("next_actions"), "station history lost the movement")
        cli = query(env, bins / "netops", "diagnose", args["target"], "--symptom", args["symptom"],
                    "--since", window["start"], "--until", window["end"])
        require(cli["result"] == result, "MCP and CLI incident evidence differ")
        schema = session.rpc("resources/read", {"uri": "gatework://netops/schemas/netops.diagnose"})
        published = json.loads(schema["contents"][0]["text"])
        require(all(key in json.dumps(published) for key in ("symptom_assessment", "window", "reassociations")),
                "incident contract missing from output schema")


def check_return(bins, root):
    env = ticket_lab(root, bins, recovery=True)
    with server(bins, env, READ) as session:
        args = {"target": "192.0.2.10", "symptom": "disconnect", "since": "30m"}
        doc = tool(session, ticket(session)["tool"], args)
        check_recovery(doc)
        result = doc["result"]
        window = result["window"]
        presence = window["presence"]
        require([presence[key]["collection_id"] for key in ("before", "missing", "after")]
                == ["wireless-before", "wireless-missing", "wireless-ticket"]
                and not presence["missing"]["device_key"], "an AC cannot stand for a complete sweep")
        require(not any(s in json.dumps(doc) for s in ("LAB-ONE", "Corp", "AP-Ticket")),
                "unrequested AP or network identity in replay")
        cli = query(env, bins / "netops", "diagnose", args["target"], "--symptom", args["symptom"],
                    "--since", window["start"], "--until", window["end"])
        require(cli["result"] == result, "CLI and MCP disagree about the return")
        schema = session.rpc("resources/read", {"uri": "gatework://netops/schemas/netops.diagnose"})
        content = schema["contents"][0]["text"]
        require(all(k in content for k in ("presence", "missing_rounds", "ap_echo", "supplemental_gaps")),
                "insufficient public output contract for incident evidence")


def check(bins, root, missing):
    env = ticket_lab(root, bins, missing)
    if missing:
        coverage_commands(bins, env)
    managed(bins, root, missing)
    with server(bins, env, "") as session:
        first_page(session, missing)
    for grant in (READ, READ + ",sensitive_read"):
        with server(bins, env, grant) as session:
            hit = ticket(session)
            account = "sensitive_read" in grant
            require(hit["tool"] == "netops_diagnose" and
                    ("account" in hit["input_schema"]["properties"]) == account, "wrong projection")
            target = {"account": LOGIN} if account else {"target": "192.0.2.10"}
            check_incident(session, hit, target, missing)
            doc = tool(session, hit["tool"], dict(target, symptom="connect"))
            result = doc["result"]
            coverage = result["controller_coverage"]
            require(coverage["expected"] == 1 + int(missing) and coverage["verified"] == 1 and
                    coverage["complete"] != missing, "wrong authorized scope")
            if missing:
                require(doc["status"] == "partial" and result["impact"]["scope"] == "unverified"
                        and not result["hypotheses"] and not result["exclusions"]
                        and (not account or not result["target"]), "unverified identity expanded")
                require([a["operation"] for a in doc["next_actions"]] == ["wireless.coverage"],
                        "expected only the missing controller's coverage")
                action = doc["next_actions"][0]
                lookup = tool(session, "netops_operation_read",
                              {"operation": action["operation"], "arguments": action["arguments"]})
                require(lookup["result"]["scope"]["devices"] == 1, "coverage follow-up widened the scope")
            else:
                require(result["impact"]["scope"] == "endpoint" and doc["status"] == "findings",
                        "lost positive control")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    bins = parser.parse_args().bin_dir.resolve()
    os.umask(0o077)
    os.environ.pop("GATEWORK_VERIFY_TRACE", None)
    with tempfile.TemporaryDirectory(prefix="wd-", dir="/tmp") as temp:
        check_return(bins, Path(temp).resolve() / "return")
        check_movement(bins, Path(temp).resolve() / "incident")
        inspect_ap(bins, Path(temp).resolve() / "ap")
        for missing in (False, True):
            check(bins, Path(temp).resolve() / ("gap" if missing else "single"), missing)
    print("PASS: reappearance, AP counter deltas, time-bounded CLI and MCP ticket replay, AP selection and peers, text and JSON CLI actions, scoped HTTP viewer and audit, 3 stdio permission profiles, complete and missing AC, fixed replay and guarded discovery")

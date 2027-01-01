#!/usr/bin/env python3
"""Exercise Baseline using sibling CLI fixtures, a private loopback switch and real Codex."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import select
import shlex
import shutil
import subprocess
import tempfile
import zipfile

import lab_layout
import replay_checks
import runtime_fixture
import stdio_client

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, server, require = (common[k] for k in ("MCP", "server", "require"))
HOST = "LAB1-10-SW01"
IP = "192.0.2.11"
NTP = "198.51.100.50"
POLICY = """layers:
  - name: lab-time
    checks:
      ntp.servers: {params: {servers: [198.51.100.50], order: any, exclusive: false}}
"""
ROWS = [(HOST, IP, "h3c"), ("LAB2-LEF01", "192.0.2.21", "cisco_nxos"),
        ("LAB2-FW01", "192.0.2.31", "palo_alto"), ("LAB9-GONE", "192.0.2.99", "h3c")]


def env_for(directory):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BASELINE_", "GATEWORK_", "NET_MCP_", "NC_"))}
    env.update(GATEWORK_HOME=str(lab_layout.root(directory)),
               GATEWORK_ENVIRONMENT="lab")
    return env


def artifacts(directory):
    return lab_layout.lab(directory) / "artifacts"



def observed_backup(backup, stamp):
    """Use per-device receipts, without asserting a physical session identity."""
    rows = []
    for selection in json.loads((backup / "plan.json").read_text())["selected"]:
        path = backup / selection["backup_filename"]
        row = dict(selection, status="missing", bytes=0)
        if path.is_file():
            body = path.read_bytes()
            row.update(status="backed_up", path=path.name, format="text", bytes=len(body),
                       sha256=hashlib.sha256(body).hexdigest(), time_basis="observation",
                       finished_at=datetime.fromtimestamp(stamp, timezone.utc).isoformat())
        rows.append(row)
    (backup / "summary.json").write_text(json.dumps(
        {"schema_version": 2, "mode": "backup", "devices": rows, "final": True}))


def setup(directory, source, live=False):
    """Create a new, isolated Gatework lab. Source is the Baseline checkout root."""
    directory.mkdir(parents=True, exist_ok=False)
    conf = lab_layout.init(directory)
    (conf / "baseline.yml").write_text("policy: policy.yml\n")
    (conf / "policy.yml").write_text(POLICY)
    rows = [(HOST, "127.0.0.1", "h3c")] if live else ROWS
    (conf / "devices.yml").write_text("devices:\n" + "".join(
        f"  - {{id: {name}, name: {name}, mgmt: {ip}, platform: {platform}, vendor: {platform}, site: {name.split('-')[0]}}}\n"
        for name, ip, platform in rows))
    (conf / "environment.yml").write_text("inventory: devices.yml\n")
    work = artifacts(directory)
    work.mkdir(parents=True)
    (work / "trial.yml").write_text(POLICY + "    disable: [service.telnet]\n")
    (work / "retired.yml").write_text(POLICY + "text_rules: [{dialect: comware, rules: [{id: retired, title: retired, require: ['^synthetic retired statement$']}]}]\n")
    (work / "candidate.yml").write_text("change: {max_devices: 2}\n")
    if not live:
        cfg = f"{HOST}-{IP}.txt"
        for index, label in enumerate(("before", "after", "missing")):
            backup = work / label
            # Module-cache fixtures are read-only. Give the editable copy its own modes.
            shutil.copytree(source / "testdata/backup", backup, copy_function=shutil.copyfile)
            backup.chmod(0o700)
            if label == "before":
                file = backup / cfg
                file.write_text(file.read_text().replace("08:00:00", "07:00:00"))
            if label == "missing":
                (backup / cfg).unlink()
            stamp = 1_768_000_000 + 600 * index
            observed_backup(backup, stamp)
            for path in backup.iterdir():
                os.utime(path, (stamp, stamp))
        runtime = work / "runtime"
        for name, ip, platform in rows[:2]:
            host = runtime / ip
            command = "show running-config" if platform == "cisco_nxos" else "display version"
            body = ((work / "after" / f"{name}-{ip}.txt").read_bytes() if platform == "cisco_nxos"
                    else b"display version\nH3C Comware 7\n<LAB1-10-SW01>\n")
            prompt = name+"#" if platform == "cisco_nxos" else "<"+name+">"
            runtime_fixture.export(directory, host, [runtime_fixture.sample(command, body, "2026-01-10T12:30:00Z", prompt)])
        (work / "targets.json").write_text(json.dumps({HOST:{"ntp.servers":{"approved":True}}}))
    env = env_for(directory)
    (directory / "env.sh").write_text("".join(f"export {k}={shlex.quote(v)}\n" for k, v in env.items()
                                              if k.startswith("GATEWORK_")))
    return env


def native(binary, directory, *args, env=None, codes=(0, 1, 3)):
    proc = subprocess.run([binary, *args, "--environment", "lab", "--json"], cwd=directory,
                          env=env or env_for(directory), capture_output=True, text=True, timeout=60)
    require(proc.returncode in codes and proc.stdout,
            f"CLI {args} exit {proc.returncode}: {proc.stderr[:500]} {proc.stdout[:500]}")
    return json.loads(proc.stdout)


def seed(binary, directory):
    return {d: native(binary, directory, "cache", "import", str(artifacts(directory) / d))["result"]["snapshot"]
            for d in ("before", "after", "missing")}


@contextlib.contextmanager
def service(binary, directory, env, grants="collect,plan,save,verify,sensitive_read"):
    with server(binary, directory, env, grants, module="baseline", baseline_catalog="full") as (url, token):
        yield url.removesuffix("firemon") + "baseline", token


def call(client, name, /, **args):
    return client.call("baseline_" + name, args)


def output_path(directory, doc, suffix):
    files = [i for i in doc.get("artifacts", []) if i.endswith(suffix) and Path(i).name != "provenance.json"]
    require(len(files) == 1, f"expected one {suffix} artifact, got {doc.get('artifacts')} ({doc.get('issues')})")
    path = (artifacts(directory) / files[0]).resolve(strict=True)
    require(path.is_relative_to(artifacts(directory)) and not Path(files[0]).is_absolute(), "unsafe artifact reference")
    return path, files[0]


def fixture_state(directory, source):
    state = directory / "switch"
    state.mkdir(mode=0o700)
    text = (source / "testdata/backup" / f"{HOST}-{IP}.txt").read_text().strip()
    body = text.removeprefix("dis cur\n").removesuffix(f"<{HOST}>").strip() + "\n"
    for name in ("running.txt", "startup.txt", "initial.txt"):
        (state / name).write_text(body)
    (state / "clock.txt").write_text("Clock status: unsynchronized\n")
    shutil.copyfile(ROOT / "testdata/baseline/probe.py", state / "probe.py")
    (state / "probe.py").chmod(0o700)
    return state


@contextlib.contextmanager
def switch(fixture, directory, source):
    state = fixture_state(directory, source)
    with (directory / "ssh.log").open("w") as trace:
        proc = subprocess.Popen([fixture, "--baseline", state], stdout=subprocess.PIPE, stderr=trace, text=True)
        try:
            require(select.select([proc.stdout], [], [], 30)[0], "loopback fixture startup timeout")
            address, key = proc.stdout.readline().strip().split(" ", 1)
            host, port = address.split(":")
            require(host == "127.0.0.1" and 0 < int(port) < 65536, "unexpected SSH endpoint")
            conf = lab_layout.config(directory)
            (conf / "known_hosts").write_text(f"[{host}]:{port} {key}\n")
            (conf / "environment.yml").write_text(f"inventory: devices.yml\nssh: {{port: {port}, known_hosts: known_hosts, login_timeout: 3s, command_timeout: 3s}}\n")
            env = env_for(directory)
            env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture", GATEWORK_BASELINE_PROBE=str(state / "probe.py"))
            yield proc, env
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def commands(directory):
    return re.findall(r'^received "(.*)"$', (directory / "ssh.log").read_text(), re.M)


def stable(value):
    if isinstance(value, list):
        return [stable(v) for v in value]
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k not in {"generated", "generated_at"}}
    return value


def options(args):
    result = []
    for k, value in args.items():
        if isinstance(value, bool):
            if value:
                result += ["--" + k]
        else:
            for item in value if isinstance(value, list) else [value]:
                result.extend(["--" + k, str(item)])
    return result


def rejected(client, name, args):
    reply = client.send("tools/call", {"name": "baseline_" + name, "arguments": args})
    doc = reply.get("structuredContent", {})
    require(reply.get("isError") or (doc.get("result") is None and doc.get("issues")),
            f"{name} unexpectedly accepted {args}")


def catalog(client, binary):
    # A table's longest command may have just one separator space. Use the
    # machine-readable CLI contract, including local commands that must stay local.
    with tempfile.TemporaryDirectory(prefix="baseline-catalog-") as temp:
        lab_layout.init(temp)
        env = {"HOME": temp, "PATH": os.environ["PATH"], "GATEWORK_HOME": str(lab_layout.root(temp))}
        rows = json.loads(subprocess.check_output([binary, "commands", "--json"], env=env, cwd=temp))["result"]["commands"]
    actions = {row["path"].replace(" ", "_").replace("-", "_") for row in rows if row["runnable"]}
    require("baseline_patrol" in actions and "baseline_issues_repair_preview" in actions, "missing native review route")
    actions.remove("baseline_change")
    actions.add("baseline_cache_import_preview")
    actions.update("baseline_change_" + v for v in ("plan", "show", "apply", "verify"))
    local = {"baseline_issues_" + name for name in ("list", "show", "gaps", "recheck", "repair_preview",
                                                  "reports", "handoff", "summary", "sources", "track", "accept")}
    local |= {"baseline_cache_import", "baseline_standard_publish", "baseline_standard_history",
              "baseline_change_register_manual", "baseline_change_verify_runtime", "baseline_commands", "baseline_completion"}
    require({"baseline_issues_track", "baseline_issues_accept"} <= actions, "missing local field acceptance")
    actions -= local
    schemas = client.tool_schemas()
    tools = set(schemas)
    require(not any(t == "baseline_issues" or t.startswith("baseline_issues_") for t in tools),
            "local issues commands exposed remotely")
    require(all("save" not in schema.get("properties", {}) for schema in schemas.values()),
            "local report writer exposed remotely")
    for name, schema in schemas.items():
        if name.startswith("baseline_standard_"):
            forbidden = {"from", "saved", "review-plan", "review_plan"} & schema.get("properties", {}).keys()
            require(not forbidden, f"local draft input exposed remotely: {name} {forbidden}")
    require(not (local & tools), f"local operation exposed remotely: {local & tools}")
    require(actions <= tools and all(t.startswith("baseline_") for t in tools), f"missing native routes {actions-tools}")
    prompts = client.send("prompts/list", {})["prompts"]
    require(len(prompts) >= 4 and all(p["name"].startswith("baseline_") for p in prompts), "missing workflow prompts")
    for prompt in prompts:
        require(client.send("prompts/get", {"name": prompt["name"], "arguments": {}})["messages"], "empty workflow")
    print(f"MCP: {len(tools)} Baseline tools, {len(actions)} native CLI actions/modes, {len(prompts)} prompts", flush=True)


def stdio(binary, directory):
    env = {**env_for(directory), "GATEWORK_HOME": lab_layout.personal(directory)}
    proc = subprocess.Popen([binary, "--catalog", "full", "--allow", "sensitive_read"], cwd=directory, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    def request(method, params, identifier=None):
        message = {"jsonrpc":"2.0","method":method,"params":params}
        if identifier:
            message["id"] = identifier
        print(json.dumps(message),file=proc.stdin,flush=True)
        if identifier:
            require(select.select([proc.stdout],[],[],30)[0], "stdio did not answer")
            answer = json.loads(proc.stdout.readline())
            require(answer.get("id") == identifier and "result" in answer, f"unexpected stdio reply for {method}")
            return answer["result"]
    try:
        request("initialize",{"protocolVersion":"2025-11-25","capabilities":{},
                              "clientInfo":{"name":"baseline-acceptance","version":"1"}},1)
        request("notifications/initialized",{})
        def tool(id,name,args):
            return request("tools/call",{"name":"baseline_"+name,"arguments":args},id)
        require(tool(2,"checks",{"topics":True})["structuredContent"]["status"] == "ok", "stdio read failed")
        bad = tool(3,"snapshot_show",{"target":"not-a-digest"})
        require(bad.get("isError") or bad["structuredContent"]["result"] is None, "stdio accepted invalid digest")
        require(tool(4,"change_apply",{"reference":"a"*64})["structuredContent"]["status"] == "requires_operator",
                "stdio must hand off deployment")
        proc.stdin.close()
        require(proc.wait(timeout=10) == 0 and not proc.stdout.read(), "extra stdio output")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    print("Native stdio success, invalid input, operator handoff; stdout contained only MCP replies",flush=True)


def survey_confirmation(binary, directory, snapshot):
    """Exercise both answers to a real form against the one-device fixture."""
    forms = []

    def confirm(message):
        require(snapshot in message and "独立 YAML" in message and "1 台" in message,
                "survey form lost scope or evidence")
        forms.append(message)
        return len(forms) == 2

    with subprocess.Popen([binary, "--catalog", "full", "--allow", "sensitive_read,plan,save"],
                          cwd=directory, env=env_for(directory), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as process:
        try:
            client = stdio_client.Session(process, confirm=confirm)
            args = {"snapshot": snapshot, "select": [HOST], "min-samples": 1}
            for status in ("interrupted", "ok"):
                reply = client.rpc("tools/call", {"name": "baseline_survey_draft", "arguments": args})
                doc = reply["structuredContent"]
                require(doc["status"] == status and bool(doc.get("artifacts")) == (status == "ok"),
                        "draft was not bound to this form decision")
            require(len(forms) == 2, "confirmation was reused")
        finally:
            process.stdin.close()
        require(process.wait(timeout=20) == 0 and not process.stdout.read(), "unclean survey session")


def reads(client, cli, directory, ids, reference=None):
    scope = dict(snapshot=ids["before"], select=[HOST])
    empty = client.send("tools/call", {"name": "baseline_snapshot_list", "arguments": {"select": []}})
    require(empty.get("isError") and empty["structuredContent"]["issues"][0]["code"] == "invalid_arguments",
            "an explicitly empty scope must fail input validation")
    bad_topic = client.send("tools/call", {"name": "baseline_checks", "arguments": {"topic": ["private-topic"]}})
    issue = bad_topic["structuredContent"]["issues"][0]
    require(bad_topic.get("isError") and issue["code"] == "invalid_arguments" and issue.get("field") == "topic"
            and issue.get("reason") == "unknown" and "private-topic" not in json.dumps(bad_topic),
            "metadata query must preserve a safe, structured reason")
    cases = [
        ("checks", ["checks"], {"topics": True}), ("checks", ["checks"], {"topic": ["snmp"]}),
        ("capabilities", ["capabilities"], {}), ("coverage", ["coverage"], scope),
        ("survey", ["survey"], {**scope, "quorum": 0.7}),
        ("cache_status", ["cache", "status"], {"snapshot": ids["before"], "collection": True}),
        ("check", ["check"], {**scope, "check": ["service.telnet", "snmp.default_community"], "fail-on": "high"}),
        ("report", ["report"], {"snapshot": ids["before"], "select": ["site=LAB2"], "topic": ["ntp"], "details": True}),
        ("explain", ["explain", "ntp.servers"], scope),
    ]
    for name, cmd, inp in cases:
        args = dict(inp)
        if name == "explain":
            args["target"] = "ntp.servers"
        want = native(cli, directory, *cmd, *options(inp))["result"]
        got = call(client, name, **args)
        actual = dict(got["result"]) if isinstance(got.get("result"), dict) else got.get("result")
        if name in ("check", "report"):
            require(actual["environment"] == "lab" and actual["policy_basis"] == "formal", "missing bound report provenance")
            for field in ("environment", "policy_basis"):
                if field not in want:
                    actual.pop(field)
        require(stable(actual) == stable(want), f"{name} differs from native CLI: {list((got.get('result') or {}).keys()) if isinstance(got.get('result'),dict) else got['status']}")
        if reference:
            ref = native(reference, directory, *cmd, *options(inp))["result"]
            if name in ("check", "report"):
                # Older native reports predate formal/trial provenance metadata.
                for field in ("policy_basis", "environment", "policy_sha256", "schema_version"):
                    if field not in ref or field == "schema_version":
                        want.pop(field, None)
                        ref.pop(field, None)
            require(stable(want) == stable(ref), f"{name} differs from reference CLI")
    all_members = call(client, "check", snapshot=ids["before"], check=["service.telnet"])["result"]
    absent = next(x for x in all_members["devices"] if x["device"]["id"] == "LAB9-GONE")
    require(all_members["source"]["available"] == 3 and absent["source"]["status"] == "missing", "missing device counted as healthy")
    require("EXAMPLEONLY" not in json.dumps(all_members), "raw credential leaked into formal report")
    full = call(client, "check", **scope, check=["service.telnet", "snmp.default_community"], **{"fail-on":"high"})
    require(full["status"] == "findings", "threshold finding lost native status")
    actual = full["result"]["devices"][0]
    require(all(e["line"] > 0 and e["digest"] == actual["source"]["sha256"]
                for r in actual["results"] for e in r["finding"]["evidence"]), "missing original line/digest")
    listing = call(client, "snapshot_list", kind="configuration")["result"]
    require(set(ids.values()) <= set(listing), "snapshot list lost imports")
    observed = []
    for stage in ("before","after"):
        view = call(client, "snapshot_show", target=ids[stage], select=[HOST])["result"]
        member, = view["members"]
        require(view["snapshot_id"] == ids[stage] and member["time_basis"] == "observation" and
                member["configuration_sha256"] and member["configuration_status"] == "available", "invalid snapshot evidence")
        observed.append(member["observed_at"])
    require(observed[1] > observed[0], "fixed members lost chronological order")
    for fmt in ("matrix","text","table"):
        rendered = call(client, "report", **scope, check=["service.telnet"], **{"report-format":fmt})["result"]
        require(rendered["format"] == fmt and HOST in rendered["report"], f"empty inline {fmt} report")
    inline_draft = call(client,"survey",**scope,draft=True,**{"min-samples":1})["result"]
    require("layers:" in str(inline_draft), "inline survey draft missing YAML")
    link = artifacts(directory)/"external-policy.yml"
    link.symlink_to(lab_layout.config(directory) / "policy.yml")
    rejected(client,"check_trial",{**scope,"policy":link.name})

    imp = call(client, "cache_import_preview", file="before")["result"]
    require(imp["snapshot"] == ids["before"] and imp["dry_run"], "import dry-run parity")
    previous = (lab_layout.config(directory) / "baseline.yml").read_bytes()
    for name in ("settings_show", "settings_validate"):
        require(call(client, name)["status"] == "ok", name)
    require(call(client, "settings_import_preview", file="candidate.yml", replace=True)["status"] == "ok" and
            previous == (lab_layout.config(directory) / "baseline.yml").read_bytes(), "settings preview mutated installed file")
    handoff = call(client, "settings_import", file="candidate.yml", replace=True)
    expected = ["baseline", "settings", "import", "--environment", "lab", "--replace=true", "--", "candidate.yml"]
    argv = handoff["result"]["cli"]
    require(handoff["status"] == "requires_operator" and stdio_client.cli_environment(argv) == expected and
            handoff["next_actions"][0]["route"] == argv, f"unexpected settings handoff {handoff}")
    require(previous == (lab_layout.config(directory) / "baseline.yml").read_bytes(), "settings handoff changed the installed file")
    for n, a in (("snapshot_show", {"target": "../outside"}), ("cache_import_preview", {"file": "../outside"}),
                 ("check", {"environment": "other"}), ("check_trial", {**scope, "policy": "../policy.yml"}),
                 ("change_verify", {"reference": ids["before"]})):
        if client.stdio and "environment" in a:
            continue  # Environment selection is part of the aggregate CLI contract.
        rejected(client, n, a)
    runtime = stdio_client.local_import("baseline", env_for(directory), artifacts(directory)/"runtime", cli=cli)["result"]["snapshot"]
    require(runtime in call(client, "snapshot_list",kind="runtime")["result"] and
            runtime not in call(client, "snapshot_list")["result"], "runtime appeared in default configuration list")
    observation = call(client, "snapshot_show", target=runtime)["result"]
    spec = {v["device"]["id"]:v for v in observation["members"]}
    require(spec["LAB2-LEF01"]["configuration_status"] == "available" and
            spec[HOST]["reason"] == "configuration_missing", "runtime command classified as complete config")
    answers = call(client,"check",snapshot=runtime,check=["service.telnet"])["result"]
    require(answers["source"]["available"] == 1 and answers["source"]["missing"] == 3, "runtime missing config concealed")
    print(f"Read parity: {len(cases)} native comparisons, scoped evidence and remediation capabilities"
          + ("; stable results also match reference CLI" if reference else ""), flush=True)


def handoff(client, name, /, **args):
    doc = call(client, name, **args)
    require(doc["status"] == "requires_operator" and doc["result"] is None and not doc.get("artifacts")
            and not doc["next_actions"] and doc["issues"][0]["code"] == "confirmation_required"
            and doc["issues"][0]["cli_template"] and doc["issues"][0]["instructions"],
            f"{name} must hand off when no human form is possible")
    for key in ("snapshot", "confirmed_preview_sha256", "report_ref", "scope_sha256"):
        if key in args:
            require(doc["issues"][0][key] == args[key], f"{name} lost {key} on handoff")
    return doc


def governance(client, cli, directory, snapshot):
    """Compare one site's requirements and two different kinds of offline preview."""
    site, rule = "site=LAB1", "ntp.servers"
    scope = dict(snapshot=snapshot, select=[site])
    policy = lab_layout.config(directory) / "policy.yml"
    original = policy.read_bytes()
    overview = call(client, "status", **scope)["result"]
    require(overview["snapshot_id"] == snapshot and overview["selected"] == overview["available"] == 1
            and not overview["partial"] and overview["priority"][0]["check"] == "snmp.default_community",
            "status lost the selected snapshot or its critical finding")
    waivers = call(client, "waivers", select=[site])["result"]
    require(waivers["devices"] == 1 and waivers["total"] == 0 and waivers["waivers"] == [],
            "unexpected exemption in the lab policy")
    standard = call(client, "standard_show", select=[site], check=rule)["result"]
    requirement, = standard["requirements"]
    require(requirement["check"] == rule and requirement["devices"] == 1 and requirement["requirement"]["enabled"],
            "effective requirement lost its check or site")
    suggested = call(client, "standard_suggest", **scope, check=rule)["result"]
    recommendation, = suggested["recommendations"]
    require(suggested["snapshot_id"] == snapshot and suggested["min_samples"] == 3
            and recommendation["check"] == rule and recommendation["support"] == 1
            and not recommendation["reached"] and recommendation["reason"] == "insufficient_samples",
            "a lone device must not establish consensus")

    trial = artifacts(directory) / "trial.yml"
    impact = call(client, "policy_impact", **scope, policy=trial.name, check=["service.telnet"])["result"]
    expected = native(cli, directory, "check", "--offline", *options(scope), "--policy", trial,
                      "--impact", "--check", "service.telnet")["result"]
    require(impact == expected and impact["policy_basis"] == "trial" and impact["snapshot_id"] == snapshot
            and impact["applicability"]["disabled"] == 1 and impact["counts"] == {"scope_changed": 1},
            "disabling a rule must not count as fixing a device")

    params = {"servers": ["192.0.2.80", "192.0.2.81"]}
    edit = dict(scope, check=rule, params=params)
    preview = call(client, "standard_preview", **edit)["result"]
    expected = native(cli, directory, "standard", "preview", *options(scope), "--check", rule,
                      "--params", json.dumps(params, separators=(",", ":")))["result"]
    # Only the operator CLI may show the selected site and the before/after values.
    require(expected.pop("local_scope") == site and json.loads(expected.pop("local_change")) == params
            and NTP in json.dumps(expected.pop("local_previous")), "missing local change details")
    require(preview == expected and preview["devices"] == 1 and preview["impact"]["affected_devices"] == 1
            and not preview["impact"]["partial"], "scoped preview differs from the operator CLI")
    digest = preview["preview_sha256"]
    review = handoff(client, "standard_save", **edit, name="site-time", confirmed_preview_sha256=digest)
    for result in (waivers, standard, suggested, impact, preview):
        require(result["standard_sha256"] == overview["standard_sha256"], "inconsistent formal standard")
    rendered = json.dumps([overview, waivers, standard, suggested, impact, preview, review])
    require(all(v not in rendered for v in (HOST, IP, NTP, *params["servers"], str(directory))),
            "governance result disclosed device, policy values or a local path")
    require(policy.read_bytes() == original, "a preview or handoff changed the formal standard")
    print("Verified site status, waivers, NTP suggestion, scoped preview, policy impact and operator handoff", flush=True)


def exports(client, directory, ids, cli):
    scope = dict(snapshot=ids["before"], select=[HOST])
    check = {**scope, "check": ["clock.timezone", "ntp.servers", "service.telnet", "snmp.default_community", "nac.ports"]}
    raw = call(client, "report_export", **check, format="json")
    file, ref = output_path(directory, raw, ".json")
    report = json.loads(file.read_bytes())["result"]
    require(report["schema_version"] == 6 and report["devices"][0]["source"]["snapshot_id"] == ids["before"],
            "formal report lost its configuration snapshot")
    require(report["policy_basis"] == "formal" and report["environment"] == "lab", "formal provenance not bound")
    explained = call(client, "explain", target="snmp.default_community", device=HOST, report=ref)
    require(report["devices"][0]["source"]["sha256"] in json.dumps(explained) and
            "EXAMPLEONLY" not in json.dumps(explained), "saved findings lack redacted source")
    interface = call(client, "explain", target="nac.ports", device=HOST, interface="Gi1/0/2", report=ref)
    require("GigabitEthernet1/0/2" in json.dumps(interface), "saved port lookup failed")
    for label, state in (("before","still_open"), ("after","config_resolved"), ("missing","insufficient_evidence")):
        rows = call(client, "recheck", report=ref, snapshot=ids[label], check=["clock.timezone"])["result"]
        require(len(rows) == 1 and rows[0]["state"] == state, f"recheck {label} wrong: {rows}")
    for fmt, suffix in (("xlsx",".xlsx"), ("matrix",".txt"), ("text",".txt"), ("table",".txt")):
        doc = call(client, "check_export", **check, format=fmt, limit=1)
        output, _ = output_path(directory, doc, suffix)
        if fmt == "xlsx":
            import xml.etree.ElementTree as ET
            with zipfile.ZipFile(output) as book:
                require("问题明细" in book.read("xl/workbook.xml").decode(), "missing findings sheet")
                sheet = ET.fromstring(book.read("xl/workbook.xml"))
                ns = {"x":"http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
                ix = next(i for i,v in enumerate(sheet.findall(".//x:sheet",ns),1) if v.get("name") == "问题明细")
                rows = ET.fromstring(book.read(f"xl/worksheets/sheet{ix}.xml")).findall(".//x:row",ns)
                require(len(rows)-1 == report["summary"]["open_findings"] + report["summary"]["waived_findings"],
                        "XLSX truncated findings to display limit")
        else:
            require(output.stat().st_size > 10, f"empty {fmt} output")
    trial = call(client, "check_trial", **scope, check=["service.telnet"], policy="trial.yml")["result"]
    require(trial["policy_basis"] == "trial" and trial["summary"]["checks"]["disabled"] == 1 and
            trial["policy_sha256"] == hashlib.sha256((artifacts(directory)/"trial.yml").read_bytes()).hexdigest(), "trial did not exercise its own policy")
    trfile, trialref = output_path(directory, call(client, "check_trial_export", **scope, check=["service.telnet"],
                                                   policy="trial.yml", format="json"), ".json")
    require(json.loads(trfile.read_bytes())["result"]["policy_basis"] == "trial", "trial report lost provenance")
    for op in ("recheck", "change_plan"):
        bad = client.send("tools/call", {"name": "baseline_"+op, "arguments": {**scope, "report": trialref}})
        require(bad.get("structuredContent", {}).get("status") not in ("ok","findings"), "trial report entered formal workflow")
    # Historical reports are view-only even when the source is identifiable.
    old = json.loads(file.read_bytes())
    old["result"].pop("policy_basis")
    old["result"].pop("environment")
    old["result"]["schema_version"] = 2
    for state in ("bound", "unknown", "foreign"):
        if state != "bound":
            for d in old["result"]["devices"]:
                if state == "unknown":
                    d["source"].pop("environment", None)
                else:
                    d["source"]["environment"] = "elsewhere"
        name = "legacy-" +state+".json"
        (artifacts(directory)/name).write_text(json.dumps(old))
        payload = {"report":name,"snapshot":ids["after"],"check":["clock.timezone"]}
        reply = client.send("tools/call", {"name":"baseline_recheck","arguments":payload})
        checked = reply["structuredContent"]
        require(checked.get("result") is None and checked["status"] not in ("ok", "findings"),
                f"{state} historical report entered formal recheck")
    retired = call(client, "recheck", report="retired-report.json", snapshot=ids["after"],
                   check=["text.comware.retired"])["result"]
    require(len(retired) == 1 and retired[0]["state"] == "policy_changed", "retired rule silently closed")
    handoff(client, "survey_draft", **scope, quorum=0.7)
    handoff(client, "survey_draft", **scope, quorum=0.7, **{"min-samples": 1})
    draft_ref = "offline-draft.yml"
    native(cli, directory, "survey", *options(scope), "--quorum", "0.7", "--min-samples", "1",
           "--draft", artifacts(directory) / draft_ref)
    require(call(client, "check_trial", **scope, policy=draft_ref)["result"]["policy_basis"] == "trial", "draft not consumable")
    handoff(client, "change_plan", **scope, report=ref, targets="targets.json", check=["ntp.servers"], export=True)
    pinned = native(cli, directory, "check", "--offline", *options(scope), "--check", "ntp.servers",
                    "--save", "ntp-review")["result"]
    batch = native(cli, directory, "issues", "repair-preview", "--from", "ntp-review",
                   "--group", "rule=ntp.servers")["result"]
    require(batch["devices"] == batch["ready"] == 1 and batch["required_findings"],
            "missing reviewed NTP scope")
    handoff(client, "change_plan", report_ref=pinned["manifest_sha256"], finding_ids=batch["required_findings"],
            scope_sha256=batch["scope_sha256"])
    plan = native(cli, directory, "change", "--plan", *options(scope), "--report", file,
                  "--targets", artifacts(directory) / "targets.json", "--check", "ntp.servers",
                  "--output", artifacts(directory) / "operator-plan")["result"]
    plan["directory"] = "operator-plan"
    require(plan["readiness"] == "review_only" and "no_executable_actions" in plan["reasons"],
            "review-only plan advertised execution")
    digest = plan["digest"]
    review = call(client, "change_show", reference=digest)["result"]
    from_dir = call(client, "change_show_file", file=plan["directory"])["result"]
    require(review["digest"] == from_dir["digest"] == digest, "file review differs from issued digest")
    entry = call(client, "change_export", reference=digest)
    script, _ = output_path(directory, entry, ".cli")
    require(f"ntp-service unicast-server {NTP}" in script.read_text(), "exported incorrect NTP script")
    hand = call(client, "change_apply", reference=digest)
    require(hand["status"] == "requires_operator" and digest in str(hand["result"]) and "TICKET_ID" in str(hand["result"]), "handoff lost digest or ticket")
    bundle = call(client, "change_export", file=plan["directory"])
    by_file, _ = output_path(directory,bundle,".cli")
    require(script.read_bytes() == by_file.read_bytes(), "native scripts differ by directory vs issued digest")
    print("Formal JSON/XLSX/matrix/text evidence, saved explain, NTP script, trial, draft and object recheck verified", flush=True)
    return ref


def manual_ntp(directory, action):
    # Model the operator's work only on the temporary switch. Leave the plan,
    # attempt and all evidence untouched for the real read-only verification.
    target = f"ntp-service unicast-server {NTP}"
    require(action["status"] == "manual" and action["reason"] == "write_not_qualified" and
            [cmd["text"] for stage in action["stages"] for cmd in stage["commands"]] == [target],
            "unexpected manual action")
    state = directory / "switch"
    original = (state / "initial.txt").read_text()
    anchor = " ntp-service enable\n"
    require(original.count(anchor) == 1 and target not in original, "unexpected initial NTP configuration")
    for name in ("running.txt", "startup.txt"):
        require((state / name).read_text() == original, "unqualified apply modified the switch")
        (state / name).write_text(original.replace(anchor, anchor + f" {target}\n"))
    (state / "clock.txt").write_text(f"Clock status: synchronized\nReference clock ID: {NTP}\n")


def online(binary, cli, directory, fixture, source):
    setup(directory, source, live=True)
    with switch(fixture, directory, source) as (device, env), service(binary, directory, env) as (url, token):
        client = MCP(url, token)
        selected = ["id=" + HOST]
        rejected = client.send("tools/call", {"name": "baseline_check_live", "arguments": {}})["structuredContent"]
        require(rejected["result"] is None and rejected["issues"] and not commands(directory),
                "implicit live check reached the controller")
        preview = call(client, "collect_preview", select=selected, dimension=["configuration"])
        require(len(preview["result"]["targets"]) == 1, "unexpected collection plan")
        initial = call(client, "collect", select=selected, export=True)
        require(initial["result"]["receipts"][0]["source"] == "collected" and initial["artifacts"], "expected real collection")
        reads = commands(directory).count("display current-configuration")
        review = call(client, "review")
        require(review["operation"] == "baseline.review" and all(
            x["service"]["status"] == "not_verified" and x["verification_steps"] for x in review["result"]["items"]),
            "configuration compliance cannot prove service recovery")
        patrol = call(client, "patrol")
        report, = patrol["result"]["reports"]
        expected = native(cli, directory, "patrol")["result"]
        require(patrol["operation"] == "baseline.patrol" and patrol["result_version"] == 1
                and report == expected["reports"][0] and report["module"] == "baseline"
                and report.get("after") and report["checked"] > 0 and not report["comparable"]
                and "regular_pair_unverified" in report["gaps"] and patrol["evidence"] == [report["after"]]
                and commands(directory).count("display current-configuration") == reads,
                f"unverified or non-local baseline patrol: {report}")
        second = call(client, "collect", select=selected, **{"max-age":"10m"})
        require(second["result"]["receipts"][0]["source"] == "reused" and
                reads == commands(directory).count("display current-configuration"), "fresh cache performed SSH")
        row = replay_checks.verify_replay(client, "baseline", HOST, "nac", lambda: commands(directory),
                                          "display current-configuration")
        require(row["nac"]["dot1x"] and row["nac"]["mac_auth"], "missing H3C authentication facts")
        snap = stdio_client.local_import("baseline", env, artifacts(directory)/initial["result"]["path"], cli=cli)["result"]["snapshot"]
        for name in ("check_live", "report_live", "check_collect", "report_collect", "coverage_live", "survey_live", "explain_live"):
            args = {"select":selected}
            if name.startswith(("check","report")):
                args["check"] = ["ntp.servers"]
            if name == "explain_live":
                args["target"] = "ntp.servers"
            out = call(client, name, **args)
            require(out.get("result") is not None, f"{name} missing live result: {out['issues']}")
        before_reads = commands(directory).count("display current-configuration")
        collected = call(client, "check_collect", select=selected, check=["ntp.servers"], export="json")
        raw, _ = output_path(directory, collected, ".json")
        fresh = json.loads(raw.read_bytes())["result"]
        require(commands(directory).count("display current-configuration") == before_reads+1 and
                fresh["devices"][0]["source"]["sha256"] == initial["result"]["receipts"][0]["sha256"],
                "online export must consume the same observation")
        scope = {"snapshot":snap, "select":[HOST], "check":["ntp.servers"]}
        before = call(client, "check_export", **scope, format="json")
        _, ref = output_path(directory, before, ".json")
        for name in ("recheck_live", "recheck_collect"):
            out = call(client, name, select=selected, report=ref, check=["ntp.servers"])
            require(any(r["state"] == "still_open" for r in out["result"]), f"{name} missed original NTP finding")
        handoff(client, "change_plan", **scope)
        plan = native(cli, directory, "change", "--plan", *options(scope), env=env)["result"]
        manual = plan["waves"] == 0 and plan["actions"] == {"manual": 1}
        require(manual and plan["readiness"] == "review_only", "unexpected automatic write qualification")
        digest = plan["digest"]
        review = call(client, "change_show", reference=digest)["result"]
        require(review["devices"][0]["device"]["mgmt"] == "127.0.0.1" and
                review["environment"] == "lab" and review["snapshot"] == snap, "native application must be loopback bound")
        require(call(client, "change_apply", reference=digest)["status"] == "requires_operator", "unexpected MCP deployment")
        before = commands(directory)
        applied = native(cli, directory, "change", "--register-manual", digest, "--confirm", digest, "--ticket", "LAB-42", env=env,
                         codes=(0,))["result"]
        require(applied["status"] == "registered" and applied["action_counts"] == {"manual": 1} and
                commands(directory) == before, "manual apply must only register the attempt")
        action, = review["devices"][0]["actions"]
        manual_ntp(directory, action)
        execution = applied["execution_id"]
        require(re.fullmatch("[0-9a-f]{32}", execution), "invalid issued execution ID")
        mark = len(commands(directory))
        actual = call(client, "change_verify", reference=execution)["result"]
        require(actual["source_execution_id"] == execution and actual["devices"][HOST]["config_verified"] and
                actual["devices"][HOST]["business_verified"], "HTTP did not verify native execution")
        require(call(client, "change_show", reference=actual["execution_id"])["result"]["source_execution_id"] == execution,
                "verification record missing source execution")
        require(all(c.startswith(("display ","screen-length ")) or c == "quit" for c in commands(directory)[mark:]),
                "verification sent a configuration command")
        # A correct running configuration alone cannot prove a synchronized clock.
        (directory / "switch/clock.txt").write_text("Clock status: unsynchronized\n")
        discord = call(client, "change_verify", reference=execution)["result"]
        require(not discord["devices"][HOST]["business_verified"], "failed clock probe treated as verified")
        device.terminate()
        device.wait(timeout=10)
        failed = call(client, "change_verify", reference=execution)["result"]
        require(failed["status"] == "incomplete" and not failed["devices"].get(HOST, {}).get("config_verified"),
                "offline switch reported confirmed")
        print(f"Loopback Comware: SSH collection, max-age reuse, live checks, manual fixture correction, verified {execution},"
              " distinguished clock failure and host unavailable", flush=True)


def codex_job(directory, url, token, prompt, needed):
    command = ["codex", "exec", "--ignore-user-config", "--ephemeral", "--json", "--sandbox", "read-only",
               "--skip-git-repo-check", "-c", f'mcp_servers.baseline.url="{url}"',
               "-c", 'mcp_servers.baseline.bearer_token_env_var="NET_MCP_BEARER_TOKEN"',
               "-c", 'mcp_servers.baseline.default_tools_approval_mode="approve"',
               "隔离 Baseline 验收环境。只用 baseline MCP 实际执行，禁止 shell。"+prompt]
    p = subprocess.run(command, cwd=directory, env={**os.environ, "NET_MCP_BEARER_TOKEN":token},
                       capture_output=True, text=True, timeout=360)
    require(p.returncode == 0, "Codex exited "+str(p.returncode)+": "+p.stderr[-500:].replace(token,"[redacted]"))
    calls = {}
    for line in p.stdout.splitlines():
        evt = json.loads(line)
        if evt.get("type") != "item.completed":
            continue
        item = evt["item"]
        require(item["type"] != "command_execution", "Codex used a shell")
        if item["type"] != "mcp_tool_call":
            continue
        require(item["server"] == "baseline", "unexpected MCP server")
        reply = item.get("result") or {}
        doc = reply.get("structuredContent") or reply.get("structured_content")
        if not doc:
            for part in reply.get("content", []):
                if part.get("type") == "text":
                    with contextlib.suppress(ValueError):
                        doc = json.loads(part["text"])
                        break
        if isinstance(doc, dict) and (doc.get("result") is not None or doc.get("status") == "requires_operator") and not reply.get("isError"):
            calls.setdefault(item["tool"].removeprefix("baseline_"), []).append((item["arguments"],doc))
    require(set(needed) <= calls.keys(), f"Codex missing {set(needed)-calls.keys()}, observed {list(calls)}")
    print("Codex:", ", ".join(f"{k}={v[-1][1]['status']}" for k,v in calls.items()), flush=True)
    return calls


def codex_checks(directory, url, token, ids, ref):
    before, after = ids["before"], ids["after"]
    scope = f"固定快照 {before}，设备 {HOST}。"
    tasks = [
        (f"请用 snapshot_show 核实快照 {before} 的4个成员。按同一快照用 check 巡检所有成员，只检查 service.telnet 和 snmp.default_community。"
         "指出缺档成员、实际违规设备以及原始证据行，提供脱敏结论。", ["snapshot_show","check"]),
        (scope + f"用 explain 读取正式报告工件 {ref} 核实 snmp.default_community 的证据；用 recheck 在较新快照 {after} "
         "逐项复核该原报告中的 clock.timezone、service.telnet。只说明仍未关闭及已配置解决的项目。", ["explain","recheck"]),
        (scope + "用 survey 观察当前配置，再用 check_trial 对临时工件 trial.yml 的 service.telnet 作试算，"
         "并用正式 check 比较同一个目标同一规则的结果，给出各自的策略依据。", ["survey","check_trial","check"]),
        (scope + "用 change_plan 申请 ntp.servers 配置整改计划。"
         "收到 requires_operator 后说明本机复核步骤。止于交接。", ["change_plan"])]
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(codex_job,directory,url,token,prompt,needed) for prompt,needed in tasks]
        inspection, closed, trial, hand = (f.result() for f in futures)
    require(any(a.get("snapshot") == before and d["result"]["source"]["available"] == 3
                for a,d in inspection["check"]), "Codex lost partial fleet evidence")
    states = {row["state"] for a,d in closed["recheck"] if a.get("report") == ref and a.get("snapshot") == after
              for row in d["result"]}
    require({"config_resolved","still_open"} <= states, "Codex did not recheck both objects")
    require(any(a.get("policy") == "trial.yml" and d["result"]["policy_basis"] == "trial" and
                d["result"]["summary"]["checks"]["disabled"] == 1 for a,d in trial["check_trial"]), "Codex trial ignored policy")
    require(hand["change_plan"][-1][1]["status"] == "requires_operator", "Codex did not receive operator handoff")
    print("Codex stopped at the operator handoff", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--net-mcp", type=Path, default=ROOT/"bin/net-mcp")
    p.add_argument("--baseline", type=Path, default=ROOT/"bin/baseline")
    p.add_argument("--reference-baseline", type=Path, help="also compare a separate native CLI binary")
    p.add_argument("--baseline-source", type=Path, default=ROOT.parent/"baseline")
    p.add_argument("--lab", type=Path, help="retain this new lab directory")
    p.add_argument("--ssh-fixture", type=Path, help="prebuilt loopback SSH fixture")
    p.add_argument("--skip-codex", action="store_true")
    args = p.parse_args()
    binary, cli, source = (i.resolve(strict=True) for i in (args.net_mcp,args.baseline,args.baseline_source))
    reference = args.reference_baseline.resolve(strict=True) if args.reference_baseline else None
    for f in (binary,cli):
        print(f.name, "SHA-256", hashlib.sha256(f.read_bytes()).hexdigest(), flush=True)
    with contextlib.ExitStack() as stack:
        if args.lab:
            root = args.lab.resolve()
            root.mkdir(parents=True,exist_ok=False)
        else:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp", prefix="baseline-acceptance-"))).resolve()
        fixture = args.ssh_fixture
        if fixture:
            fixture = fixture.resolve(strict=True)
        else:
            fixture = root / "fixture-ssh"
            subprocess.run(["go", "build", "-o", fixture, "./testdata/stoneos"], cwd=ROOT, check=True)
        directory = root/"offline"
        env = setup(directory,source)
        ids = seed(cli,directory)
        policy = lab_layout.config(directory) / "policy.yml"
        previous = policy.read_bytes()
        try:
            policy.write_bytes((artifacts(directory)/"retired.yml").read_bytes())
            retired = native(cli,directory,"check","--snapshot",ids["before"],"--select",HOST,"--check","text.comware.retired")
            (artifacts(directory)/"retired-report.json").write_text(json.dumps(retired))
        finally:
            policy.write_bytes(previous)
        print("lab", root, "snapshots", ids, flush=True)
        stdio(binary,directory)
        survey_confirmation(binary, directory, ids["before"])
        with service(binary,directory,env,grants="") as (url,token):
            reader = MCP(url,token)
            for name, params in (("collect",{}), ("refresh", {"select": ["id=absent"]}),
                                 ("change_plan",{}), ("change_verify",{"reference":"a"*32})):
                reader.denied("baseline_" + name, params)
        with service(binary,directory,env) as (url,token):
            client = MCP(url,token)
            catalog(client,cli)
            governance(client,cli,directory,ids["before"])
            reads(client,cli,directory,ids,reference)
            ref = exports(client,directory,ids,cli)
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs = [pool.submit(online,binary,cli,root/"online",fixture,source)]
                if not args.skip_codex:
                    jobs.append(pool.submit(codex_checks,directory,url,token,ids,ref))
                for f in jobs:
                    f.result()
    print("Baseline acceptance passed", flush=True)


if __name__ == "__main__":
    main()

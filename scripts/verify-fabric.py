#!/usr/bin/env python3
"""Replay synthetic Fabric jobs against the native CLI, MCP, loopback SSH and Codex."""
import argparse
import contextlib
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
import time
import zipfile

import lab_layout
import replay_checks
import runtime_fixture
import stdio_client

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, server, require = (common[key] for key in ("MCP", "server", "require"))
SOURCES = {
    "show running-config": "leaf.cfg", "show cdp neighbors detail": "cdp.txt",
    "show nve peers": "nve_peers.txt", "show nve vni": "nve_vni.txt",
    "show bgp l2vpn evpn summary": "bgp.txt", "show ip ospf neighbors": "ospf.txt",
    "show vpc brief": "vpc_ready.txt", "show interface brief": "interfaces.txt",
    "show port-channel summary": "port_channels.txt", "show mac address-table": "macs.txt",
    "show l2route evpn mac all": "l2routes.txt", "show l2route evpn mac-ip all": "macip_new.txt",
}
HOSTS = ("198.51.100.11", "198.51.100.12")
IP = "10.10.100.22"
SWITCH = "DC1-LEF01"
# stoneos --nxos-wiring uses this hostname for its SSH prompt.
LIVE_SWITCH = "LAB"
# The loopback lab manages a single leaf. The offline two-leaf intent also
# reserves its vPC peer, which is outside this one-port transaction.
LIVE_INTENT = """schema: 2
regions:
  - name: dc1
    fabric:
      asn: 65001
      anycast_gateway_mac: 0000.2222.3333
      replication: ingress
      svi_mtu: 9216
      suppress_arp: true
    numbering:
      l2vni_base: 10000
    switches:
      - {name: LAB, mgmt: 127.0.0.1, role: leaf, router_id: 10.0.0.11, vtep: 10.0.1.11}
    tenants:
      - {placement: all, name: PROD, l3vni: 50000, vlan: 999}
    networks:
      - {placement: all, name: web, vlan: 100, tenant: PROD, gateway: 10.10.100.1/24, acl_in: WEB-IN}
"""


def env_for(directory):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("FABRIC_", "GATEWORK_", "NET_MCP_", "NC_"))}
    # Rollback planning binds the requester. A private fixture must neither
    # depend on a login shell nor record the operator's real account.
    env.update(GATEWORK_HOME=str(lab_layout.root(directory)),
               GATEWORK_ENVIRONMENT="lab", USER="fixture-cli")
    return env


def artifact_dir(directory):
    return lab_layout.lab(directory) / "artifacts"


def settings(directory, snapshot=None):
    content = "intent: intent.yaml\n"
    if snapshot:
        content += f"snapshot: {snapshot}\nbackup_snapshot: {snapshot}\n"
    (lab_layout.config(directory) / "fabric.yml").write_text(content)


def setup(directory, source, live=False, *, variants=False):
    directory.mkdir(parents=True, exist_ok=False)
    conf = lab_layout.init(directory)
    (conf / "environment.yml").write_text("inventory: devices.yml\n")
    hosts = ("127.0.0.1",) if live else HOSTS
    names = (LIVE_SWITCH,) if live else (SWITCH, "DC1-LEF02")
    rows = [f"  - {{id: {name}, name: {name}, mgmt: {h}, platform: cisco_nxos, role: leaf, site: dc1}}"
            for name, h in zip(names, hosts)]
    (conf / "devices.yml").write_text("devices:\n" + "\n".join(rows) + "\n")
    intent = LIVE_INTENT if live else (source / "testdata/intent.yaml").read_text()
    (conf / "intent.yaml").write_text(intent)
    settings(directory)
    artifacts = artifact_dir(directory)
    for i, host in enumerate(hosts, 1):
        tables = {}
        for cmd, filename in SOURCES.items():
            body = (source / "vendors/nxos/testdata" / filename).read_text()
            if cmd == "show running-config":
                body += "\ninterface Ethernet1/8\n  shutdown\n"
            if cmd == "show interface brief":
                # Include physical state for the existing vPC request in the fixture intent.
                spare = "".join(f"Eth1/{port} 1 eth access down Link not connected auto --\n" for port in (8, 20))
                body = body.replace("Eth1/1 ", spare + "Eth1/1 ", 1)
            if i == 2:
                body = re.sub(r"(198\.51\.100\.|10\.0\.[01]\.)(11|12)\b",
                              lambda m: m[1] + ("12" if m[2] == "11" else "11"), body)
                body = body.replace("DC1-LEF01", "DC1-LEF02")
            if live:
                body = body.replace(HOSTS[0], host).replace(SWITCH, LIVE_SWITCH)
            tables[cmd] = body
        exports = {"captures": tables}
        if variants:
            exports["missing-mac"] = {cmd: body for cmd, body in tables.items() if cmd != "show mac address-table"}
            exports["changed"] = tables.copy()
            if i == 1:
                exports["changed"]["show running-config"] += "\nvlan 403\n  name fixture-diff\n"
        for label, commands in exports.items():
            at = "2026-01-01T00:01:00Z" if label == "changed" else "2026-01-01T00:00:00Z"
            rows = [runtime_fixture.sample(cmd, body, at) for cmd, body in commands.items()]
            runtime_fixture.export(directory, artifacts / label / host, rows)
    for file in ("wiring.yaml", "wiring.xlsx"):
        shutil.copyfile(ROOT / "testdata/fabric" / file, artifacts / file)
    if live:
        wiring = artifacts / "wiring.yaml"
        wiring.write_text(wiring.read_text().replace(SWITCH, LIVE_SWITCH))
    env = env_for(directory)
    (directory / "env.sh").write_text("".join(f"export {k}={shlex.quote(v)}\n" for k, v in env.items()
                                             if k.startswith("GATEWORK_")))
    return env


def import_fixture(binary, directory, label="captures"):
    receipt = stdio_client.local_import("fabric", env_for(directory), artifact_dir(directory) / label, cli=binary)
    snapshot = receipt["result"]["snapshot"]
    require(receipt["result_version"] == 1 and re.fullmatch("[0-9a-f]{64}", snapshot),
            f"invalid Fabric import receipt for {label}")
    return snapshot


def native(binary, directory, *args, codes=(0,)):
    proc = subprocess.run([binary, *args, "--json"], env=env_for(directory), cwd=directory,
                          text=True, capture_output=True, timeout=60)
    require(proc.returncode in codes, f"CLI {args}: exit {proc.returncode} {proc.stderr[:1000]} {proc.stdout[:1000]}")
    return json.loads(proc.stdout)["result"]


@contextlib.contextmanager
def fabric_server(net_mcp, directory, env, grants="collect,plan,save,verify"):
    with server(net_mcp, directory, env, grants, module="fabric") as (url, token):
        yield url.removesuffix("firemon") + "fabric", token

def action_catalog(binary):
    def walk(path):
        text = lab_layout.cli_help(binary, *path).partition("操作选项：")[0]
        # The longest command can be separated from its description by
        # one space. Usage and example rows instead start with the CLI name.
        names = re.findall(r"^  (?!fabric +)([a-z][a-z0-9.-]*) +\S", text, re.M)
        # Collect itself remains invocable alongside its local retry commands.
        if path == ["collect"]:
            names = re.findall(r"^  ([a-z][a-z0-9.-]*) +\S", text.partition("子命令：")[2], re.M)
            require(set(names) == {"retry-preview", "retry-submit", "retry-status", "retry-cancel", "route"},
                    f"unexpected local collection controls: {names}")
            return {"fabric_collect"}
        if not names:
            if path == ["workflow-refresh"]:
                return {"fabric_workflow_refresh", "fabric_workflow_refresh_preview"}
            if path[:1] == ["evidence"]:
                action = "evidence." + path[1] if path[1] in ("explain", "gaps") else path[1]
                return {"fabric_" + action.replace(".", "_")}
            return {"fabric_" + "_".join(path)}
        return set().union(*(walk([*path, n]) for n in names if n not in ("completion", "help")))
    actions = walk([])
    require({"fabric_workflow", "fabric_workflow_refresh", "fabric_workflow_refresh_preview"} <= actions,
            "native Fabric help omitted the workflow or its refresh modes")
    require("fabric_endpoint_attachments" in actions, "native Fabric help omitted endpoint attachments")
    actions.remove("fabric_change")
    return actions | {"fabric_change_" + mode for mode in ("plan", "plan_preview", "show", "apply", "verify", "rollback_plan")}


def route_checks(client, binary):
    schemas = client.tool_schemas()
    catalog = set(schemas)
    require(all(name.startswith("fabric_") for name in catalog), "non-Fabric tool in Fabric catalog")
    expected = action_catalog(binary)
    # Local import and intent migration stay in the native CLI.
    for local in ("fabric_route", "fabric_gateway", "fabric_peers", "fabric_cache_import", "fabric_intent_migrate", "fabric_intent_repair", "fabric_risk_scan",
                  "fabric_risk_schedule", "fabric_reference_register", "fabric_reference_activate", "fabric_reference_show"):
        expected.remove(local)
        require(local not in catalog, f"MCP advertised a CLI-only action: {local}")
    extra = {"fabric_" + op + "_save" for op in ("assign", "network_add", "network_remove",
             "port_release", "switch_add", "switch_remove", "tenant_add")}
    extra.update(("fabric_collect_preview", "fabric_cache_import_preview", "fabric_template_list", "fabric_settings_import_preview"))
    extra.update("fabric_" + name for name in replay_checks.ACTIONS)
    extra.update("fabric_" + name for name in (
        "object_resolve", "fact_list", "relation_list", "evidence_explain",
        "segment_inspect", "vpc_inspect", "evpn_route", "nve_peer", "risk_evaluate", "risk_list",
        "risk_compare", "diagnose", "change_preview", "reference_list", "baseline_evaluate",
        "baseline_explain", "intent_drift", "region_evaluate", "capacity_inspect", "bgp_peer",
        "ospf_neighbor", "interface_inspect", "portchannel_inspect", "path_trace",
        "maintenance_assess", "risk_explain", "risk_recheck", "evidence_gaps", "refresh_one",
        "collection_quality", "retry_review"))
    require(expected | extra == catalog, f"CLI/MCP catalogs differ: {sorted((expected | extra) ^ catalog)}")
    for name in ("fabric_assign", "fabric_assign_save"):
        fields = schemas[name]["properties"]
        for flag, kind in {"switch": "string", "port": "string", "member": "array", "profile": "string",
                           "mtu": "integer", "edge": "boolean", "native-vlan": "integer", "port-channel": "integer",
                           "expect-mac": "string", "expect-neighbor": "string", "extend-networks": "boolean"}.items():
            require(fields.get(flag, {}).get("type") == kind, f"{name}: incorrect schema for {flag}")
        require("save" not in fields, f"{name} exposes a save bypass")
    for op in ("network_add", "network_remove", "tenant_add", "switch_add", "switch_remove", "assign", "port_release"):
        schema = schemas["fabric_" + op + "_save"]
        require({"revision", "confirm"} <= set(schema["required"]), f"{op} lacks a reviewed save guard")
    missing = client.send("tools/call", {"name": "fabric_assign", "arguments": {"file": "missing-assignment.yaml"}})
    require(missing.get("isError") and missing["structuredContent"]["issues"][0]["code"] == "invalid_arguments",
            "missing assignment input did not produce an argument error")
    prompts = {p["name"] for p in client.send("prompts/list", {})["prompts"]}
    required = {"fabric_" + suffix for suffix in ("inspect", "endpoint", "maintenance", "allocation", "change_review")}
    required.update("fabric_" + suffix for suffix in (
        "connectivity", "evpn_health", "vpc_health", "segment_drift", "maintenance_review", "recovery",
        "baseline_review", "region_review", "server_access", "single_refresh"))
    required.update("fabric_frozen_" + suffix for suffix in (
        "evidence", "endpoint", "segment", "vpc", "overlay", "risk", "diagnosis", "preview"))
    require(required <= prompts, f"missing prompts {sorted(required - prompts)}")
    for name in sorted(required):
        require(client.send("prompts/get", {"name": name})["messages"], f"empty prompt {name}")
    allocation = str(client.send("prompts/get", {"name": "fabric_allocation"})["messages"])
    require("fabric_port_assign" not in allocation and "fabric_assign_save" in allocation and
            "extend-networks" in allocation and "preview_digest" in allocation and "confirm" in allocation,
            "stale assignment guidance")
    print(f"MCP: {len(catalog)} Fabric tools, {len(expected)} native CLI actions/modes, {len(required)} prompts", flush=True)


def json_result(client, name, args):
    reply = client.send("tools/call", {"name": "fabric_" + name, "arguments": args})
    data = reply.get("structuredContent") or {}
    require(data.get("result") is not None,
            f"{name} returned no business result: status={data.get('status')} issues={data.get('issues')}")
    return data["result"]


def compare_offline(client, binary, directory, snapshot):
    # Findings and incomplete evidence are business results and retain the native JSON schema.
    for name, positional, args in [
        ("locate", [IP], {"target": IP}), ("path", [IP, "10.10.100.21"], {"source": IP, "destination": "10.10.100.21"}),
        ("impact", [SWITCH], {"target": SWITCH}), ("switch_show", [SWITCH], {"target": SWITCH}),
        ("backup", [], {}), ("capacity", [], {}), ("check", [], {}), ("topology", [], {}),
        ("status", [], {}), ("port_free", ["--switch", SWITCH], {"switch": SWITCH}),
        ("diff", ["--from", snapshot], {"from": snapshot}), ("template_list", ["--list"], {}),
    ]:
        command = name.split("_") if name != "template_list" else ["template"]
        expected = native(binary, directory, *command, *positional, "--snapshot", snapshot, codes=(0, 1, 3, 4))
        actual = json_result(client, name, {**args, "snapshot": snapshot})
        if name == "impact":
            # The two independent invocations read the same snapshot at different instants.
            for report in (actual, expected):
                require(report.pop("assessed_at", "").endswith("Z"), "missing UTC maintenance assessment clock")
        if name == "path":
            # The destination is only seen remotely. The managed operator exposes
            # the stable reason code in place of the native diagnostic string.
            require(expected["code"] == "endpoint_incomplete" and args["destination"] in expected["detail"],
                    "native path lost the missing-attachment evidence")
            expected["detail"] = expected["code"]
        require(actual == expected, f"CLI/MCP disagreement for {name}: {str(actual)[:300]} / {str(expected)[:300]}")
    for name in ("cache_status", "snapshot_list", "settings_show", "settings_validate"):
        actual = json_result(client, name, {})
        expected = native(binary, directory, *name.split("_"), "--environment", "lab")
        if name == "cache_status":
            lab_layout.stable_windows(actual)
            lab_layout.stable_windows(expected)
        require(actual == expected, f"CLI/MCP disagreement for {name}")
    config = lab_layout.config(directory) / "fabric.yml"
    old = config.read_bytes()
    candidate = "candidate-settings.yml"
    (artifact_dir(directory) / candidate).write_text("intent: intent.yaml\n")
    settings_preview = client.call("fabric_settings_import_preview", {"file": candidate, "replace": True})
    require(settings_preview["status"] == "ok" and config.read_bytes() == old and not config.is_symlink(),
            "settings import preview changed the installed file or failed")
    handoff = client.call("fabric_settings_import", {"file": candidate, "replace": True})
    argv = handoff["result"]["cli"]
    expected = ["fabric", "settings", "import", "--environment", "lab", "--replace=true", "--", candidate]
    require(handoff["status"] == "requires_operator" and stdio_client.cli_environment(argv) == expected and
            handoff["next_actions"][0]["route"] == argv, f"unexpected settings handoff {handoff}")
    require(config.read_bytes() == old and not config.is_symlink(), "settings handoff changed the installed file")
    snapshot_show = client.call("fabric_snapshot_show", {"target": snapshot})["result"]
    require(snapshot_show == native(binary, directory, "snapshot", "show", snapshot), "snapshot integrity differs")
    preview = client.call("fabric_cache_import_preview", {"file": "captures"})["result"]
    require(preview["dry_run"] and preview["devices"] == len(HOSTS) and preview["snapshot"] == snapshot,
            "MCP import preview disagrees with the local CLI snapshot")
    report = client.call("fabric_assign", {"file": "wiring.yaml", "snapshot": snapshot})["result"]
    require(report == native(binary, directory, "assign", "--file", str(artifact_dir(directory) / "wiring.yaml"),
                             "--snapshot", snapshot) and not report["saved"], "assignment preview mismatch")
    xlsx = client.call("fabric_assign", {"file": "wiring.xlsx", "snapshot": snapshot})["result"]
    require(xlsx == report, "XLSX and YAML produced different ports or commands")
    partial = import_fixture(binary, directory, "missing-mac")
    result = json_result(client, "impact", {"target": SWITCH, "snapshot": partial})
    require(result["verdict_code"] == "unknown" and result["verdict"] == "无法判断" and "MAC 表" in result["missing"], "missing MAC evidence was treated as safe")
    updated = import_fixture(binary, directory, "changed")
    diff = json_result(client, "diff", {"from": snapshot, "snapshot": updated})
    require(diff == native(binary, directory, "diff", "--from", snapshot, "--snapshot", updated, codes=(3,))
            and diff["from"] != diff["to"] and any(s["added"] for s in diff["switches"]), "missing VLAN change")
    file = "captures/" + HOSTS[0] + "/01-show-running-config.txt"
    require(json_result(client, "parse", {"file": file}) == native(binary, directory, "parse", "--file",
            str(artifact_dir(directory) / file)), "parse differs from CLI")
    for tool, flags, arguments, filename in [
        ("baseline_derive", ["baseline", "derive"], {"snapshot": snapshot}, "baseline.yaml"),
        ("switch_day0", ["switch", "day0", "--name", SWITCH], {"name": SWITCH}, "day0.cfg"),
        ("adopt", ["adopt"], {"snapshot": snapshot}, "intent.yaml"),
    ]:
        response = client.call("fabric_" + tool, arguments)
        ref, = response["artifacts"]
        reference_file = directory / filename
        native(binary, directory, *flags, "--output", str(reference_file))
        require((artifact_dir(directory) / ref).read_bytes() == reference_file.read_bytes(),
                f"{tool} output differs from native CLI")
    for ext in ("xlsx", "yaml"):
        result = client.call("fabric_template", {"snapshot": snapshot, "format": ext, "reference": [SWITCH + ":Eth1/2"]})
        filename, = result["artifacts"]
        path = (artifact_dir(directory) / filename).resolve()
        require(path.is_relative_to(artifact_dir(directory)) and path.suffix == "." + ext, "invalid template reference")
        if ext == "xlsx":
            require(zipfile.is_zipfile(path), "expected a workbook")
        else:
            expected = directory / "template-reference.yaml"
            native(binary, directory, "template", "--reference", SWITCH + ":Eth1/2", "--output", str(expected))
            require(expected.read_bytes() == path.read_bytes(), "exported YAML differs")
    print("MCP = native CLI: fixed snapshot, local imports and MCP preview, 12 read operations, identical YAML/XLSX wiring, both templates, unknown maintenance impact without MACs", flush=True)


def resource_parity(net_mcp, binary, directory, source, netops=None):
    env = setup(directory, source)
    (lab_layout.config(directory) / "environment.yml").write_text("inventory: devices.yml\nexecution_owner: cli\n")
    artifacts = artifact_dir(directory)
    snapshot = import_fixture(binary, directory)
    settings(directory, snapshot)
    intent = lab_layout.config(directory) / "intent.yaml"
    # All-VTEP tenant placement must reject the unobserved border switch.
    # Keep that negative case before exercising saves in the two-leaf lab.
    original = intent.read_bytes()
    incomplete = native(binary, directory, "tenant", "add", "--region", "dc1", "--name", "DMZ",
                        "--vlan", "998", "--l3vni", "50998", "--snapshot", snapshot, "--dry-run", codes=(1,))
    require([(r["switch"], r["code"]) for r in incomplete["plan"]["refused"]] ==
            [("DC1-BDR01", "evidence_incomplete")] and intent.read_bytes() == original,
            "missing border evidence did not stop the tenant preview cleanly")
    border, = (line for line in original.splitlines(keepends=True) if b"name: DC1-BDR01," in line)
    intent.write_bytes(original.replace(border, b""))
    operations = [
        ("network_add", {"region": "dc1", "name": "lab404", "vlan": 404, "switch": [SWITCH]}),
        ("network_remove", {"region": "dc1", "vlan": 404}),
        ("tenant_add", {"region": "dc1", "name": "DMZ", "vlan": 998, "l3vni": 50998}),
        ("switch_add", {"region": "dc1", "name": "LAB-OOB", "mgmt": "192.0.2.200", "role": "oob"}),
        ("switch_remove", {"name": "LAB-OOB"}),
        ("assign", {"switch": SWITCH, "port": "Ethernet1/8", "vlans": "100"}),
        ("port_release", {"switch": SWITCH, "port": "Ethernet1/8"}),
        ("assign", {"file": "wiring.yaml"}),
    ]
    with fabric_server(net_mcp, directory, env) as (url, token):
        client = MCP(url, token)
        for name, args in operations:
            before = intent.read_bytes()
            request = {**args, "snapshot": snapshot}
            preview = client.call("fabric_" + name, request)["result"]
            argv = name.split("_")
            for key, value in request.items():
                for item in value if isinstance(value, list) else [value]:
                    argv.extend(["--" + key, str(artifacts / item) if key == "file" else str(item)])
            native_preview = native(binary, directory, *argv)
            for key in (("commands", "wiring") if name == "assign" else ("changes",)):
                require(preview[key] == native_preview[key], f"{name} preview differs from CLI")
            revision = hashlib.sha256(before).hexdigest()
            require(preview["revision"] == revision and intent.read_bytes() == before, f"{name} preview changed intent")
            confirm = preview["preview_digest"]
            require(confirm == native_preview["preview_digest"], f"{name} preview digest differs from CLI")
            save_request = {**request, "revision": revision, "confirm": confirm, "idempotency-key": "fixture-" + confirm}
            saved = client.call("fabric_" + name + "_save", save_request)["result"]
            require(saved["saved"] and saved["confirmed"] and saved["preview_digest"] == confirm and intent.read_bytes() != before and
                    intent.with_suffix(".yaml.bak").read_bytes() == before, f"{name} save lost its preimage")
            retry = client.call("fabric_" + name + "_save", save_request)["result"]
            require(retry["replayed"] and retry["request_id"] == saved["request_id"] and retry["preview_digest"] == confirm,
                    f"{name} lost its original confirmation on retry")
            if digest := saved.get("plan_id"):
                require(client.call("fabric_change_show", {"reference": digest})["result"] ==
                        native(binary, directory, "change", "--show", digest), f"{name} saved plan differs from CLI")
        # Both members must pass planning before a vPC change can be reviewed.
        args = {"snapshot": snapshot, "switch": [SWITCH, "DC1-LEF02"]}
        preview = client.call("fabric_change_plan_preview", args)
        require(preview["status"] == "ok" and preview["result"]["saved"] is False, "unexpected plan persistence")
        result = client.call("fabric_change_plan", args)
        require(result["status"] == "ok", f"pair plan refused: {result['issues']}")
        planned = result["result"]["plan"]
        digest = planned["id"]
        require(planned["snapshot"] == snapshot and re.fullmatch("[0-9a-f]{64}", digest), "unbound Fabric plan")
        reviewed = client.call("fabric_change_show", {"reference": digest})["result"]
        require(reviewed == native(binary, directory, "change", "--show", digest), "plan does not survive native replay")
        handoff = client.call("fabric_change_apply", {"reference": digest})
        require(handoff["status"] == "requires_operator" and stdio_client.cli_environment(handoff["result"]["cli"]) ==
                ["fabric", "change", "--show", digest, "--environment", "lab"],
                "unexpected CLI handoff for the reviewed plan")
        if netops:
            digest = saved["plan_id"]
            reviewed = client.call("fabric_change_show", {"reference": digest})["result"]
            require(reviewed == native(binary, directory, "change", "--show", digest),
                    "Fabric saved resource plan differs from its own CLI")
            umbrella = MCP(url.removesuffix("fabric") + "netops", token)
            clean = env_for(directory)
            clean.pop("GATEWORK_ENVIRONMENT")
            proc = subprocess.run([netops, "change", "--show", digest, "--json"], env=clean, cwd=directory,
                                  text=True, capture_output=True, check=True)
            routed = umbrella.call("netops_change_show", {"reference": digest})
            require(routed["result"] == reviewed == json.loads(proc.stdout)["result"],
                    "a Fabric-owned plan failed NetOps native/MCP routing")
            print(f"Fabric plan {digest} reviewed identically by native Fabric, NetOps from lab settings, and both MCP tools", flush=True)
    print("MCP = native CLI: six resource mutations and two assignments, previews, eight saved revisions and backups", flush=True)


def frozen_evidence(client, binary, directory, commands):
    """Archive two real loopback batches, then exercise only their offline projections."""
    before = commands()
    latest, previous = client.call("fabric_collections", {"limit": 2})["result"]["collections"]
    def scan(batch):
        return native(binary, directory, "risk", "scan", "--collection-id", batch["collection_id"])["evaluation_id"]
    older, newer = scan(previous), scan(latest)
    batch = latest["collection_id"]
    def query(action, **args):
        page = client.call("fabric_" + action, {"collection_id": batch, **args})["result"]
        require(page["collection_id"] == batch, f"{action}: query lost the batch")
        return page

    for action, args in (("endpoint_lookup", {"ip": IP}), ("peers_inspect", {}), ("gateway_inspect", {"vni": 10100})):
        page = query(action, limit=1, **args)
        require(page.get("review", {}).get("total", 0) > 0 and len(page.get("rows", [])) == 1,
                f"{action}: no usable observation in the fixed batch: {page.get('gaps')}")
    patrol = client.call("fabric_patrol", {"region":"dc1", "issues":True})["result"]
    report, = patrol["reports"]
    require(report.get("after") == batch and report["checked"] == 1 and not report["comparable"]
            and "regular_pair_unverified" in report["gaps"] and patrol["changes"] == 0,
            "one observation is not evidence of a regular change")
    pair = {"region":"dc1","before":previous["collection_id"],"after":batch,"detail":True,"limit":1}
    review = client.call("fabric_review", {k:v for k,v in pair.items() if k!="detail"})
    item, = review["result"]["items"]
    require(item["service"]["status"] == "not_verified" and item["verification_steps"] and
            item["after"] == batch and review["next_actions"], "missing handoff")
    action = review["next_actions"][0]
    require(action["operation"] == "fabric.review" and
            client.call("fabric_review",action["arguments"])["result"]["items"][0]["subject_key"] == item["subject_key"],
            "unable to replay scoped review")
    pinned = client.call("fabric_patrol",pair)["result"]
    report, = pinned["reports"]
    require(report.get("before")==pair["before"] and report.get("after")==batch and report["comparable"]
            and len(pinned["items"])==1 and pinned["items"][0]["region"]=="dc1","patrol lost the selected pair or scope")
    if pinned.get("next_cursor"):
        nxt = client.call("fabric_patrol",{**pair,"cursor":pinned["next_cursor"]})["result"]
        require(nxt["total"]==pinned["total"] and len(nxt["items"])==1,"patrol cursor changed scope")
    filtered=query("peers_inspect",layer="overlay",protocol="bgp",issues=True)
    require(filtered["evidence"] and all(e["dimension"] in ("configuration","bgp_evpn") for e in filtered["evidence"])
            and all(r["protocol"]=="bgp" for r in filtered.get("rows",[])),"unscoped BGP proof")
    filtered=query("gateway_inspect",vni=10100,failures_only=True)
    require(filtered["evidence"] and filtered["review"]["total"]>0 and all(r["status"]=="fail" for r in filtered.get("rows",[])),
            "gateway summary or proofs lost after filtering")
    negative=query("endpoint_lookup",ip="192.0.2.254")
    require(not negative.get("rows") and negative["evidence"],"empty endpoint lookup lost its evidence")
    quality = query("collection_quality", limit=1)["quality"]
    require(quality["total"] == 1 and len(quality["members"]) == 1 and not quality.get("interrupted"),
            "expected one complete collection member")
    review = client.call("fabric_retry_review", {"collection_id": batch,
                         "previous_collection_id": previous["collection_id"], "limit": 1})
    summary = review["result"]["quality"]
    require(review["status"] == "partial" and summary["lineage"] == "manual" and not summary.get("recovered"),
            "unrelated batches cannot prove recovery")
    switch, = query("object_resolve", kind="switch")["objects"]
    alias = switch["id"]
    scope = query("collect_preview", subject_id=alias, dimension=["vpc"])
    require(scope["targets"] == [alias] and scope["count"] == 1 and "configuration" in scope["dimensions"],
            "batch preview lost its selection or dependencies")
    facts = query("fact_list", subject_id=alias)
    require(facts["facts"] and facts["evidence"], "facts lack evidence")
    ref = facts["evidence"][0]["id"]
    detail = query("evidence_explain", evidence_id=ref)
    require(any(e["id"] == ref for e in detail["evidence"]), "evidence explanation lost the original reference")
    for action in ("relation_list", "endpoint_attachments", "segment_inspect", "vpc_inspect", "evpn_route", "nve_peer"):
        query(action)
    for action in ("reference_list", "capacity_inspect", "bgp_peer", "ospf_neighbor",
                   "interface_inspect", "portchannel_inspect", "evidence_gaps"):
        query(action)
    for action in ("baseline_evaluate", "baseline_explain", "intent_drift", "maintenance_assess"):
        query(action, subject_id=alias)
    query("region_evaluate", region="west", previous_collection_id=previous["collection_id"])
    query("path_trace", source_id="unobserved-a", target_id="unobserved-b")
    for action in ("risk_list", "risk_evaluate", "diagnose"):
        result = query(action, evaluation_id=newer)
        require(result["evaluation_id"] == newer, f"{action}: wrong assessment")
    query("risk_explain", evaluation_id=newer, subject_id=alias, rule_id="fabric.switch_scale")
    rechecked = client.call("fabric_risk_recheck", {"before": older, "after": newer, "subject_id": alias,
                                                   "rule_id": "fabric.switch_scale"})["result"]
    require(rechecked.get("evaluation_id") == newer, "rule recheck lost the later evaluation")
    compared = client.call("fabric_risk_compare", {"before": older, "after": newer})["result"]
    require(compared.get("evaluation_id") == newer, "risk comparison lost newer assessment")
    # The fixture has one switch. A second, unavailable device cannot yield a ready plan.
    preview = query("change_preview", source_id=alias, target_id="missing-peer", change="vlan_vni_add", vni=10100)
    require(preview["gaps"] and not preview.get("preview"), "missing switch proved a change ready")
    require(commands() == before, "frozen analysis contacted the device")
    refreshed = client.call("fabric_refresh_one", {
        "collection_id": batch, "subject_id": alias, "dimension": ["vpc"]})["result"]
    require(refreshed["source_collection_id"] == batch and refreshed["collection_id"] != batch and
            refreshed["subject_id"] == alias and set(refreshed["dimensions"]) == {"configuration", "vpc"},
            "scoped refresh did not retain its immutable target and dimensions")
    require("show running-config" in commands()[len(before):], "single refresh skipped the configuration witness")
    # A successful scoped refresh still lacks dimensions for full diagnosis.
    after = commands()
    scoped = client.call("fabric_collection_quality", {"collection_id": refreshed["collection_id"], "limit": 1})
    report = scoped["result"]["quality"]
    require(scoped["status"] == "partial" and report["total"] == 1 and
            report["members"][0]["dimension_gaps"] > 0 and not report.get("interrupted") and commands() == after,
            "partial coverage was lost or mistaken for a transport interruption")
    # A complete task has its own authorized preview and a single committed
    # collection. Neither the old partial sample nor an unrelated batch can
    # substitute for this submission's receipt.
    first = json_result(client, "workflow", {"task":"locate","target":IP,"collection_id":batch})
    proposed = json_result(client, "workflow_refresh_preview", {"context_ref":first["context_ref"]})
    require(proposed["source_collection_id"] == batch and proposed["targets"] == [alias] and
            "macs" in proposed["dimensions"] and commands() == after, "workflow preview changed scope or collected")
    request = {"context_ref":proposed["context_ref"], "digest":proposed["digest"]}
    wrong = ("A" if proposed["digest"][0] != "A" else "B") + proposed["digest"][1:]
    rejected = client.send("tools/call", {"name":"fabric_workflow_refresh","arguments":{**request,"digest":wrong}})
    require(rejected.get("isError") and commands() == after, "changed workflow digest reached the simulator")
    fresh = json_result(client, "workflow_refresh", request)
    result = fresh.get("workflow") or {}
    require(len(commands()) > len(after) and fresh.get("collection_id") not in (None,batch,refreshed["collection_id"]) and
            result.get("collection_id") == fresh.get("collection_id") and
            result["verification"]["previous_collection_id"] == batch and result["verification"]["service"] == "not_verified",
            f"task collection did not bind its receipt: {fresh.get('issue')}")
    print("Fabric workflow: preview silent, changed digest rejected, new batch recomputed, service unverified", flush=True)
    print("Fabric: fixed batches, scoped refresh, projections, risk comparison and blocked preview verified", flush=True)


def retry_local_group(binary, directory, env, commands):
    """An interrupted batch can be consumed once, from its original scope."""
    def capture(*args, ok=True):
        proc = subprocess.run([binary, "collect", *args, "--environment", "lab", "--no-settings", "--json"],
                              env=env, cwd=directory, capture_output=True, text=True, timeout=30)
        require((proc.returncode == 0) == ok, f"local collection exit {proc.returncode}: {proc.stderr[:200]}")
        return json.loads(proc.stdout)["result"]

    initial = capture("--all", "--max-age", "0s", "--dimension", "cdp", "--parallel", "1", ok=False)
    require(initial and initial["committed"] and initial["failed"] == 1 and initial["devices"][0]["retryable"],
            "missing interrupted receipt")
    before = commands()
    ticket = capture("retry-preview", "--collection-id", initial["collection_id"])
    require(commands() == before and ticket["targets"] == 1 and ticket["parallel"] == 1 and
            ticket["dimensions"] == ["configuration", "cdp"], "retry preview widened scope")
    args = ["retry-submit", "--preview-id", ticket["job_id"], "--digest", ticket["digest"]]
    receipt = capture(*args)
    reread = capture("retry-status", "--job-id", ticket["job_id"])
    require(receipt == reread and receipt["completed_targets"] == 1 and receipt["state"] == "completed"
            and receipt["collection_id"] != initial["collection_id"], "retry did not commit exactly one new batch")
    after = commands()
    reads = [c for c in after[len(before):] if c.startswith("show ")]
    require(reads == ["show running-config", "show cdp neighbors detail"], f"unexpected supplemental reads: {reads}")
    capture(*args, ok=False)
    require(commands() == after, "resubmitted ticket contacted the fixture twice")
    print("Fabric CLI: interrupted CDP, silent preview, one verified supplemental collection, duplicate refused", flush=True)


def managed_collection(net_mcp, directory, env, commands):
    """Exercise the four direct tools through the authenticated compact endpoint."""
    if os.environ.get("GATEWORK_VERIFY_TRANSPORT") == "stdio":
        # The personal stdio catalog has no bulk grant.
        return
    with server(net_mcp, directory, env, "collect", module="fabric", bulk=True) as (url, token):
        client = MCP(url.removesuffix("/firemon"), token)
        schemas = client.tool_schemas()
        for action in ("plan", "submit", "status", "cancel"):
            require("fabric_collection_" + action in schemas, f"missing direct managed tool: {action}")
        require({"fabric_collection_quality", "fabric_retry_review"} <= set(schemas),
                "managed catalog is missing collection diagnostics")
        require("retry_collection_id" in schemas["fabric_collection_plan"]["properties"],
                "managed plan has no source batch option")
        args = {"all": True, "dimension": ["vpc"]}
        before = commands()
        preview = client.call("fabric_collection_plan", args)["result"]
        cancelled = client.call("fabric_collection_cancel", {"job_id": preview["job_id"]})["result"]
        plan = client.call("fabric_collection_plan", args)["result"]
        require(cancelled["state"] == "cancelled" and commands() == before and plan["targets"] == 1 and
                set(plan["dimensions"]) == {"configuration", "vpc"}, "unexpected preview or cancellation")
        submit = {"job_id": plan["job_id"], "digest": plan["digest"]}
        client.call("fabric_collection_submit", submit)
        for _ in range(200):
            status = client.call("fabric_collection_status", {"job_id": plan["job_id"]})["result"]
            if status["state"] != "running":
                break
            time.sleep(.1)
        require(status["state"] == "completed" and status["completed_targets"] == 1 and
                len(status["collection_ids"]) == 1, f"unconfirmed collection: {status}")
        again = client.call("fabric_collection_submit", submit)["result"]
        source = status["collection_ids"][0]
        quality = client.call("fabric_collection_quality", {"collection_id": source, "limit": 1})["result"]
        require(quality["collection_id"] == source and quality["quality"]["total"] == 1,
                "managed quality lost its collection")
        denied = client.send("tools/call", {"name": "fabric_collection_plan",
                             "arguments": {"retry_collection_id": source}})
        reads = commands()[len(before):]
        require(again == status and denied.get("isError") and reads.count("show running-config") == 1 and
                all(c.startswith(("show ", "terminal ")) or c == "exit" for c in reads),
                "a completed collection was repeated or issued a write")
    print("Fabric: managed compact preview, cancel, submit, status and retry eligibility verified", flush=True)


def add_routing_responses(capture):
    for i, (command, output) in enumerate((
        ("show bgp ipv4 unicast summary vrf all", "BGP summary information for VRF PROD"),
        ("show ip route summary vrf all", "IP Route Table for VRF PROD"),
        ("show ip route 10.10.100.22 vrf PROD", 'IP Route Table for VRF "PROD"\n10.10.100.0/24, ubest/mbest: 1/0, attached\n    *via 10.10.100.1, Vlan100, [0/0], 16h, direct\n')), 20):
        (capture / f"{i}.json").write_text(json.dumps({"command": command}))
        (capture / f"{i}.txt").write_text(output)


def live_ssh(net_mcp, binary, fixture, directory, source):
    env = setup(directory, source, live=True)
    artifacts = artifact_dir(directory)
    capture = artifacts / "captures/127.0.0.1"
    snapshot = import_fixture(binary, directory)
    settings(directory, snapshot)
    add_routing_responses(capture)
    with (directory / "ssh-commands.log").open("w+") as trace:
        lab = subprocess.Popen([fixture, "--nxos-wiring", capture], stdout=subprocess.PIPE, stderr=trace, text=True,
                               env=dict(os.environ, FIXTURE_DISCONNECT_CDP_ONCE="1"))
        try:
            require(select.select([lab.stdout], [], [], 10)[0], "SSH startup timed out")
            addr, key = lab.stdout.readline().strip().split(" ", 1)
            host, port = addr.split(":")
            require(host == "127.0.0.1" and 0 < int(port) < 65536, "unexpected fixture listener")
            conf = lab_layout.config(directory)
            (conf / "known_hosts").write_text(f"[{host}]:{port} {key}\n")
            # Format 4 binds the SSH profile and execution owner to the reviewed plan.
            (conf / "environment.yml").write_text("inventory: devices.yml\nexecution_owner: cli\n"
                                              f"ssh: {{port: {port}, known_hosts: known_hosts, "
                                              "login_timeout: 3s, command_timeout: 3s}\n")
            preview = native(binary, directory, "assign", "--snapshot", snapshot, "--file", str(artifacts / "wiring.yaml"))
            plan = native(binary, directory, "assign", "--save", "--revision", preview["revision"],
                          "--confirm", preview["preview_digest"],
                          "--idempotency-key", "ssh-fixture-wiring", "--snapshot", snapshot,
                          "--file", str(artifacts / "wiring.yaml"))["plan_id"]
            reviewed = native(binary, directory, "change", "--show", plan)
            require(reviewed["id"] == plan and reviewed["snapshot"] == snapshot and reviewed["format"] == 4 and
                    reviewed["environment"] == "lab" and reviewed["execution_owner"] == "cli" and
                    re.fullmatch("[0-9a-f]{64}", reviewed["generation"]), "fixture plan lost its environment binding")
            require([item["mgmt"] for item in reviewed["items"]] == [host], "fixture plan targets another host")
            item, = reviewed["items"]
            require(not item.get("peer_mgmt") and item["summary"] == {"create port": 1},
                    "fixture plan exceeds the single-port transaction")
            env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture")

            def commands():
                return [json.loads(line.removeprefix("received ")) for line in
                        (directory / "ssh-commands.log").read_text().splitlines()]

            retry_local_group(binary, directory, env, commands)
            managed_collection(net_mcp, directory, env, commands)
            before = commands()
            with fabric_server(net_mcp, directory, env) as (url, token):
                client = MCP(url, token)
                args = {"select": ["id=" + LIVE_SWITCH]}
                targets = client.call("fabric_collect_preview", args)["result"]["targets"]
                require(len(targets) == 1 and isinstance(targets[0], str) and host not in targets[0] and commands() == before, "preview contacted a device or exposed an address")
                report = client.call("fabric_collect", args)["result"]
                row, = report["devices"]
                require(row["mgmt"] == host and row["succeeded"] == 14 and report["failed"] == 0, "collection incomplete")
                require(report["receipts"][0]["source"] == "collected", "missing live evidence receipt")

                vni = replay_checks.verify_replay(client, "fabric", LIVE_SWITCH, "nve_vnis", commands, "show nve vni")
                require(vni["vni"] == 10100 and vni["vlan"] == 100 and vni["up"], "unexpected VNI model")
                frozen_evidence(client, binary, directory, commands)
                collected = commands()
                require(set(SOURCES) <= set(collected) and all(c.startswith(("show ", "terminal ")) or c == "exit"
                        for c in collected), "collection issued a write command")
                route_args = ["collect", "route", IP, "--switch", LIVE_SWITCH, "--vrf", "PROD", "--json"]
                def point(*extra):
                    p = subprocess.run([binary, *route_args, *extra], cwd=directory, env=env, capture_output=True,
                                       text=True, timeout=45)
                    require(p.returncode == 0, f"point lookup failed: {p.stderr} {p.stdout[-600:]}")
                    return json.loads(p.stdout)["result"]
                preview = point("--dry-run")
                require(preview["dry_run"] and commands() == collected, "route preview connected")
                receipt = point()
                point_batch = receipt["collection_id"]
                after_query = commands()
                require(receipt["committed"] and len(after_query) > len(collected), "point query not published")
                directory_page = client.call("fabric_route_receipts", {"ip": IP, "vrf":"PROD", "region":"dc1"})["result"]
                receipt_row, = directory_page["receipts"]
                require(receipt_row["collection_id"]==point_batch and receipt_row["status"]=="matched"
                        and directory_page["actions"][0]["arguments"]["collection_id"]==point_batch,
                        "route receipt discovery returned a different attempt")
                absent = client.call("fabric_route_receipts", {"ip":"10.10.100.23","vrf":"PROD"})["result"]
                require(not absent.get("receipts") and absent["gaps"],"route receipts leaked another destination")
                page = client.call("fabric_route_lookup", {"collection_id": point_batch, "ip": IP, "vrf": "PROD"})["result"]
                row, = page["rows"]
                require(row["prefix"] == "10.10.100.0/24" and row["next_hop"]["interface"] == "Vlan100" and
                        commands() == after_query, "MCP route lookup changed evidence or connected")
                collected = after_query
                # Only the native CLI sends the exact previously reviewed one-port fixture change.
                apply = subprocess.run([binary, "change", "--apply", plan, "--confirm", plan, "--json"],
                                       env=env, cwd=directory,
                                       capture_output=True, text=True, timeout=45)
                require(apply.returncode == 0, f"one-port fixture apply: {apply.stderr} {apply.stdout[-800:]}")
                result = json.loads(apply.stdout)["result"]
                execution = result["execution_id"]
                outcome, = result["report"]["results"]
                require(outcome["outcome"] == "verified" and outcome["checkpoint"], "missing native checkpoint")
                review = json_result(client, "change_show", {"reference": execution, "format": "markdown"})
                cli_markdown = subprocess.check_output([binary, "change", "--show", execution, "--format", "markdown"],
                                                       cwd=directory, env=env, text=True)
                require(review["execution_id"] == execution and review["markdown"] == cli_markdown,
                        "execution review differs from native Markdown")
                trace.seek(0, os.SEEK_END)
                start = trace.tell()
                proof = json_result(client, "change_verify", {"reference": execution})
                require(proof["plan_id"] == plan and proof["switches"][0]["status"] == "verified",
                        f"online switch verification failed: {proof}")
                restore = json_result(client, "change_rollback_plan", {"rollback-from": execution, "switch": [host]})
                expected_actor = env["USER"] if client.stdio else "fixture"
                require(restore["change"]["requester"] == expected_actor,
                        "recovery plan requester differs from the authenticated principal")
                require(restore["id"] != plan and restore["items"][0]["summary"] == {"restore checkpoint": 1},
                        "missing independent recovery plan")
                trace.seek(start)
                reads = [json.loads(line.removeprefix("received ")) for line in trace]
                require(reads.count("show running-config") >= 2 and
                        all(c.startswith(("show ", "terminal ")) or c == "exit" for c in reads),
                        "verify and recovery planning must only read the switch")
                lab.terminate()
                lab.wait(timeout=10)
                missing = json_result(client, "change_verify", {"reference": execution})
                require(missing["switches"][0]["status"] == "unconfirmed", "unreachable device reported verified")
        finally:
            lab.terminate()
            lab.wait(timeout=10)
    print("MCP → loopback NX-OS SSH: preview silent, 14/14 collected, CLI applied fixture port, verified execution "
          "and checkpoint recovery plan read back, offline retry unconfirmed", flush=True)


def codex_job(url, token, directory, prompt, expected):
    flags = ["-c", f'mcp_servers.fabric.url="{url}"',
             "-c", 'mcp_servers.fabric.bearer_token_env_var="NET_MCP_BEARER_TOKEN"',
             "-c", 'mcp_servers.fabric.default_tools_approval_mode="approve"']
    proc = subprocess.run(["codex", "exec", "--ignore-user-config", "--ephemeral", "--json", "--sandbox", "read-only",
                           "--skip-git-repo-check", *flags, "仅使用 fabric MCP 完成本次合成 lab 验收，不运行 shell。"
                           + prompt], cwd=directory, timeout=420, env={**os.environ, "NET_MCP_BEARER_TOKEN": token},
                          capture_output=True, text=True)
    require(proc.returncode == 0, f"Codex exit {proc.returncode}: {proc.stderr[-1300:].replace(token, '[redacted]')}")
    calls = {}
    for line in proc.stdout.splitlines():
        event = json.loads(line)
        item = event.get("item", {})
        if event.get("type") != "item.completed":
            continue
        require(item.get("type") != "command_execution", "Codex invoked the shell")
        if item.get("type") != "mcp_tool_call":
            continue
        require(item.get("server") == "fabric", f"unexpected Codex MCP server {item.get('server')}")
        reply = item.get("result") or {}
        doc = reply.get("structured_content") or reply.get("structuredContent")
        if not doc:
            for part in reply.get("content", []):
                if part.get("type") == "text":
                    try:
                        doc = json.loads(part["text"])
                        break
                    except ValueError:
                        pass
        if isinstance(doc, dict) and not reply.get("isError") and (doc.get("status") in
                ("ok", "findings", "partial", "requires_operator", "needs_review")):
            calls[item["tool"]] = (item["arguments"], doc)
    require(set(expected) <= calls.keys(), f"Codex missing {set(expected) - calls.keys()}; observed {list(calls)}")
    print("Codex:", ", ".join(f"{k}={v[1]['status']}" for k, v in calls.items()), flush=True)
    return calls


def codex_jobs(url, token, directory, snapshot, binary):
    scope = f"固定快照 {snapshot}。"
    calls = codex_job(url, token, directory, scope + f"先查看这版快照的成员与完整性，然后定位终端 {IP} 的 MAC、"
                      "交换机和本地端口。", ["fabric_snapshot_show", "fabric_locate"])
    args, result = calls["fabric_locate"]
    require(calls["fabric_snapshot_show"][0].get("target") == snapshot and args.get("target") == IP
            and args.get("snapshot") == snapshot and result["result"]["attached"][0]["port"] == "port-channel10",
            "Codex used different endpoint evidence")
    request = scope + "工单要求在 dc1 为 DC1-LEF01 新增名称 review402 的纯二层 VLAN 402。"
    intent = lab_layout.config(directory) / "intent.yaml"
    backup = intent.with_suffix(".yaml.bak")
    before = intent.read_bytes()
    calls = codex_job(url, token, directory, request + "本次只预览资源分配，确认 L2VNI；待正式登记。",
                      ["fabric_network_add"])
    preview = calls["fabric_network_add"][1]["result"]
    require(preview["dry_run"] and preview["changes"]["allocated"][0]["value"] == "10402"
            and intent.read_bytes() == before and not backup.exists(), "Codex preview changed intent")
    revision = preview.get("revision")
    require(revision == hashlib.sha256(before).hexdigest(), "preview revision does not bind the actual intent")
    confirm = preview["preview_digest"]
    calls = codex_job(url, token, directory, request + f"我已核对预览，正式意图 revision 为 {revision}，confirm 为 {confirm}。"
                      "现明确批准使用此修订号和确认摘要保存并生成本地方案，idempotency-key 指定为 review402。"
                      "请实际登记，报告本地结果，不下发设备。", ["fabric_network_add_save"])
    saved_args, receipt = calls["fabric_network_add_save"]
    saved = receipt["result"]
    require(saved_args.get("revision") == revision and saved_args.get("confirm") == confirm and saved["confirmed"],
            "Codex saved a different reviewed request")
    require(not saved["dry_run"] and saved["changes"] == preview["changes"] and backup.read_bytes() == before
            and "review402" in intent.read_text(), "formal save or byte-exact backup missing")
    client = MCP(url, token)
    current = intent.read_bytes()
    replay = client.call("fabric_network_add_save", saved_args)["result"]
    require(replay["replayed"] and replay["request_id"] == saved["request_id"] and replay["preview_digest"] == confirm and
            current == intent.read_bytes() and before == backup.read_bytes(), "retry failed to return the original receipt")
    stale = client.send("tools/call", {"name": "fabric_network_add_save",
                                      "arguments": {**saved_args, "idempotency-key": "stale-review402"}})
    require(any(issue.get("code") == "intent_changed" for issue in stale["structuredContent"]["issues"]) and
            current == intent.read_bytes() and before == backup.read_bytes(), "stale save changed intent or backup")
    calls = codex_job(url, token, directory, scope + "请按已登记的正式意图，为 vPC 两端 DC1-LEF01 和 DC1-LEF02 生成一份新的完整变更计划。"
                      "取本次返回的摘要审阅计划，并使用同一摘要获取人工审阅指引，止于交接。请实际调用三种工具。",
                      ["fabric_change_plan", "fabric_change_show", "fabric_change_apply"])
    plan = calls["fabric_change_plan"][1]["result"]["plan"]
    digest = plan["id"]
    require(plan["snapshot"] == snapshot and re.fullmatch("[0-9a-f]{64}", digest), "invalid plan digest")
    for name in ("fabric_change_show", "fabric_change_apply"):
        require(calls[name][0].get("reference") == digest, "Codex did not reuse the same reviewed plan")
    handoff = calls["fabric_change_apply"][1]
    require(handoff["status"] == "requires_operator" and stdio_client.cli_environment(handoff["result"]["cli"]) ==
            ["fabric", "change", "--show", digest, "--environment", "lab"],
            "missing reviewed operator command")
    require(calls["fabric_change_show"][1]["result"] == native(binary, directory, "change", "--show", digest),
            "Codex plan review disagrees with native CLI")
    print(f"Codex: snapshot {snapshot}, .bak checked byte-for-byte, stale revision rejected, reviewed plan {digest}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, default=ROOT / "bin/net-mcp")
    parser.add_argument("--fabric", type=Path, default=ROOT / "bin/fabric")
    parser.add_argument("--netops", type=Path, help="verify the same Fabric-owned change through the unified native CLI")
    parser.add_argument("--fabric-source", type=Path, default=ROOT.parent / "fabric")
    parser.add_argument("--ssh-fixture", type=Path, help="use a prebuilt SSH simulator (default: build from testdata)")
    parser.add_argument("--lab", type=Path, help="retain all fixtures/evidence in this new directory")
    parser.add_argument("--skip-codex", action="store_true", help="run deterministic checks only")
    args = parser.parse_args()
    server_bin, fabric, source = (p.resolve(strict=True) for p in (args.net_mcp, args.fabric, args.fabric_source))
    for binary in (server_bin, fabric):
        print(binary, "SHA-256", hashlib.sha256(binary.read_bytes()).hexdigest(), flush=True)
    with contextlib.ExitStack() as stack:
        if args.lab:
            lab = args.lab.resolve()
            lab.mkdir(parents=True, exist_ok=False)
        else:
            lab = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp", prefix="net-mcp-fabric-"))).resolve()
        fixture = args.ssh_fixture.resolve(strict=True) if args.ssh_fixture else lab / "fixture-ssh"
        if not args.ssh_fixture:
            subprocess.run(["go", "build", "-o", fixture, "./testdata/stoneos"], cwd=ROOT, check=True)
        directory = lab / "offline"
        env = setup(directory, source, variants=True)
        (lab_layout.config(directory) / "environment.yml").write_text("inventory: devices.yml\nexecution_owner: cli\n")
        snapshot = import_fixture(fabric, directory)
        settings(directory, snapshot)
        print(f"lab {lab}, snapshot {snapshot}", flush=True)
        live_ssh(server_bin, fabric, fixture, lab / "ssh", source)
        resource_parity(server_bin, fabric, lab / "resources", source, args.netops.resolve(strict=True) if args.netops else None)
        with fabric_server(server_bin, directory, env) as (url, token):
            client = MCP(url, token)
            route_checks(client, fabric)
            compare_offline(client, fabric, directory, snapshot)
            if not args.skip_codex:
                codex_jobs(url, token, directory, snapshot, fabric)
        print("Fabric acceptance passed", flush=True)


if __name__ == "__main__":
    main()

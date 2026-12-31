#!/usr/bin/env python3
"""Check the Gatework release baseline, build graph and public contract views."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import lab_layout
from stdio_client import Session

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "github.com/gatework/"
VIEWS = {"netops": "cli", "net-mcp": "stdio-default"}
PROFILES = {"default": "stdio-default", "compact": "stdio-default", "full": "stdio-full", "baseline-ai": "stdio-baseline-ai"}
REPOS = set("""go-standards expect netops netparse net-connector bam go-netdisco go-zabbix
               bam-cli firemon wireless fabric baseline swtele netops-cli net-mcp""".split())
COMMANDS = {name: name for name in ("net-mcp", "baseline", "wireless", "fabric", "firemon", "swtele")}
COMMANDS.update({"netops": "netops-cli", "tftp-archive": "netops-cli", "bam": "bam-cli",
                 "netdisco": "net-mcp", "zabbix": "net-mcp"})


def check(condition, hint):
    if not condition:
        raise ValueError(hint)


def unique(pairs):
    out = {}
    for k, v in pairs:
        check(k not in out, f"duplicate JSON field {k}")
        out[k] = v
    return out


def load(raw):
    return json.loads(raw, object_pairs_hook=unique)


def run(*cmd, cwd=ROOT):
    return subprocess.check_output(cmd, cwd=cwd, text=True, timeout=120,
                                   env=dict(os.environ, GOFLAGS="", GOWORK="off", GOTOOLCHAIN="local"))


def compare(expected, actual, label):
    removed = sorted(expected.keys() - actual.keys())
    added = sorted(actual.keys() - expected.keys())
    changed = sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
    check(not (added or removed or changed),
          f"{label}: added={added} removed={removed} changed={changed}")


def validate(lock, *, release=False):
    check(lock["schema"] == "gatework.suite.lock.v1", "unknown lock format")
    check(lock["operation"] == "gatework.operation.v2", "wrong envelope")
    check(lock["platforms"] == ["darwin/arm64", "linux/amd64"], "platform mismatch")
    check(lock["go"] == "1.27.0", "Go 1.27.0 declaration required")
    check(set(lock["binaries"]) == COMMANDS.keys() and all(lock["binaries"].values()), "incomplete binary graph")
    check(set(lock["contracts"]) == set(VIEWS.values()) | set(PROFILES.values()), "incomplete projection")
    for name, catalog_view in lock["contracts"].items():
        check(catalog_view and all(re.fullmatch("[a-f0-9]{64}", h) for h in catalog_view.values()),
              name + ": invalid operation fingerprints")
    check(all(op.startswith("baseline.") for op in lock["contracts"]["stdio-baseline-ai"]), "non-Baseline operation")
    check(set(lock["baseline"]) == REPOS, "missing or unregistered suite module")
    check(lock["state"] in ("candidate", "release"), "unknown lock state")
    if release:
        check(lock["state"] == "release", "candidate lock cannot certify a release")
    for op, old in lock.get("published_access", {}).items():
        module = old["module"]
        check(lock["state"] == "candidate" and op.startswith(module + ".")
              and old["version"] == lock["baseline"][module]["version"]
              and re.fullmatch("[a-f0-9]{64}", old["sha256"]), "invalid published access pin " + op)
    for name, commit in lock.get("candidate_bases", {}).items():
        check(lock["state"] == "candidate" and name in REPOS and re.fullmatch("[a-f0-9]{40}", commit),
              "invalid candidate base " + name)
    for name, module in lock["baseline"].items():
        check(module["path"] == PREFIX + name + ("/v2" if name == "netops" else ""), name)
        check(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", module["version"]), name + ": unstable pin")
        check(re.fullmatch(r"[0-9a-f]{40}", module["commit"]), name + ": missing tag commit")
        if name != "net-mcp":
            for field in ("sum", "go_mod_sum"):
                check(re.fullmatch(r"h1:[a-zA-Z0-9+/]{43}=", module[field]), name + ": missing checksum")


def module_pins(lock, name, cwd):
    module = load(run("go", "mod", "edit", "-json", cwd=cwd))
    base = lock["baseline"]
    check(module["Module"]["Path"] == base[name]["path"], f"{name}: wrong module path")
    check(module["Go"] == lock["go"] and not module.get("Replace"), f"{name}: wrong Go or replace")
    sums = (cwd / "go.sum").read_text().splitlines() if (cwd / "go.sum").exists() else []
    pins = {v["path"]: v for v in base.values()}
    requirements = {m["Path"]: m["Version"] for m in module.get("Require") or []
                    if m["Path"].startswith(PREFIX)}
    if name == "net-mcp":
        check(set(requirements) == set(pins) - {base[n]["path"] for n in ("go-standards", name)},
              "net-mcp: incomplete Gatework dependency graph")
    for path, version in requirements.items():
        check(path in pins and pins[path]["version"] == version, f"{name}: unlocked {path}@{version}")
        for suffix, field in (("", "sum"), ("/go.mod", "go_mod_sum")):
            check(f"{path} {version}{suffix} {pins[path][field]}" in sums, f"{name}: {field} mismatch {path}")
    if requirements:
        # Check actual MVS selection independently of go.work and local replacements.
        rows = run("go", "list", "-mod=readonly", "-m", "-f",
                   "{{.Path}} {{.Version}}{{if .Replace}} replaced{{end}}", *sorted(requirements), cwd=cwd)
        compare(requirements, dict(row.split(" ", 1) for row in rows.splitlines()), name)
    return requirements


def catalog(doc, view):
    check(doc["schema"] == "gatework.operation.v2" and doc["operation"] == "netops.suite.status"
          and doc["status"] == "ok" and doc["request_id"] and doc["result_version"] == 1, view)
    result = doc["result"]
    check(result["view"] == view, f"{view}: wrong projection")
    ops = {}
    for op in result["operations"]:
        key = op["id"]
        check(key and key not in ops and re.fullmatch("[a-f0-9]{64}", op["sha256"]), key)
        ops[key] = op["sha256"]
    check(ops, "empty catalog")
    return ops


def binary_graph(info, name, lock, mode, pins):
    base = lock["baseline"]
    paths = {v["path"]: v for v in base.values()}
    main = base[COMMANDS[name]]["path"]
    check(info["Path"] == main + "/cmd/" + name and info["Main"]["Path"] == main
          and not info["Main"].get("Replace"), name + ": wrong binary")
    check(re.fullmatch(r"go1\.27(\.\d+)?", info["GoVersion"]), name + ": toolchain mismatch")
    settings = {e["Key"]: e.get("Value", "") for e in info["Settings"]}
    target = settings["GOOS"] + "/" + settings["GOARCH"]
    check(target in lock["platforms"], name + ": unsupported platform")
    actual = {}
    for entry in info.get("Deps") or []:
        path = entry["Path"]
        check(not entry.get("Replace"), name + ": replacement " + path)
        if not path.startswith(PREFIX):
            continue
        check(path in paths and path not in actual, name + ": unexpected " + path)
        if mode == "workspace":
            check(entry.get("Version", "") in ("", "(devel)"), name + ": mixed workspace " + path)
        else:
            expected = pins[path] if mode == "staged" else paths[path]
            check(entry.get("Version") == expected["version"] and entry.get("Sum") == expected["sum"],
                  name + ": wrong version or checksum " + path)
        actual[path] = entry.get("Version", "")
    check(base["netops"]["path"] in actual, name + ": missing netops/v2")
    return {"target": target, "dependencies": sorted(actual)}


def release_identity(name, path, graph, lock, receipt):
    # Builds use -buildvcs=false. An external, reviewed release receipt binds
    # the exact archive member to the source tag; the lock never hashes itself.
    owner = COMMANDS[name]
    item = receipt["artifacts"][graph["target"]][name]
    source = receipt["gateway"] if owner == "net-mcp" else lock["baseline"][owner]
    check(item["commit"] == source["commit"] and item["version"] == source["version"],
          name + ": wrong source tag")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    check(item["sha256"] == digest, name + ": binary not in reviewed receipt")


def verify_route(row, tool):
    """Check a direct tool or an effect-specific compact dispatcher."""
    name, route = row["operation"], row["tool"]
    meta = tool["_meta"]
    target = name
    if route in {"netops_operation_read", "netops_operation_run"}:
        check(row["effect"] != "deploy", name + ": executable change via dispatcher")
        target = "netops.operation.read" if row["effect"] == "read" else "netops.operation.run"
        check(route == target.replace(".", "_"), name + ": wrong dispatcher")
    check(meta["gatework.dev/allowed"] is True and meta["gatework.dev/operation"] == target,
          name + ": wrong grant or route")


def verify_projection(binary, expected, args=()):
    compare(expected, read_projection(binary, args), "live stdio resource")


def read_projection(binary, args=()):
    # Exercise the actual resource after MCP initialization, with an empty
    # private environment. No user's settings or device credentials are used.
    with tempfile.TemporaryDirectory() as tmp:
        config = lab_layout.init(tmp)
        (config / "environment.yml").write_text("inventory: devices.yml\n")
        (config / "devices.yml").write_text("devices: []\n")
        env = {"PATH": os.environ["PATH"], "HOME": tmp, "GATEWORK_HOME": str(lab_layout.root(tmp))}
        with subprocess.Popen([binary, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, cwd=tmp, env=env) as process:
            try:
                session = Session(process)
                uri = "gatework://capabilities/suite"
                result = session.rpc("resources/read", {"uri": uri})
                contents = result["contents"]
                check(len(contents) == 1 and contents[0]["uri"] == uri, "unexpected MCP resource")
                rows = load(contents[0]["text"])["operations"]
                actual = {}
                for row in rows:
                    name = row["operation"]
                    check(name not in actual and row["tool"] in session.catalog, name + ": missing or duplicate route")
                    verify_route(row, session.catalog[row["tool"]])
                    actual[name] = row["sha256"]
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise
            check(process.returncode == 0, "stdio shutdown failed")
            return actual


def verify(args):
    lock = load((ROOT / "suite.lock.json").read_text())
    mode = args.mode
    validate(lock, release=mode == "release")
    if mode == "release":
        check(args.receipt, "release requires a reviewed external artifact receipt")
        receipt = load(args.receipt.read_text())
        tag = receipt["gateway"]["version"]
        check(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "invalid gateway tag")
        head = run("git", "rev-parse", "HEAD").strip()
        check(head == receipt["gateway"]["commit"] == run("git", "rev-parse", f"refs/tags/{tag}^{{commit}}").strip()
              and not run("git", "status", "--porcelain").strip(), "gateway must be a clean tagged checkout")
    pins = load(args.pins.read_text()) if args.pins else {}
    if mode == "staged":
        check(set(pins) == {m["path"] for m in lock["baseline"].values()}, "missing staged pins")
        for name, module in lock["baseline"].items():
            pin = pins[module["path"]]
            revision = lock.get("candidate_bases", {}).get(name, module["commit"])
            check(pin["baseline"] == module["version"] and pin["head"] == revision, name + ": wrong base")
    module_pins(lock, "net-mcp", ROOT)
    if args.siblings:
        for name in sorted(REPOS - {"net-mcp"}):
            module_pins(lock, name, args.siblings / name)
    for key, filename in (("managed_sha256", "reviewed_access.json"), ("baseline_ai_sha256", "reviewed_baseline_ai.json")):
        managed = load((ROOT / "internal/server" / filename).read_text())
        digest = hashlib.sha256(json.dumps(managed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        check(digest == lock[key], filename + ": managed access declarations changed")
    if args.bin_dir:
        graphs = {}
        for name in sorted(COMMANDS):
            path = args.bin_dir.resolve() / name
            info = load(run("go", "version", "-m", "-json", path))
            graphs[name] = binary_graph(info, name, lock, mode, pins)
            if mode == "release":
                release_identity(name, path, graphs[name], lock, receipt)
            compare(dict.fromkeys(lock["binaries"][name]), dict.fromkeys(graphs[name]["dependencies"]), name)
        check(len({g["target"] for g in graphs.values()}) == 1, "mixed target platforms")
        if not args.cross:
            for name, view in VIEWS.items():
                doc = load(run(args.bin_dir.resolve() / name, "suite", "status", "--json"))
                compare(lock["contracts"][view], catalog(doc, view), view)
                status = doc["result"]
                main = lock["baseline"][COMMANDS[name]]["path"]
                check(status["main"] == main, name + ": wrong main module")
                check(set(status["modules"]) == set(graphs[name]["dependencies"]) | {main},
                      name + ": reported module list differs from binary")
                if mode == "release":
                    expected = receipt["gateway"] if name == "net-mcp" else lock["baseline"][COMMANDS[name]]
                    check(status["modules"][main] == expected["version"], name + ": wrong reported version")
            for profile, view in PROFILES.items():
                flags = () if profile == "default" else ("--catalog", profile)
                verify_projection(args.bin_dir.resolve() / "net-mcp", lock["contracts"][view], flags)
        print(json.dumps({"mode": mode, "target": graphs["netops"]["target"],
                          "binaries": len(graphs), "executed_views": [] if args.cross else sorted(set(VIEWS.values()) | set(PROFILES.values()))}))
    else:
        check(mode == "workspace" and not args.cross, "binary directory required")
        print("Release baseline and managed declarations match. No executable checked.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("workspace", "staged", "release"), default="workspace")
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--siblings", type=Path)
    parser.add_argument("--pins", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--cross", action="store_true", help="inspect foreign executable headers only")
    try:
        verify(parser.parse_args())
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"suite check failed: {error}")

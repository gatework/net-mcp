#!/usr/bin/env python3
"""Run explicit scoped refresh against disposable local fixtures only."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import runpy
import tempfile

import lab_layout
import replay_checks
import stdio_client
from verify_runtime import cli
from verify_suite import check

ROOT = Path(__file__).resolve().parents[1]


def settings(client, work, module, candidate):
    config = lab_layout.config(work) / (module + ".yml")
    before = config.read_bytes()
    path = lab_layout.lab(work) / "artifacts" / "settings-candidate.yml"
    for text, expected in ((candidate, "ok"), ("parallel: 2", "ok"), ("parallel: 0", "invalid")):
        path.write_text(text + "\n")
        reply = client.send("tools/call", {
            "name": module + "_settings_import_preview",
            "arguments": {"file": path.name, "replace": True},
        })
        result = reply["structuredContent"]
        check(result["status"] == expected and config.read_bytes() == before,
              f"{module}: settings preview {expected} or immutability")
        if expected == "invalid":
            check(any(row["code"] == "invalid_config" for row in result["issues"]),
                  f"{module}: invalid legacy parallel not rejected")


@contextmanager
def simulated_device(module, suite, work, source, fixture, env):
    if module in {"fabric", "swtele"}:
        switch = runpy.run_path(str(ROOT / "scripts/verify-swtele.py"))
        if module == "swtele":
            capture = switch["captures"](work, "after", ("127.0.0.1",), datetime.now(timezone.utc).isoformat())
            mode = "--nxos"
        else:
            capture = suite["artifact_dir"](work) / "captures"
            suite["add_routing_responses"](capture / "127.0.0.1")
            mode = "--nxos-wiring"
        with switch["switch"](work, fixture, capture / "127.0.0.1", env, mode=mode) as trace:
            yield env, lambda: switch["trace_commands"](trace)
        return
    simulator = (suite["controller"](fixture, work) if module == "wireless"
                 else suite["switch"](fixture, work, source))
    with simulator as (_, lab_env):
        yield lab_env, lambda: suite["commands"](work)


def exercise(binary, fixture, module, root, candidate):
    suite = runpy.run_path(str(ROOT / f"scripts/verify-{module}.py"))
    source = ROOT.parent / module
    work = root / module
    env = (suite["setup"](work, ("127.0.0.1",)) if module == "swtele"
           else suite["setup"](work, source, live=True))
    with stdio_client.service(binary / "net-mcp", work, env,
                              "sensitive_read,ip,mac,hostname,interface_description") as (url, token):
        reader = suite["MCP"](url.removesuffix("firemon") + module, token)
        check(module + "_refresh" not in reader.tools(), module + ": implicit collection grant")
        if candidate:
            settings(reader, work, module, candidate)
        print(module + ": read-only grant passed", flush=True)
    if module == "wireless":
        target, table, probe = "ac1", "clients", "display wlan client verbose"
    elif module == "fabric":
        target, table, probe = suite["LIVE_SWITCH"], "nve_vnis", "show nve vni"
    elif module == "swtele":
        target, table, probe = suite["DEVICES"][0], "arp", "show ip arp vrf all"
    else:
        target, table, probe = suite["HOST"], "nac", "display current-configuration"
    with simulated_device(module, suite, work, source, fixture, env) as (env, commands), \
            suite["server"](binary / "net-mcp", work, env, "collect,sensitive_read", module=module,
                            baseline_catalog="full" if module == "baseline" else None) as (url, token):
        client = suite["MCP"](url.removesuffix("firemon") + module, token)

        def jobs():
            return cli(binary / "netops", ["jobs", "list"], env, work)["result"]["jobs"]

        if module == "wireless":
            suite["verify_live_scope"](client, work)
        for args in ({}, {"select": ["id=" + target], "parallel": 9}, {"all": True}):
            reply = client.send("tools/call", {"name": module + "_refresh", "arguments": args})
            check(reply["isError"], module + ": out-of-scope request")
        if module + "_collect" in client.tools():
            reply = client.send("tools/call", {"name": module + "_collect",
                                               "arguments": {"select": ["id=" + target], "parallel": 9}})
            check(reply["isError"], module + ": excessive parallelism")
        check(not jobs() and not commands(), module + ": unapproved access")
        replay_checks.verify_replay(client, module, target, table, commands, probe, empty=True)
        records = jobs()
        check(len(records) == 1, module + ": expected a single admission")
        job = records[0]
        check(job["state"] == "finished" and job["module"] == module and job["peak"] == 1
              and job["commands"] > 0 and job["active"] == 0 and 1 <= job["parallel"] <= 8,
              module + ": missing or unbounded device admission")
        print(f"{module}: one admission, peak {job['peak']}, {job['commands']} commands", flush=True)


def verify_queue(binary, fixture, root):
    suite = runpy.run_path(str(ROOT / "scripts/verify-fabric.py"))
    work = root / "queue"
    source = ROOT.parent / "fabric"
    env = suite["setup"](work, source, live=True)
    with simulated_device("fabric", suite, work, source, fixture, env) as (env, commands):
        suite["managed_collection"](binary / "net-mcp", work, env, commands)
        jobs = cli(binary / "netops", ["jobs", "list"], env, work)["result"]["jobs"]
        check(len(jobs) == 1 and jobs[0]["peak"] == 1 and jobs[0]["commands"] > 0
              and jobs[0]["state"] == "finished", "managed queue did not use service admission")
        print("Fabric: verified managed bulk admission", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--ssh-fixture", type=Path, required=True)
    parser.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    parser.add_argument("--module", choices=["wireless", "swtele", "fabric", "baseline"])
    parser.add_argument("--bulk", action="store_true", help="also exercise the managed Fabric queue on loopback")
    args = parser.parse_args()
    if args.bulk and (args.transport != "http" or args.module not in {None, "fabric"}):
        parser.error("--bulk requires HTTP with Fabric")
    os.environ["GATEWORK_VERIFY_TRANSPORT"] = args.transport
    directory = args.bin_dir.resolve(strict=True)
    simulator = args.ssh_fixture.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="mcp-", dir="/tmp") as tmp:
        for module, candidate in (("swtele", None), ("fabric", "intent: intent.yaml"),
                                  ("baseline", "change: {max_devices: 2}"),
                                  ("wireless", "history_days: 7")):
            if not args.module or args.module == module:
                exercise(directory, simulator, module, Path(tmp), candidate)
        if args.bulk:
            verify_queue(directory, simulator, Path(tmp))


if __name__ == "__main__":
    main()

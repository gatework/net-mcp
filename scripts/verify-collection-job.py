#!/usr/bin/env python3
"""Run a managed observation over loopback and verify that resubmission is idempotent."""
import argparse
import os
from pathlib import Path
import runpy
import tempfile
import time

lab = runpy.run_path(str(Path(__file__).with_name("verify-baseline.py")))


def verify(binary, fixture, source, directory):
    lab["setup"](directory, source, live=True)
    with lab["switch"](fixture, directory, source) as (_, env), lab["server"](
            binary, directory, env, "collect", module="baseline", bulk=True) as (url, token):
        client = lab["MCP"](url.removesuffix("firemon") + "baseline", token)
        plan = client.call("baseline_collection_plan", {"all": True, "dimension": ["configuration"]})["result"]
        if plan["targets"] != 1 or lab["commands"](directory):
            raise RuntimeError("preview opened a session or targeted another device")
        args = {"job_id": plan["job_id"], "digest": plan["digest"]}
        client.call("baseline_collection_submit", args)
        for _ in range(100):
            state = client.call("baseline_collection_status", {"job_id": plan["job_id"]})["result"]
            if state["state"] != "running":
                break
            time.sleep(.1)
        if state["state"] != "completed" or len(state["collection_ids"]) != 1:
            raise RuntimeError(f"unexpected batch publication {state}")
        retry = client.call("baseline_collection_submit", args)["result"]
        current = client.call("baseline_current", {})["result"]
        if (retry != state or current["rows"][0]["collection_id"] != state["collection_ids"][0]
                or lab["commands"](directory).count("display current-configuration") != 1):
            raise RuntimeError("duplicate read or missing durable receipt")
        print("Managed HTTP job: silent preview, explicit submit, read-only replay and deduplication passed")


if __name__ == "__main__":
    os.environ["GATEWORK_VERIFY_TRANSPORT"] = "http"
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("net-mcp", "ssh-fixture", "baseline-source"):
        parser.add_argument("--" + option, type=Path, required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="gwj-", dir="/tmp") as work:
        verify(options.net_mcp.resolve(), options.ssh_fixture.resolve(), options.baseline_source.resolve(),
               Path(work) / "lab")

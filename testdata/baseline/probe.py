#!/usr/bin/env python3
"""Independent lab NTP monitor for the loopback fixture's actual state."""
import json
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parent
request = json.load(sys.stdin)
old = (root / "initial.txt").read_text()
new = old.replace(" ntp-service enable\n", " ntp-service enable\n ntp-service unicast-server 198.51.100.50\n", 1)
running = (root / "running.txt").read_text()
startup = (root / "startup.txt").read_text()
synchronized = (root / "clock.txt").read_text().splitlines() == [
    "Clock status: synchronized", "Reference clock ID: 198.51.100.50"]
phase = request["phase"]
scope = request["device"]["mgmt"] == "127.0.0.1" and re.fullmatch(r"[a-f0-9]{64}", request["plan"])
conditions = {
    "prepare_persistence": running == startup == old,
    "prepare": running == startup == old,
    "stage_owned": running == startup == old,
    "save_owned": running == new and startup == old,
    "persisted": running == startup == new,
    "verify": running == new and synchronized and request.get("verify") == "ntp_sync"
              and "198.51.100.50" in " ".join(request.get("targets", [])),
}
ok = bool(scope and conditions.get(phase, False))
with (root / "probe.log").open("a") as log:
    print(phase, ok, file=log)
print(json.dumps({"ok": ok}))

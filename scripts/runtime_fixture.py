"""Generate synthetic external captures through the public Go exporter."""
import base64
import json
import os
from pathlib import Path
import subprocess

import lab_layout

ROOT = Path(__file__).resolve().parents[1]


def sample(command, body, recorded_at, prompt="", failure=""):
    if isinstance(body, str):
        body = body.encode()
    row = dict(command=command, body=base64.b64encode(body).decode("ascii"),
               recorded_at=recorded_at, prompt=prompt)
    if failure:
        row["failure"] = failure
    return row


def export(directory, capture, rows, fixture=None):
    fixture = fixture or os.environ.get("GATEWORK_VERIFY_FIXTURE")
    command = [fixture] if fixture else ["go", "run", "./testdata/routefixture"]
    inventory = lab_layout.config(directory) / "devices.yml"
    subprocess.run([*command, "export", inventory.resolve(), capture.resolve()], cwd=ROOT, check=True,
                   input=json.dumps(rows), text=True, timeout=120)

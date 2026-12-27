"""Build a shared lab from published module fixtures. Run only for the real Codex comparison."""
import json
import runpy
import shutil
import subprocess
from pathlib import Path

import lab_layout

ROOT = Path(__file__).resolve().parents[1]


def enrich(root, scratch):
    scratch.mkdir()
    modules = ("baseline", "fabric", "wireless", "firemon", "swtele", "bam")
    packages = ["github.com/gatework/" + ("bam-cli" if name == "bam" else name) for name in modules]
    bins = scratch / "bin"
    bins.mkdir()
    subprocess.run(["go", "build", "-o", str(bins) + "/", *[p + "/cmd/" + n for p, n in zip(packages, modules)]],
                   check=True, cwd=ROOT)
    sources = subprocess.check_output(["go", "list", "-m", "-f", "{{.Dir}}", *packages], text=True, cwd=ROOT).splitlines()
    for name, source in zip(modules, sources):
        suite = runpy.run_path(str(ROOT / "scripts" / ("verify-" + name + ".py")))
        module = scratch / name
        config, binary = lab_layout.config(module), bins / name
        index = lab_layout.config(root) / "devices.yml"
        previous = index.read_text()
        if name == "bam":
            with suite["bam_api"](module) as (api, cert):
                suite["lab"](module, api.server_port, cert)
                env = isolated(root, module)
                env["BAM_BEARER_TOKEN"] = "fixture-token"
                for command in (["ip", suite["IP"]], ["dns", "zone", "list", "--view", "10"]):
                    doc = suite["native"](binary, env, *command)
                    if doc["status"] != "ok" or not doc["result"]:
                        raise RuntimeError("BAM fixture returned no data for " + command[0])
                if not api.calls or any(method != "GET" for method, _ in api.calls):
                    raise RuntimeError("unexpected BAM fixture requests")
            # BAM retains endpoint identity as part of its evidence namespace;
            # keep the loopback URL after closing the fixture listener.
        elif name == "swtele":
            hosts = ("127.0.0.1", "127.0.0.3")
            suite["setup"](module, hosts)
            for generation, at in (("before", "2026-01-15T11:45:00Z"), ("after", "2026-01-15T11:55:00Z")):
                capture = suite["captures"](module, generation, hosts, at)
                snapshot = cli(binary, isolated(root, module), "cache", "import", capture)["snapshot"]
                cli(binary, isolated(root, module), "ledger", "build", "--snapshot", snapshot)
        else:
            artifacts = lab_layout.lab(module) / "artifacts"
            if name == "firemon":
                suite["prepare"](module)
                source_path = artifacts / "backups"
            else:
                suite["setup"](module, Path(source))
                source_path = artifacts / ("after" if name == "baseline" else "captures")
            snap = cli(binary, isolated(root, module), "cache", "import", source_path)["snapshot"]
            if name == "fabric":
                suite["settings"](module, snap)
            else:
                with (config / (name + ".yml")).open("a") as f:
                    f.write("snapshot: " + snap + "\n")
        # Inventory selectors must see the same identities as the imported
        # captures. LAB-EDGE already belongs to the shared NetOps collection.
        with index.open("w") as f:
            f.write(previous)
            for row in (config / "devices.yml").read_text().splitlines()[1:]:
                if row.strip() and "id: LAB-EDGE," not in row:
                    f.write(row + "\n")
        for config_file in config.glob("*"):
            if config_file.is_file() and config_file.name not in {"devices.yml", "environment.yml"}:
                shutil.copyfile(config_file, lab_layout.config(root) / config_file.name)


def isolated(seed, module):
    # The disposable seed now owns both configuration and data. Use the
    # source inventory only while generating each module's scoped evidence.
    shutil.copytree(lab_layout.config(module), lab_layout.config(seed), dirs_exist_ok=True)
    return {"HOME": str(module), "PATH": "/usr/bin:/bin",
            "GATEWORK_HOME": str(lab_layout.root(seed)), "GATEWORK_ENVIRONMENT": "lab", "EXPECT_RECORD": "off"}


def cli(binary, env, *args):
    result = subprocess.run([binary, *args, "--environment", "lab", "--json"], cwd=env["HOME"], env=env,
                            check=False, text=True, capture_output=True, timeout=60)
    if result.returncode not in (0, 1, 3):
        raise RuntimeError(f"{binary.name} {args[0]} fixture, exit {result.returncode}: {result.stderr} {result.stdout[:350]}")
    data = json.loads(result.stdout)
    if data["status"] in ("invalid", "failed", "error") or not data["result"]:
        raise RuntimeError(f"{binary.name} {args[0]} fixture: {data.get('issues')}")
    return data["result"]

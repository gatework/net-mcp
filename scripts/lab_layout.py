"""One disposable Gatework installation per fixture lab and trust boundary."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def root(directory):
    return Path(directory) / "gatework"


def lab(directory):
    return root(directory) / "environments/lab"


def config(directory):
    return lab(directory) / "config"


def init(directory):
    home = root(directory)
    home.mkdir(mode=0o700, parents=True)
    (home / "gatework.yml").write_text("layout_version: 4\ndefault_environment: lab\n")
    (home / "gatework.yml").chmod(0o600)
    conf = config(directory)
    conf.mkdir(parents=True, mode=0o700)
    return conf


def personal(directory):
    target = Path(directory) / "personal"
    init(target)
    shutil.copytree(config(directory), config(target), dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("net-mcp", "net-mcp.yml"))
    return str(root(target))


def service_paths(env):
    area = Path(env["GATEWORK_HOME"]) / "environments" / env["GATEWORK_ENVIRONMENT"]
    policy = area / "config/net-mcp/policy.yml"
    policy.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    policy.touch(mode=0o600)
    return policy, area / "run/net-mcp/control.sock"


def cli_help(binary, *args):
    """Catalog walks must not inherit the developer's local configuration."""
    with tempfile.TemporaryDirectory(prefix="mcp-help-") as temp:
        conf = init(temp)
        (conf / "environment.yml").write_text("inventory: devices.yml\n")
        (conf / "devices.yml").write_text("devices: []\n")
        env = {"HOME": temp, "PATH": os.environ["PATH"], "GATEWORK_HOME": str(root(temp))}
        return subprocess.check_output([binary, *args, "--help"], env=env, text=True)


def stable_windows(result):
    """Age is relative to each process's clock. Keep TTL, source, timestamps and decisions."""
    for device in result["devices"]:
        for window in device.get("windows", []):
            if "age" in window:
                if not isinstance(window["age"], str) or not window["age"] or not window.get("expires_at"):
                    raise AssertionError("cache age has no bound expiry")
                del window["age"]
    return result

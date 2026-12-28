#!/usr/bin/env python3
"""Build the two release archives from a tagged Git tree, without publishing."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

import verify_suite

ROOT = Path(__file__).resolve().parents[1]
TARGETS = (("darwin", "arm64"), ("linux", "amd64"))
COMMANDS = ("net-mcp", "netdisco", "zabbix")


def archive(package, output, epoch):
    # A checkout's owner and timestamps must not change the release digest.
    def metadata(entry):
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = "root"
        entry.mtime = epoch
        entry.mode = 0o755 if entry.isdir() or entry.name in executables else 0o644
        return entry

    executables = {package.name + "/" + name for name in COMMANDS}
    with output.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch, compresslevel=6) as stream:
        with tarfile.open(fileobj=stream, mode="w|") as tar:
            tar.add(package, arcname=package.name, filter=metadata)
    digest = hashlib.sha256()
    with output.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def build(version, work, go):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()

    commit = git("rev-parse", "--verify", "refs/tags/" + version + "^{commit}")
    epoch = int(git("show", "-s", "--format=%ct", commit))
    source = work / "source"
    source.mkdir()
    subprocess.run(["git", "archive", "--format=tar", "-o", work / "src.tar", commit], cwd=ROOT, check=True)
    subprocess.run(["tar", "-xf", work / "src.tar", "-C", source], check=True)
    # Certify the lock in the tagged source, never the caller's working copy.
    try:
        lock = verify_suite.load((source / "suite.lock.json").read_text())
        verify_suite.validate(lock, release=True)
    except (KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f"cannot package {version}: {error}") from error
    env = dict(os.environ, GOWORK="off", CGO_ENABLED="0", GOFLAGS="")
    compiler = subprocess.check_output([go, "env", "GOVERSION"], cwd=source, env=env, text=True).strip()
    if not re.fullmatch(r"go1\.27\.\d+", compiler):
        raise SystemExit(f"Go 1.27.x required, found {compiler}")
    dist = work / "dist"
    dist.mkdir()
    checksums = []
    for system, arch in TARGETS:
        folder = work / f"net-mcp_{version}_{system}_{arch}"
        folder.mkdir()
        subprocess.run([go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-ldflags", f"-s -w -X github.com/gatework/netops/v2/cli.releaseVersion={version}",
                        "-o", str(folder) + os.sep, *("./cmd/" + name for name in COMMANDS)],
                       cwd=source, env=dict(env, GOOS=system, GOARCH=arch), check=True)
        for name in ("README.md", "CHANGELOG.md", "suite.lock.json"):
            shutil.copyfile(source / name, folder / name)
        shutil.copytree(source / "docs", folder / "docs")
        (folder / "SOURCE_COMMIT").write_text(commit + "\n")
        output = dist / (folder.name + ".tar.gz")
        checksums.append(f"{archive(folder, output, epoch)}  {output.name}\n")
    (dist / "SHA256SUMS").write_text("".join(checksums))
    return dist


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--go", default="go")
    args = parser.parse_args()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", args.version):
        parser.error("expected a release tag such as v0.10.0")
    target = ROOT / "bin" / "releases" / args.version
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        parser.error(f"release directory already exists: {target}")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        build(args.version, Path(tmp), args.go).rename(target)
    print(target)


if __name__ == "__main__":
    main()

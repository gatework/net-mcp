"""Offline drift and platform tests for the shared release gate."""
import copy
import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import verify_suite as gate


class FabricTransportChecks(unittest.TestCase):
    def test_rollback_fixture_identity_and_failure(self):
        fixture = runpy.run_path(str(Path(__file__).with_name("verify-fabric.py")))
        for env in ({}, {"USER": "unrelated-account"}):
            with patch.dict(os.environ, env, clear=True):
                self.assertEqual(fixture["env_for"](Path("lab"))["USER"], "fixture-cli")
        client = Mock()
        client.send.return_value = {"isError": True, "structuredContent": {
            "status": "failed", "issues": [{"code": "operation_failed"}], "result": None}}
        with self.assertRaisesRegex(RuntimeError, "change_rollback_plan.*operation_failed"):
            fixture["json_result"](client, "change_rollback_plan", {})

    def test_bulk_requires_managed_transport(self):
        compare = runpy.run_path(str(Path(__file__).with_name("verify-routes.py")))["compare"]
        bulk = {"fabric_collection_" + action for action in ("plan", "submit", "cancel", "status")}
        query = "fabric_collection_quality"
        catalogs = {"http": bulk | {query}, "stdio": {query}}
        observed = {t: {name: [{"schema": "gatework.operation.v2", "operation": name.replace("_", "."),
                                "result_version": 1, "status": "ok"}] for name in names}
                    for t, names in catalogs.items()}
        report = compare("fabric", catalogs, observed)
        self.assertEqual({r["tool"] for r in report["routes"] if r["http"] and not r["stdio"]}, bulk)
        for name in bulk:
            with self.assertRaises(RuntimeError):
                compare("fabric", dict(catalogs, stdio={query, name}), observed)
            with self.assertRaises(RuntimeError):
                compare("fabric", dict(catalogs, http=catalogs["http"] - {name}), observed)
            missing = copy.deepcopy(observed)
            del missing["http"][name]
            with self.assertRaises(RuntimeError):
                compare("fabric", catalogs, missing)
        observed["stdio"][query][0]["result_version"] = 2
        with self.assertRaises(RuntimeError):
            compare("fabric", catalogs, observed)


class SuiteChecks(unittest.TestCase):
    def setUp(self):
        self.lock = gate.load((gate.ROOT / "suite.lock.json").read_text())
        self.name = "tftp-archive"
        netops = self.lock["baseline"]["netops"]
        main = self.lock["baseline"]["netops-cli"]["path"]
        self.info = {
            "GoVersion": "go1.27.3", "Path": main + "/cmd/" + self.name, "Main": {"Path": main},
            "Settings": [{"Key": "GOOS", "Value": "darwin"}, {"Key": "GOARCH", "Value": "arm64"}],
            "Deps": [{"Path": netops["path"], "Version": netops["version"], "Sum": netops["sum"]}],
        }

    def test_required_modules(self):
        gate.validate(self.lock)
        for name in gate.REPOS:
            lock = copy.deepcopy(self.lock)
            del lock["baseline"][name]
            with self.assertRaises(ValueError):
                gate.validate(lock)
        with self.assertRaises(ValueError):
            gate.load('{"go":"1.27.0","go":"1.26.0"}')

    def test_catalog_lock(self):
        for name in set(gate.PROFILES.values()):
            lock = copy.deepcopy(self.lock)
            del lock["contracts"][name]
            with self.assertRaisesRegex(ValueError, "incomplete projection"):
                gate.validate(lock)
        lock = copy.deepcopy(self.lock)
        lock["contracts"]["stdio-baseline-ai"]["wireless.current"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "non-Baseline"):
            gate.validate(lock)

    def test_release_lock(self):
        lock = dict(self.lock, state="candidate")
        gate.validate(lock)
        with self.assertRaisesRegex(ValueError, "candidate lock"):
            gate.validate(lock, release=True)
        lock["state"] = "release"
        lock.pop("candidate_bases", None)
        lock.pop("published_access", None)
        gate.validate(lock, release=True)
        lock["published_access"] = {"swtele.impact": {"module": "swtele", "sha256": "a" * 64,
                                                       "version": lock["baseline"]["swtele"]["version"]}}
        with self.assertRaisesRegex(ValueError, "invalid published access pin"):
            gate.validate(lock, release=True)
        lock["state"] = "candidate"
        gate.validate(lock)
        lock["published_access"]["swtele.impact"]["version"] = "wrong"
        with self.assertRaisesRegex(ValueError, "invalid published access pin"):
            gate.validate(lock)

    def test_unreviewed_binary(self):
        graph = gate.binary_graph(self.info, self.name, self.lock, "release", {})
        self.assertEqual(graph["target"], "darwin/arm64")
        for field, value in (("Path", gate.PREFIX + "netops"), ("Path", gate.PREFIX + "other"),
                             ("Version", "v2.1.0"), ("Sum", "h1:fake"), ("Replace", {"Path": "../lib"})):
            info = copy.deepcopy(self.info)
            info["Deps"][0][field] = value
            with self.assertRaises(ValueError):
                gate.binary_graph(info, self.name, self.lock, "release", {})
        for field, value in (("GoVersion", "go1.26.9"), ("Deps", []), ("Path", "wrong")):
            with self.assertRaises(ValueError):
                gate.binary_graph(dict(self.info, **{field: value}), self.name, self.lock, "release", {})
        self.info["Settings"][1]["Value"] = "amd64"
        with self.assertRaises(ValueError):
            gate.binary_graph(self.info, self.name, self.lock, "release", {})

    def test_unverified_main(self):
        source = self.lock["baseline"]["netops-cli"]
        item = dict(source, sha256="0" * 64)
        target = "linux/amd64"
        receipt = {"artifacts": {target: {self.name: item}}}
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / self.name
            binary.write_bytes(b"unexpected artifact")
            with self.assertRaisesRegex(ValueError, "receipt"):
                gate.release_identity(self.name, binary, {"target": target}, self.lock, receipt)

    def test_scoped_dispatch(self):
        read = {"operation": "fabric.current", "effect": "read", "tool": "netops_operation_read"}
        tool = {"_meta": {"gatework.dev/allowed": True, "gatework.dev/operation": "netops.operation.read"}}
        gate.verify_route(read, tool)
        for row in (dict(read, effect="collect"), dict(read, effect="deploy"), dict(read, tool="other")):
            with self.assertRaises(ValueError):
                gate.verify_route(row, tool)
        tool["_meta"]["gatework.dev/allowed"] = False
        with self.assertRaises(ValueError):
            gate.verify_route(read, tool)
        self.lock["state"] = "release"
        self.lock["candidate_bases"] = {"net-mcp": "a" * 40}
        with self.assertRaises(ValueError):
            gate.validate(self.lock)

    def test_contract_drift(self):
        for other in ({}, {"op": "2"}, {"op": "1", "new": "1"}):
            with self.assertRaises(ValueError):
                gate.compare({"op": "1"}, other, "cli")
        with self.assertRaises(ValueError):
            gate.catalog(json.loads('{"schema":"gatework.operation.v1"}'), "cli")


if __name__ == "__main__":
    unittest.main()

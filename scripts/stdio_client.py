"""Line-delimited MCP client used by the same native fixture cases as HTTP."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

_sessions = {}


class Trace:
    """Keep each client's contract local. Never write a server session ID or token."""
    def __init__(self, transport, profile):
        self.scope = dict(session=secrets.token_hex(12), transport=transport, profile=profile)
        self.listed = set()

    def record(self, method, params, result, started):
        filename = os.environ.get("GATEWORK_VERIFY_TRACE")
        if not filename:
            return
        if method == "tools/list":
            entries = [{"tool": row["name"], "schema": row["outputSchema"], "input_schema": row["inputSchema"]}
                       for row in result["tools"]]
            self.listed.update(row["tool"] for row in entries)
        elif method == "tools/call":
            entries = [{"tool": params["name"], "arguments": params["arguments"], "document": result["structuredContent"],
                        "ms": round((time.monotonic() - started)*1000)}]
        else:
            return
        with open(filename, "a", encoding="utf-8") as out:
            for entry in entries:
                out.write(json.dumps({**self.scope, **entry}, separators=(",", ":")) + "\n")


class Session:
    def __init__(self, process, confirm=None):
        self.confirm = confirm
        capabilities = {} if confirm is None else {"elicitation": {"form": {}}}
        self.process, self.sequence = process, 0
        self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": capabilities,
                                "clientInfo": {"name": "route-acceptance", "version": "1"}})
        self.rpc("notifications/initialized", {}, notify=True)
        self.catalog = self.listed("tools")
        self.prompts = self.listed("prompts")

    def rpc(self, method, params, notify=False):
        self.sequence += 1
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            message["id"] = self.sequence
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        if notify:
            return
        while True:
            if not select.select([self.process.stdout], [], [], 120)[0]:
                raise TimeoutError(method)
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError("stdio service closed before " + method)
            reply = json.loads(line)
            if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
                raise RuntimeError("non-MCP message on stdio stdout")
            if "id" not in reply and isinstance(reply.get("method"), str) and reply["method"].startswith("notifications/"):
                continue
            if reply.get("method") == "elicitation/create" and self.confirm is not None:
                form = reply["params"]
                if form.get("mode") != "form" or form["requestedSchema"]["required"] != ["confirm"]:
                    raise RuntimeError("unexpected confirmation form")
                accepted = self.confirm(form["message"]) is True
                result = {"action": "accept", "content": {"confirm": True}} if accepted else {"action": "decline"}
                self.process.stdin.write(json.dumps(dict(jsonrpc="2.0", id=reply["id"], result=result)) + "\n")
                self.process.stdin.flush()
                continue
            if reply.get("id") != self.sequence or "result" not in reply:
                raise RuntimeError(f"{method}: {reply.get('error', 'invalid MCP response')}")
            return reply["result"]

    def listed(self, kind):
        rows, params = {}, {}
        while True:
            page = self.rpc(kind + "/list", params)
            for row in page[kind]:
                if row["name"] in rows:
                    raise RuntimeError("duplicate " + row["name"])
                rows[row["name"]] = row
            if not page.get("nextCursor"):
                return rows
            params = {"cursor": page["nextCursor"]}


@contextlib.contextmanager
def service(binary, directory, env, grants):
    identity = secrets.token_hex(8)
    with tempfile.TemporaryFile() as log, subprocess.Popen(
        [binary, "--catalog", "full", "--allow", grants], cwd=directory, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=log, text=True,
    ) as proc:
        try:
            _sessions[identity] = Session(proc)
            _sessions[identity].profile = "full/" + (",".join(sorted(grants.split(","))) or "viewer")
            yield "stdio://" + identity + "/mcp/firemon", ""
        finally:
            _sessions.pop(identity, None)
            proc.stdin.close()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


class Domain:
    def __init__(self, url):
        address = urlsplit(url)
        self.session = _sessions[address.netloc]
        self.prefix = Path(address.path).name + "_"
        self.trace = Trace("stdio", self.session.profile)

    def send(self, method, params):
        started = time.monotonic()
        if method in ("tools/list", "prompts/list"):
            kind = method.split("/")[0]
            rows = self.session.catalog if kind == "tools" else self.session.prompts
            # The aggregate stdio service advertises all modules. Select the
            # requested namespace on this client before comparing it to its CLI.
            result = {kind: [row for name, row in rows.items() if name.startswith(self.prefix)]}
        else:
            if method == "tools/call":
                if os.environ.get("GATEWORK_VERIFY_TRACE") and params["name"] not in self.trace.listed:
                    self.send("tools/list", {})
                row = self.session.catalog[params["name"]]
                args = dict(params["arguments"])
                if "environment" in row["inputSchema"]["properties"]:
                    args.setdefault("environment", "lab")
                params = {**params, "arguments": args}
            result = self.session.rpc(method, params)
        self.trace.record(method, params, result, started)
        return result


def cli_environment(argv):
    """Compare the equivalent Cobra spellings of the environment flag."""
    result = []
    for arg in argv:
        if arg.startswith("--environment="):
            result.extend(["--environment", arg.split("=", 1)[1]])
        else:
            result.append(arg)
    return result


def local_import(module: str, env: dict, source: Path, *, cli=None) -> dict:
    """Seed an isolated fixture through the operator CLI. No MCP write grant."""
    if module not in ("fabric", "baseline", "swtele", "wireless"):
        raise ValueError("unknown device fixture")
    if not env.get("GATEWORK_HOME"):
        raise ValueError("the fixture must set a private Gatework directory")
    if cli is None:
        with tempfile.TemporaryDirectory(prefix="local-import-") as temp:
            binary = Path(temp) / module
            subprocess.run(["go", "build", "-o", binary, f"github.com/gatework/{module}/cmd/{module}"],
                           cwd=Path(__file__).resolve().parents[1], check=True)
            return local_import(module, env, source, cli=binary)
    process = subprocess.run([cli, "cache", "import", str(source), "--environment",
                              env.get("GATEWORK_ENVIRONMENT") or "lab", "--json"],
                             env=env, capture_output=True, text=True, timeout=90)
    doc = json.loads(process.stdout)
    if (process.returncode not in (0, 1, 3) or doc.get("schema") != "gatework.operation.v2" or
            doc.get("operation") != module + ".cache.import" or doc.get("status") not in ("ok", "partial", "findings")):
        raise RuntimeError(f"{module} cache import failed: {process.returncode} {doc.get('status')}")
    return doc

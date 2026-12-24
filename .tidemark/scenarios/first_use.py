"""What a new user and their agent do first: add a target, try to run on it, start the MCP server."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

CONN = Path.home() / "app/.venv/bin/conn"
if not CONN.exists():
    CONN = Path("conn")  # outside Tidemark: whatever is on PATH

# Its own config and state, whatever ran before it.
os.environ["CONNING_HOME"] = tempfile.mkdtemp()
os.environ["CONNING_STATE"] = tempfile.mkdtemp()


def conn(*args: str) -> str:
    done = subprocess.run([CONN, *args], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    print(f"$ conn {' '.join(args)}\n{done.stdout}{done.stderr}exit {done.returncode}")
    return done.stdout + done.stderr


conn("doctor")
conn("targets", "add", "lab", "--host", "192.0.2.10", "--user", "tester", "--auth", "ssh-agent", "--os", "linux")
assert "lab" in conn("targets")
assert "pending" in conn("run", "lab", "uname"), "an agent-added target must wait for a human"

requests = [
    {
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "tidemark-scenario", "version": "1"},
        },
    },
    {"method": "notifications/initialized"},
    {"id": 2, "method": "tools/list"},
    {"id": 3, "method": "tools/call", "params": {"name": "targets", "arguments": {}}},
]
with subprocess.Popen([CONN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as server:
    answers = {}
    for request in requests:
        server.stdin.write(json.dumps({"jsonrpc": "2.0", **request}) + "\n")
        server.stdin.flush()
        while "id" in request and request["id"] not in answers:
            answer = json.loads(server.stdout.readline())
            answers[answer.get("id")] = answer
    server.stdin.close()
tools = {tool["name"] for tool in answers[2]["result"]["tools"]}
assert tools == {"targets", "run", "read", "transfer"}, tools
assert "lab" in json.dumps(answers[3])
print("MCP server: 4 tools, targets answered")

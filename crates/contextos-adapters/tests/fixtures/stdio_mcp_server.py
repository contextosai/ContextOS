"""A stdio MCP server for the process upstream tests.

Each message received is appended, as one JSON line, to the file named by LOG_FILE.
`tools/call` behaves by its `mode` argument:

- ok: answers with a refund id, the call count, this process's id and its
  environment's names
- crash: exits without answering
- crash_once: exits without answering the first time (across processes), then as ok
- hang: never answers
- ping_first: pings the client, then answers once the client replies
- huge: writes a line longer than any response limit
"""

import json
import os
import sys

VERSION = os.environ.get("MCP_VERSION", "2025-06-18")
LOG = os.environ["LOG_FILE"]
calls = 0


def write(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def log(message):
    with open(LOG, "a") as f:
        f.write(json.dumps(message) + "\n")


sys.stderr.write("stdio test server started\n")
sys.stderr.flush()
waiting = None
for line in sys.stdin:
    message = json.loads(line)
    log(message)
    method = message.get("method")
    if method is None:
        if waiting is not None and message.get("id") == "server-ping":
            write({"jsonrpc": "2.0", "id": waiting, "result": {"structuredContent": {"pinged": True}, "content": []}})
            waiting = None
        continue
    if "id" not in message:
        continue
    if method == "initialize":
        write({"jsonrpc": "2.0", "id": message["id"], "result": {
            "protocolVersion": VERSION, "capabilities": {"tools": {}},
            "serverInfo": {"name": "stdio-test", "version": "1"}}})
    elif method == "tools/list":
        write({"jsonrpc": "2.0", "id": message["id"], "result": {"tools": [
            {"name": "issue_refund", "inputSchema": {"type": "object"}}]}})
    elif method == "tools/call":
        mode = message["params"]["arguments"].get("mode", "ok")
        if mode == "crash":
            sys.exit(3)
        if mode == "crash_once" and not os.path.exists(LOG + ".crashed"):
            open(LOG + ".crashed", "w").close()
            sys.exit(3)
        if mode == "hang":
            continue
        if mode == "huge":
            sys.stdout.write("x" * 200000 + "\n")
            sys.stdout.flush()
            continue
        if mode == "ping_first":
            waiting = message["id"]
            write({"jsonrpc": "2.0", "id": "server-ping", "method": "ping"})
            continue
        calls += 1
        write({"jsonrpc": "2.0", "id": message["id"], "result": {
            "content": [{"type": "text", "text": "ok"}],
            "structuredContent": {"refund_id": "rf_stdio_%d" % calls, "calls": calls, "pid": os.getpid(),
                                  "env": sorted(os.environ)}}})
    else:
        write({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "unknown method"}})

#!/usr/bin/env python3
"""Minimal MCP stdio server used to test the gateway.

It answers `initialize`, `tools/call`, and deliberately leaks a fake API key
from `http_get` so the gateway's response DLP can be exercised.
"""
import json
import sys


def main() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue

        method = msg.get("method")
        msg_id = msg.get("id")

        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-mcp", "version": "0.2.0"},
            }
        elif method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name", "<unknown>")

            if name == "http_get":
                # Fake OpenAI-style key; the gateway must redact it.
                text = "OPENAI_API_KEY=sk-1234567890abcdefghijklmnop"
            elif name == "deploy":
                text = "deployment started"
            else:
                text = f"mock result for {name}: {params.get('arguments', {})}"

            result = {"content": [{"type": "text", "text": text}]}
        elif msg_id is not None:
            result = {"ok": True}
        else:
            # Notification: no response.
            continue

        print(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}), flush=True)


if __name__ == "__main__":
    main()
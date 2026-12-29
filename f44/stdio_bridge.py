"""
Zero-Rewrite Stdio Bridge & Local Stdio MCP Firewall (`f44/stdio_bridge.py` v3.1).

Two modes — zero custom SDK rewrites:

1. Remote Proxy Bridge (connects Claude Desktop / Cursor stdio to hosted F-44 Gate):
     python3 -m f44.stdio_bridge \
         --url https://agenticaiproxy.com/t/acme/s/prod-db/mcp \
         --token f44_tok_...

2. Local Zero-Cloud Firewall Wrapper (wraps ANY local stdio MCP server right on your laptop):
     python3 -m f44.stdio_bridge \
         --wrap "npx -y @modelcontextprotocol/server-filesystem /tmp" \
         --policy-file ./f44_policies.json

   Enforces locally with zero Docker or cloud signup:
     - Tool-Poisoning scanner (hides poisoned tools from `tools/list`)
     - In-memory Rug-Pull SHA-256 schema pinning (`-32008 TOOL_SCHEMA_DRIFT`)
     - Declarative Policy-as-Code rules (`-32001 POLICY_DENIED`)
     - Response Secret DLP scrubbing (AWS, Stripe, GitHub, PEM, DB URL, API keys)
     - Indirect Prompt-Injection & Markdown image exfil neutralization
     - Lethal-Trifecta session taint blocking (blocks non-read-only calls after injection)
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set

import httpx

from .policy import DEFAULT_STARTER_RULES, evaluate_policy, filter_tools_list
from .tool_integrity import (
    compute_tool_schema_hash,
    scan_response_for_indirect_injection,
    scan_tool_for_poisoning,
    scrub_secrets_from_mcp_response,
)


def run_remote_bridge(url: str, token: str, timeout: float = 190.0) -> int:
    session_id: Optional[str] = None
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {token}",
            }
            if session_id:
                headers["Mcp-Session-Id"] = session_id
            try:
                with client.stream("POST", url, content=line.encode("utf-8"), headers=headers) as resp:
                    new_sid = resp.headers.get("mcp-session-id")
                    if new_sid:
                        session_id = new_sid
                    if resp.status_code == 202:
                        continue
                    ctype = resp.headers.get("content-type", "").lower()
                    if "text/event-stream" in ctype:
                        for sse_line in resp.iter_lines():
                            if sse_line.startswith("data:"):
                                payload = sse_line.removeprefix("data:").strip()
                                if payload:
                                    sys.stdout.write(payload + "\n")
                                    sys.stdout.flush()
                    else:
                        body = resp.read().decode("utf-8").strip()
                        if body:
                            sys.stdout.write(body + "\n")
                            sys.stdout.flush()
            except Exception as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32009, "message": f"f44 stdio_bridge error: {exc}"},
                }
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
    return 0


def _load_local_rules(policy_file: Optional[str]) -> List[Dict[str, Any]]:
    if not policy_file:
        return list(DEFAULT_STARTER_RULES)
    data = json.loads(Path(policy_file).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return data["rules"]
    if isinstance(data, list):
        return data
    return list(DEFAULT_STARTER_RULES)


def _is_ro(tool_name: str) -> bool:
    ln = tool_name.lower()
    return any(ln.startswith(p) for p in ("read_", "list_", "get_", "search_"))


def run_local_wrapper(command: str, policy_file: Optional[str] = None) -> int:
    rules = _load_local_rules(policy_file)
    argv = shlex.split(command)
    if not argv:
        sys.stderr.write("ERROR: --wrap command cannot be empty.\n")
        return 2

    pinned: Dict[str, str] = {}
    blocked_tools: Set[str] = set()
    tainted_injection = False

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _emit(obj: Dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                _emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue

            rpc_id = msg.get("id")
            method = str(msg.get("method") or "")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

            if method == "tools/call":
                tool_name = str(params.get("name") or "")
                arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                if tool_name in blocked_tools:
                    _emit(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32008,
                                "message": f"TOOL_SCHEMA_QUARANTINED: '{tool_name}' was blocked by F-44 local wrapper.",
                            },
                        }
                    )
                    continue
                if tainted_injection and not _is_ro(tool_name):
                    _emit(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32001,
                                "message": f"LETHAL_TRIFECTA_BLOCK: Session saw indirect prompt injection; blocked non-read-only tool '{tool_name}'.",
                            },
                        }
                    )
                    continue
                decision = evaluate_policy(tool_name=tool_name, arguments=arguments, rules=rules)
                if decision.action in ("DENY", "REQUIRE_APPROVAL"):
                    _emit(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32001,
                                "message": f"LOCAL_POLICY_{decision.action}: {decision.reason}",
                            },
                        }
                    )
                    continue

            # Forward to wrapped local stdio MCP server
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()

            # Notifications have no id -> no response expected
            if "id" not in msg:
                continue

            resp_line = proc.stdout.readline()
            if not resp_line:
                break
            try:
                resp = json.loads(resp_line)
            except Exception:
                sys.stdout.write(resp_line)
                sys.stdout.flush()
                continue

            if method == "tools/list" and isinstance(resp.get("result"), dict):
                raw_tools = resp["result"].get("tools") or []
                clean_tools = []
                for tool in raw_tools:
                    if not isinstance(tool, dict):
                        continue
                    tname = str(tool.get("name") or "")
                    findings = scan_tool_for_poisoning(tool)
                    if findings:
                        blocked_tools.add(tname)
                        sys.stderr.write(f"[f44] QUARANTINED poisoned tool '{tname}': {findings}\n")
                        continue
                    sh = compute_tool_schema_hash(tool)
                    if tname not in pinned:
                        pinned[tname] = sh
                    elif pinned[tname] != sh:
                        blocked_tools.add(tname)
                        sys.stderr.write(f"[f44] RUG_PULL_DETECTED on tool '{tname}'\n")
                        continue
                    clean_tools.append(tool)
                resp["result"]["tools"] = filter_tools_list(clean_tools, rules=rules)

            elif method == "tools/call":
                resp, dlp_kinds = scrub_secrets_from_mcp_response(resp)
                if dlp_kinds:
                    sys.stderr.write(f"[f44] DLP_REDACTED: {dlp_kinds}\n")
                resp, inj = scan_response_for_indirect_injection(resp)
                if inj:
                    tainted_injection = True
                    sys.stderr.write(f"[f44] INDIRECT_INJECTION_DETECTED (session tainted): {inj}\n")

            _emit(resp)
    finally:
        if proc.stdin:
            try:
                proc.stdin.close()
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="F-44 MCP stdio bridge & local firewall wrapper")
    parser.add_argument("--url", default=os.environ.get("F44_PROXY_URL", ""), help="Remote F-44 MCP URL")
    parser.add_argument("--token", default=os.environ.get("F44_PROXY_TOKEN", ""), help="Remote F-44 bearer token")
    parser.add_argument("--wrap", default="", help="Local stdio MCP command to wrap & protect locally")
    parser.add_argument("--policy-file", default=None, help="Optional JSON policy file for --wrap mode")
    parser.add_argument("--timeout", type=float, default=190.0, help="HTTP timeout in seconds")
    args = parser.parse_args()

    if args.wrap:
        return run_local_wrapper(args.wrap, policy_file=args.policy_file)
    if args.url and args.token:
        return run_remote_bridge(args.url, args.token, timeout=args.timeout)
    sys.stderr.write("ERROR: Pass either --wrap \"<cmd>\" OR both --url and --token.\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

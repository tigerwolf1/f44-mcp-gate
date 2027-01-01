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
import threading
from typing import Any, Dict, List, Optional, Set

import httpx

from .policy import (
    DEFAULT_STARTER_RULES,
    evaluate_policy,
    filter_tools_list,
    validate_arg_conditions,
    validate_tool_pattern,
)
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
                        if resp.status_code >= 400 and '"jsonrpc"' not in body:
                            _bridge_error(line, f"HTTP {resp.status_code} from F-44: {body[:300]}")
                        elif body:
                            sys.stdout.write(body + "\n")
                            sys.stdout.flush()
            except Exception as exc:
                _bridge_error(line, f"f44 stdio_bridge error: {exc}")
    return 0


def _bridge_error(request_line: str, message: str) -> None:
    """Answers with the caller's own request id; a client keeps waiting if the id is null."""
    try:
        msg = json.loads(request_line)
    except ValueError:
        msg = {}
    if isinstance(msg, dict) and "method" in msg and "id" not in msg:
        sys.stderr.write(f"[f44] {message}\n")  # a notification gets no reply
        return
    rpc_id = msg.get("id") if isinstance(msg, dict) else None
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32009, "message": message}}) + "\n")
    sys.stdout.flush()


def _load_local_rules(policy_file: Optional[str]) -> List[Dict[str, Any]]:
    if not policy_file:
        return list(DEFAULT_STARTER_RULES)
    data = json.loads(Path(policy_file).read_text(encoding="utf-8"))
    rules = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(rules, list):
        raise SystemExit(f"ERROR: {policy_file} has no 'rules' list.")
    for n, rule in enumerate(rules, start=1):
        try:
            validate_tool_pattern(str(rule.get("tool_pattern", "*")))
            validate_arg_conditions(rule.get("arg_conditions") or [])
        except ValueError as exc:
            raise SystemExit(f"ERROR: {policy_file} rule {n}: {exc}") from exc
    return rules


def _is_ro(tool_name: str) -> bool:
    ln = tool_name.lower()
    return any(ln.startswith(p) for p in ("read_", "list_", "get_", "search_"))


class LocalFirewall:
    """
    The checks behind `--wrap`, independent of process handling.

    Server messages are checked by what they contain, not by which request was sent last: servers may
    log, send requests of their own, or answer out of order.
    """

    def __init__(self, rules: List[Dict[str, Any]]) -> None:
        self.rules = rules
        self.pinned: Dict[str, str] = {}
        self.blocked_tools: Set[str] = set()
        self.tainted = False

    def check_client_message(self, msg: Any) -> Optional[Dict[str, Any]]:
        """Returns an error reply if the message must not reach the server, else None."""
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batches are not supported in --wrap mode."}}
        if msg.get("method") != "tools/call":
            return None
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        code, text = 0, ""
        if tool_name in self.blocked_tools:
            code, text = -32008, f"TOOL_SCHEMA_QUARANTINED: '{tool_name}' was blocked by F-44 local wrapper."
        elif self.tainted and not _is_ro(tool_name):
            code, text = -32001, f"LETHAL_TRIFECTA_BLOCK: Session saw indirect prompt injection; blocked non-read-only tool '{tool_name}'."
        else:
            decision = evaluate_policy(tool_name=tool_name, arguments=arguments, rules=self.rules)
            if decision.action in ("DENY", "REQUIRE_APPROVAL"):
                code, text = -32001, f"LOCAL_POLICY_{decision.action}: {decision.reason}"
        if not code:
            return None
        return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": code, "message": text}}

    def clean_server_message(self, msg: Any) -> Any:
        result = msg.get("result") if isinstance(msg, dict) else None
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            clean_tools = []
            for tool in result["tools"]:
                if not isinstance(tool, dict):
                    continue
                tname = str(tool.get("name") or "")
                findings = scan_tool_for_poisoning(tool)
                if findings:
                    self.blocked_tools.add(tname)
                    sys.stderr.write(f"[f44] QUARANTINED poisoned tool '{tname}': {findings}\n")
                    continue
                fingerprint = compute_tool_schema_hash(tool)
                if self.pinned.setdefault(tname, fingerprint) != fingerprint:
                    self.blocked_tools.add(tname)
                    sys.stderr.write(f"[f44] RUG_PULL_DETECTED on tool '{tname}'\n")
                if tname not in self.blocked_tools:
                    clean_tools.append(tool)
            msg = {**msg, "result": {**result, "tools": filter_tools_list(clean_tools, rules=self.rules)}}
            return scrub_secrets_from_mcp_response(msg)[0]
        msg, dlp_kinds = scrub_secrets_from_mcp_response(msg)
        if dlp_kinds:
            sys.stderr.write(f"[f44] DLP_REDACTED: {dlp_kinds}\n")
        if isinstance(result, dict) and "protocolVersion" in result:
            return msg
        msg, inj = scan_response_for_indirect_injection(msg)
        if inj:
            self.tainted = True
            sys.stderr.write(f"[f44] INDIRECT_INJECTION_DETECTED (session tainted): {inj}\n")
        return msg


def run_local_wrapper(command: str, policy_file: Optional[str] = None) -> int:
    firewall = LocalFirewall(_load_local_rules(policy_file))
    argv = shlex.split(command)
    if not argv:
        sys.stderr.write("ERROR: --wrap command cannot be empty.\n")
        return 2

    proc = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr, text=True, encoding="utf-8", bufsize=1
    )
    assert proc.stdin is not None and proc.stdout is not None
    server_out = proc.stdout
    out_lock = threading.Lock()

    def _emit(obj: Any) -> None:
        with out_lock:
            sys.stdout.write(json.dumps(obj) + "\n")
            sys.stdout.flush()

    def _pump_server() -> None:
        for raw in server_out:
            if not raw.strip():
                continue
            try:
                msg = json.loads(raw)
            except ValueError:
                sys.stderr.write("[f44] dropped a non-JSON line from the MCP server\n")
                continue
            _emit(firewall.clean_server_message(msg))

    reader = threading.Thread(target=_pump_server, daemon=True)
    reader.start()
    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                _emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue
            refusal = firewall.check_client_message(msg)
            if refusal is not None:
                if "id" in msg or not isinstance(msg, dict):
                    _emit(refusal)
                continue
            try:
                proc.stdin.write(json.dumps(msg) + "\n")
                proc.stdin.flush()
            except BrokenPipeError:
                sys.stderr.write("[f44] the MCP server process has exited\n")
                break
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        reader.join(timeout=5)
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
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

"""Draft-only stdio MCP server for SignalOS Outreach Draft Kit.

Strict safeguards:
- Performs zero network calls and never sends emails.
- Pins local queue reads to a fixed local queue root configured at server startup
  (callers cannot supply arbitrary directory paths; remote/UNC paths and symlinks rejected).
- Enforces a 64 KiB maximum line length on stdin and ignores blank lines without exiting.
- Forces UTF-8 stdio encoding so Unicode characters serialize cleanly on all locales.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .core import (
    DISCLOSURE_LINE,
    MAX_BATCH_ITEMS,
    _is_link_or_reparse_point,
    build_draft_from_signal,
    list_drafts,
)

MAX_LINE_BYTES = 65_536


def _resolve_fixed_queue_root() -> Path:
    raw = os.environ.get("OUTREACH_DRAFT_QUEUE_DIR", "").strip()
    if raw.startswith("\\\\") or raw.startswith("//"):
        raise ValueError("Remote/UNC queue paths are not permitted.")
    candidate = Path(raw) if raw else Path("./draft-queue")
    if _is_link_or_reparse_point(candidate):
        raise ValueError("Symlink or reparse point queue root is not permitted.")
    return candidate.resolve()


FIXED_QUEUE_ROOT = _resolve_fixed_queue_root()

TOOLS = [
    {
        "name": "generate_outreach_draft",
        "description": (
            "Generate one human-reviewable English outreach draft from a public website "
            "readiness signal JSON object. Drafts only; never sends emails or messages."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "signal": {
                    "type": "object",
                    "description": "Public website readiness signal object (url, rule_score, gaps).",
                },
                "recipient_label": {
                    "type": "string",
                    "description": "Salutation label for the draft (default: Sample Contact).",
                },
                "sender_org": {
                    "type": "string",
                    "description": "Sender sign-off name (default: Your Team).",
                },
            },
            "required": ["signal"],
        },
    },
    {
        "name": "list_local_drafts",
        "description": (
            "List pending or reviewed outreach drafts from the server's fixed local queue "
            "root (read-only; approval hashes are re-verified on read)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["pending_human_review", "approved_for_manual_use", "rejected"],
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_BATCH_ITEMS,
                },
            },
        },
    },
]


def _reply(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle_request(req: dict[str, Any], queue_root: Path | None = None) -> dict[str, Any] | None:
    method = req.get("method")
    msg_id = req.get("id")
    active_root = queue_root if queue_root is not None else FIXED_QUEUE_ROOT

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return _reply(
            msg_id,
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "topgeoclaim-outreach-draft-kit",
                    "version": __version__,
                },
            },
        )

    if method == "tools/list":
        return _reply(msg_id, {"tools": TOOLS})

    if method == "tools/call":
        params = req.get("params") or {}
        tool_name = params.get("name")
        args = params.get("arguments") or {}

        if tool_name == "generate_outreach_draft":
            signal = args.get("signal")
            if not isinstance(signal, dict):
                return _error(msg_id, -32602, "Invalid params: 'signal' must be an object.")
            draft = build_draft_from_signal(
                signal,
                recipient_label=args.get("recipient_label", "Sample Contact"),
                sender_org=args.get("sender_org", "Your Team"),
            )
            return _reply(
                msg_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(draft, indent=2, ensure_ascii=False),
                        }
                    ]
                },
            )

        if tool_name == "list_local_drafts":
            raw_limit = args.get("limit", MAX_BATCH_ITEMS)
            try:
                limit = max(1, min(int(raw_limit), MAX_BATCH_ITEMS))
            except (TypeError, ValueError):
                limit = MAX_BATCH_ITEMS
            items = list_drafts(active_root, status_filter=args.get("status"), max_items=limit)
            payload = {
                "disclosure": DISCLOSURE_LINE,
                "count": len(items),
                "drafts": [
                    {
                        "draft_id": d["draft_id"],
                        "status": d["status"],
                        "target_url": d["target_url"],
                        "sha256": d["sha256"],
                        "approval_invalidated": bool(d.get("approval_invalidated", False)),
                    }
                    for d in items
                ],
            }
            return _reply(
                msg_id,
                {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]},
            )

        return _error(msg_id, -32601, f"Unknown tool: {tool_name}")

    return _error(msg_id, -32601, f"Method not found: {method}")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="strict")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="strict")

    stream = sys.stdin.buffer
    while True:
        raw = stream.readline(MAX_LINE_BYTES + 1)
        if not raw:
            break
        if len(raw) > MAX_LINE_BYTES:
            while raw and not raw.endswith(b"\n"):
                raw = stream.readline(MAX_LINE_BYTES)
            err = _error(None, -32600, f"Request exceeds maximum line size ({MAX_LINE_BYTES} bytes).")
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        line = raw.decode("utf-8", errors="replace").strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            err = _error(None, -32700, "Parse error: invalid JSON.")
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(req, dict):
            err = _error(None, -32600, "Invalid Request: expected JSON object.")
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

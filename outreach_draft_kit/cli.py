"""CLI for SignalOS Outreach Draft Kit (drafts only, human confirms each)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import (
    build_draft_from_signal,
    decide_draft,
    list_drafts,
    load_signal_file,
    save_draft,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="outreach-draft-kit",
        description=(
            "Optional extension: generate local English outreach drafts from public "
            "website readiness signals. Drafts only; human confirms each; no auto mass send."
        ),
    )
    parser.add_argument(
        "--queue-dir",
        type=Path,
        default=Path("./draft-queue"),
        help="Local folder for pending and reviewed drafts (default: ./draft-queue).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_draft = sub.add_parser("draft", help="Generate pending local drafts from a signal JSON file.")
    p_draft.add_argument("input_json", type=Path, help="Path to local signal JSON file (max 256 KiB).")
    p_draft.add_argument("--recipient-label", default="Sample Contact", help="Salutation label.")
    p_draft.add_argument("--sender-org", default="Your Team", help="Sign-off name.")

    p_list = sub.add_parser("list", help="List drafts in the local queue (re-verifies approval hashes).")
    p_list.add_argument("--status", choices=["pending_human_review", "approved_for_manual_use", "rejected"])

    p_approve = sub.add_parser("approve", help="Approve one draft by ID and exact 64-hex SHA-256 for manual use.")
    p_approve.add_argument("draft_id", help="Draft identifier (e.g. draft-abcdef123456).")
    p_approve.add_argument("--reviewer", required=True, help="Human reviewer name or initials.")
    p_approve.add_argument("--sha256", required=True, help="Exact 64-character hex SHA-256 hash of the reviewed draft.")

    p_reject = sub.add_parser("reject", help="Reject one draft by ID.")
    p_reject.add_argument("draft_id", help="Draft identifier.")
    p_reject.add_argument("--reviewer", required=True, help="Human reviewer name or initials.")

    args = parser.parse_args(argv)

    try:
        if args.command == "draft":
            signals = load_signal_file(args.input_json)
            created = []
            for sig in signals:
                draft = build_draft_from_signal(
                    sig,
                    recipient_label=args.recipient_label,
                    sender_org=args.sender_org,
                )
                saved_path = save_draft(args.queue_dir, draft)
                created.append(
                    {
                        "draft_id": draft["draft_id"],
                        "status": draft["status"],
                        "sent": False,
                        "sha256": draft["sha256"],
                        "file": str(saved_path),
                    }
                )
            print(json.dumps({"created": created, "count": len(created)}, indent=2))
            return 0

        if args.command == "list":
            items = list_drafts(args.queue_dir, status_filter=args.status)
            summary = [
                {
                    "draft_id": d["draft_id"],
                    "status": d["status"],
                    "target_url": d["target_url"],
                    "sha256": d["sha256"],
                    "approval_invalidated": bool(d.get("approval_invalidated", False)),
                }
                for d in items
            ]
            print(json.dumps({"drafts": summary, "count": len(summary)}, indent=2))
            return 0

        if args.command == "approve":
            sha_arg = (args.sha256 or "").strip().lower()
            if not sha_arg:
                raise ValueError("Approval requires a non-empty 64-character hex --sha256 value.")
            updated = decide_draft(
                args.queue_dir,
                args.draft_id,
                decision="approved_for_manual_use",
                reviewer=args.reviewer,
                expected_sha256=sha_arg,
            )
            print(json.dumps(updated, indent=2, ensure_ascii=False))
            return 0

        if args.command == "reject":
            updated = decide_draft(
                args.queue_dir,
                args.draft_id,
                decision="rejected",
                reviewer=args.reviewer,
            )
            print(json.dumps(updated, indent=2, ensure_ascii=False))
            return 0
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

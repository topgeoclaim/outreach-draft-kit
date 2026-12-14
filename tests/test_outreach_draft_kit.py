"""Unit tests for SignalOS Outreach Draft Kit (v3)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from outreach_draft_kit import cli, core, mcp_server  # noqa: E402
from outreach_draft_kit.core import (  # noqa: E402
    DISCLOSURE_LINE,
    MAX_INPUT_BYTES,
    build_draft_from_signal,
    compute_draft_sha256,
    decide_draft,
    list_drafts,
    load_signal_file,
    sanitize_public_url,
    save_draft,
)


class OutreachDraftKitTests(unittest.TestCase):
    def test_sample_draft_generation_approval_and_tamper_revocation(self) -> None:
        sample_path = ROOT / "examples" / "sample-signal-input.json"
        signals = load_signal_file(sample_path)
        self.assertEqual(len(signals), 1)
        draft = build_draft_from_signal(signals[0], "Sample Buyer", "Sample Team")
        self.assertEqual(draft["status"], "pending_human_review")
        self.assertFalse(draft["sent"])
        self.assertFalse(draft["auto_send_enabled"])
        self.assertEqual(draft["disclosure"], DISCLOSURE_LINE)
        self.assertEqual(draft["target_url"], "https://example.com/")

        with tempfile.TemporaryDirectory() as tmp:
            qdir = Path(tmp)
            saved = save_draft(qdir, draft)

            # Missing, empty, or wrong SHA-256 must fail
            with self.assertRaises(ValueError):
                decide_draft(qdir, draft["draft_id"], "approved_for_manual_use", "QA", expected_sha256=None)
            with self.assertRaises(ValueError):
                decide_draft(qdir, draft["draft_id"], "approved_for_manual_use", "QA", expected_sha256="")
            with self.assertRaises(ValueError):
                decide_draft(qdir, draft["draft_id"], "approved_for_manual_use", "QA", expected_sha256="0" * 64)
            rc = cli.main(["--queue-dir", str(qdir), "approve", draft["draft_id"], "--reviewer", "QA", "--sha256", ""])
            self.assertNotEqual(rc, 0)

            # Exact hash approves for manual use only (still sent=False)
            approved = decide_draft(
                qdir,
                draft["draft_id"],
                "approved_for_manual_use",
                "QA",
                expected_sha256=draft["sha256"],
            )
            self.assertEqual(approved["status"], "approved_for_manual_use")
            self.assertEqual(approved["approved_sha256"], draft["sha256"])
            self.assertFalse(approved["sent"])
            self.assertEqual(len(list_drafts(qdir, status_filter="approved_for_manual_use")), 1)

            # Editing an approved draft on disk must revoke approval in list view
            approved["body"] += "\nEdited after approval"
            saved.write_text(json.dumps(approved), encoding="utf-8")
            self.assertEqual(list_drafts(qdir, status_filter="approved_for_manual_use"), [])
            pending = list_drafts(qdir, status_filter="pending_human_review")
            self.assertEqual(len(pending), 1)
            self.assertTrue(pending[0].get("approval_invalidated"))

    def test_approval_revoked_when_approved_sha256_missing_or_mismatched(self) -> None:
        draft = build_draft_from_signal({"url": "https://example.com/", "gaps": ["Missing llms.txt"]})
        with tempfile.TemporaryDirectory() as tmp:
            qdir = Path(tmp)
            saved = save_draft(qdir, draft)
            approved = decide_draft(
                qdir,
                draft["draft_id"],
                "approved_for_manual_use",
                "QA",
                expected_sha256=draft["sha256"],
            )

            # Case 1: approved_sha256 removed from JSON -> approval must be revoked
            missing_record = dict(approved)
            missing_record.pop("approved_sha256", None)
            saved.write_text(json.dumps(missing_record), encoding="utf-8")
            self.assertEqual(list_drafts(qdir, status_filter="approved_for_manual_use"), [])
            downgraded = list_drafts(qdir, status_filter="pending_human_review")
            self.assertEqual(len(downgraded), 1)
            self.assertTrue(downgraded[0].get("approval_invalidated"))

            # Case 2: body edited AND sha256 recomputed, but approved_sha256 still old -> must revoke
            forged = dict(approved)
            forged["body"] += "\nUnauthorized edit"
            forged["sha256"] = compute_draft_sha256(
                forged["subject"],
                forged["body"],
                forged["recipient_label"],
                forged["target_url"],
            )
            saved.write_text(json.dumps(forged), encoding="utf-8")
            self.assertEqual(list_drafts(qdir, status_filter="approved_for_manual_use"), [])
            downgraded2 = list_drafts(qdir, status_filter="pending_human_review")
            self.assertEqual(len(downgraded2), 1)
            self.assertTrue(downgraded2[0].get("approval_invalidated"))

    def test_symlink_and_reparse_point_rejected_before_resolve(self) -> None:
        draft = build_draft_from_signal({"url": "https://example.com/", "gaps": ["Missing sitemap.xml"]})
        with tempfile.TemporaryDirectory() as tmp:
            qdir = Path(tmp)
            target_file = qdir / f"{draft['draft_id']}.json"

            # Simulate queue root being a symlink/reparse point BEFORE resolve()
            with mock.patch.object(
                core,
                "_is_link_or_reparse_point",
                side_effect=lambda p: p == qdir,
            ):
                with self.assertRaises(ValueError):
                    core._safe_draft_path(qdir, draft["draft_id"])
                with self.assertRaises(ValueError):
                    save_draft(qdir, draft)

            # Simulate draft file being a symlink/reparse point BEFORE resolve()
            with mock.patch.object(
                core,
                "_is_link_or_reparse_point",
                side_effect=lambda p: p == target_file,
            ):
                with self.assertRaises(ValueError):
                    core._safe_draft_path(qdir, draft["draft_id"])
                with self.assertRaises(ValueError):
                    decide_draft(
                        qdir,
                        draft["draft_id"],
                        "approved_for_manual_use",
                        "QA",
                        expected_sha256=draft["sha256"],
                    )

    def test_url_credential_and_query_stripping_and_bad_port(self) -> None:
        cleaned = sanitize_public_url("https://secretuser:secretpass@example.com/path?token=abc#frag")
        self.assertEqual(cleaned, "https://example.com/path")
        self.assertNotIn("secret", cleaned)
        self.assertNotIn("token", cleaned)

        bad_port = sanitize_public_url("https://secretuser:secretpass@example.com:badport/test")
        self.assertEqual(bad_port, "https://example.com/")
        self.assertNotIn("secret", bad_port)

    def test_header_injection_and_control_chars_stripped(self) -> None:
        draft = build_draft_from_signal(
            {"url": "https://example.com/\r\nBcc:evil@example.org", "gaps": ["Gap\r\nInjected"]},
            recipient_label="Buyer\r\nCc:evil@example.org",
            sender_org="Team\x00Name",
        )
        self.assertNotIn("\r", draft["subject"])
        self.assertNotIn("\n", draft["subject"])
        self.assertNotIn("\r", draft["recipient_label"])
        self.assertNotIn("\x00", draft["body"])

    def test_bounded_read_size_cap_and_path_traversal_blocked(self) -> None:
        core_src = (ROOT / "outreach_draft_kit" / "core.py").read_text(encoding="utf-8")
        self.assertNotIn("read_bytes()", core_src)

        with tempfile.TemporaryDirectory() as tmp:
            big_file = Path(tmp) / "big.json"
            big_file.write_bytes(b"{" + b" " * MAX_INPUT_BYTES + b"}")
            with self.assertRaises(ValueError):
                load_signal_file(big_file)

            with self.assertRaises(ValueError):
                decide_draft(Path(tmp), "../escape", "rejected", "QA")

    def test_mcp_server_scoped_queue_utf8_blank_and_oversize_lines(self) -> None:
        self.assertNotIn("queue_dir", mcp_server.TOOLS[1]["inputSchema"]["properties"])

        oversize = "{" + ("a" * 70_000) + "}\n"
        payload = (
            "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            + "\n"
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            + "\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "generate_outreach_draft",
                        "arguments": {
                            "signal": {"url": "https://example.com/", "gaps": ["Missing llms.txt"]},
                            "recipient_label": "Sample Contact",
                        },
                    },
                }
            )
            + "\n"
            + oversize
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "outreach_draft_kit.mcp_server"],
            input=payload.encode("utf-8"),
            capture_output=True,
            cwd=str(ROOT),
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        decoded = proc.stdout.decode("utf-8")
        lines = [json.loads(line) for line in decoded.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(len(lines[1]["result"]["tools"]), 2)
        draft_payload = json.loads(lines[2]["result"]["content"][0]["text"])
        self.assertFalse(draft_payload["sent"])
        self.assertEqual(draft_payload["status"], "pending_human_review")
        self.assertIn("·", draft_payload["disclosure"])
        self.assertEqual(lines[3]["error"]["code"], -32600)

    def test_n8n_workflow_json_contains_no_outbound_nodes_and_sanitizes_urls(self) -> None:
        wf_path = ROOT / "n8n" / "outreach-draft-approval-workflow.json"
        wf = json.loads(wf_path.read_text(encoding="utf-8"))
        node_types = {n["type"] for n in wf["nodes"]}
        self.assertTrue(
            node_types.issubset(
                {
                    "n8n-nodes-base.manualTrigger",
                    "n8n-nodes-base.stickyNote",
                    "n8n-nodes-base.set",
                    "n8n-nodes-base.code",
                }
            )
        )
        code_node = next(n for n in wf["nodes"] if n["type"] == "n8n-nodes-base.code")
        js = code_node["parameters"]["jsCode"]
        self.assertIn("sanitizeUrl", js)
        self.assertIn("lastIndexOf('@')", js)

    def test_mcp_list_checks_link_before_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            qdir = Path(tmp)
            events: list[str] = []
            orig_check = core._is_link_or_reparse_point
            orig_resolve = Path.resolve

            def tracked_check(path: Path) -> bool:
                if path == qdir:
                    events.append("check")
                return orig_check(path)

            def tracked_resolve(self_path: Path, *args: object, **kwargs: object) -> Path:
                if self_path == qdir:
                    events.append("resolve")
                return orig_resolve(self_path, *args, **kwargs)

            req = {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "list_local_drafts", "arguments": {}},
            }
            with mock.patch.object(core, "_is_link_or_reparse_point", side_effect=tracked_check), mock.patch.object(
                Path, "resolve", autospec=True, side_effect=tracked_resolve
            ):
                resp = mcp_server.handle_request(req, queue_root=qdir)
            self.assertIsNotNone(resp)
            self.assertGreaterEqual(len(events), 2)
            self.assertEqual(events[0], "check")
            self.assertEqual(events[1], "resolve")

            # When flagged as link/reparse point, resolve must not be called at all
            events.clear()
            with mock.patch.object(
                core, "_is_link_or_reparse_point", side_effect=lambda p: (events.append("check"), True)[1]
            ), mock.patch.object(Path, "resolve", autospec=True, side_effect=tracked_resolve):
                resp2 = mcp_server.handle_request(req, queue_root=qdir)
            self.assertEqual(events, ["check"])
            payload2 = json.loads(resp2["result"]["content"][0]["text"])
            self.assertEqual(payload2["drafts"], [])


if __name__ == "__main__":
    unittest.main()

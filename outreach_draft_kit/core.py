"""Core draft generation and local human-approval queue.

Design boundary:
- Strictly offline and draft-only: performs zero network calls and never sends emails.
- Every generated draft starts in status "pending_human_review".
- Approving a draft requires an exact 64-character SHA-256 fingerprint of the reviewed
  content; list views verify that approved_sha256, sha256, and recomputed content hash
  are all valid and equal, revoking approval on any mismatch or missing approval record.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MAX_INPUT_BYTES = 262_144  # 256 KiB
MAX_BATCH_ITEMS = 50
MAX_LIST_ITEMS = 200
MAX_FIELD_LEN = 200
MAX_GAPS = 10

DISCLOSURE_LINE = (
    "Optional extension · drafts only · human confirms each · no auto mass send."
)
SCORE_NOTE = "Rule count from public checks, not a ranking or citation prediction."

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _is_link_or_reparse_point(path: Path) -> bool:
    """Return True if path is a symlink or a Windows reparse point/junction."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def _read_bounded_bytes(path: Path, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    """Read at most max_bytes + 1 bytes before deciding whether to reject."""
    if _is_link_or_reparse_point(path) or not path.is_file():
        raise ValueError("Input must be a regular local file.")
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Input exceeds maximum size of {max_bytes} bytes.")
    return raw


def sanitize_text(value: Any, max_len: int = MAX_FIELD_LEN, fallback: str = "") -> str:
    """Remove control characters (preventing header/log injection) and bound length."""
    if value is None:
        return fallback
    text = str(value)
    text = _CONTROL_RE.sub(" ", text).strip()
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text or fallback


def sanitize_public_url(raw_url: Any) -> str:
    """Return a clean scheme://host/path URL without credentials, query, or fragment.

    Never echoes userinfo or malformed credentials on error.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return "https://example.com/"
    cleaned = _CONTROL_RE.sub("", raw_url.strip())
    try:
        parts = urlsplit(cleaned)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return "https://example.com/"
        hostname = parts.hostname
        if not hostname:
            return "https://example.com/"
        try:
            port = parts.port
        except ValueError:
            return "https://example.com/"
        netloc = hostname
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc = f"{hostname}:{port}"
        path = parts.path or "/"
        return urlunsplit((scheme, netloc, path, "", ""))
    except ValueError:
        return "https://example.com/"


def compute_draft_sha256(subject: str, body: str, recipient_label: str, target_url: str) -> str:
    """Compute a deterministic SHA-256 fingerprint of the draft payload."""
    canonical = json.dumps(
        {
            "recipient_label": recipient_label,
            "target_url": target_url,
            "subject": subject,
            "body": body,
        },
        sort_keys=True,
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_draft_integrity(draft: dict[str, Any]) -> bool:
    """Return True only if draft has a valid 64-hex sha256 matching its current fields."""
    if not isinstance(draft, dict):
        return False
    stored = draft.get("sha256")
    if not isinstance(stored, str) or not _SHA256_HEX_RE.fullmatch(stored):
        return False
    try:
        recomputed = compute_draft_sha256(
            str(draft["subject"]),
            str(draft["body"]),
            str(draft["recipient_label"]),
            str(draft["target_url"]),
        )
    except KeyError:
        return False
    return recomputed == stored


def verify_approval_binding(draft: dict[str, Any]) -> bool:
    """Return True only if approved_sha256, sha256, and recomputed hash are all valid and equal."""
    if not verify_draft_integrity(draft):
        return False
    approved_sha = draft.get("approved_sha256")
    if not isinstance(approved_sha, str) or not _SHA256_HEX_RE.fullmatch(approved_sha):
        return False
    return approved_sha == draft.get("sha256")


def build_draft_from_signal(
    signal: dict[str, Any],
    recipient_label: str = "Sample Contact",
    sender_org: str = "Your Team",
) -> dict[str, Any]:
    """Generate a single human-reviewable English outreach draft from a public signal dict."""
    if not isinstance(signal, dict):
        raise ValueError("Signal record must be a JSON object.")

    target_url = sanitize_public_url(signal.get("url"))
    host = urlsplit(target_url).hostname or "example.com"
    clean_recipient = sanitize_text(recipient_label, max_len=80, fallback="Sample Contact")
    clean_sender = sanitize_text(sender_org, max_len=80, fallback="Your Team")

    raw_gaps = signal.get("gaps")
    gaps: list[str] = []
    if isinstance(raw_gaps, list):
        for item in raw_gaps[:MAX_GAPS]:
            cleaned_item = sanitize_text(item, max_len=140)
            if cleaned_item:
                gaps.append(cleaned_item)

    score_raw = signal.get("rule_score")
    score_val = int(score_raw) if isinstance(score_raw, (int, float)) and not isinstance(score_raw, bool) else None

    if gaps:
        bullet_lines = "\n".join(f"- {g}" for g in gaps[:4])
        gap_summary = (
            f"While reviewing public technical signals on {host}, we noted a few "
            f"public readability items that buyers and search tools often look for:\n{bullet_lines}"
        )
    else:
        gap_summary = (
            f"We reviewed public technical signals on {host} and wanted to share a brief "
            f"readability checklist for your product pages."
        )

    subject = sanitize_text(
        f"Public website readability notes for {host}",
        max_len=120,
    )

    body_lines = [
        f"Hi {clean_recipient},",
        "",
        gap_summary,
        "",
        "If helpful, you can inspect the public readability checklist directly at:",
        "https://app.topgeoclaim.com",
        "",
        "Would you like a short summary of the specific page fields to update?",
        "",
        "Best regards,",
        clean_sender,
    ]
    body = "\n".join(body_lines)

    fingerprint = compute_draft_sha256(subject, body, clean_recipient, target_url)
    draft_id = f"draft-{fingerprint[:12]}"
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "draft_id": draft_id,
        "status": "pending_human_review",
        "sent": False,
        "auto_send_enabled": False,
        "disclosure": DISCLOSURE_LINE,
        "score_note": SCORE_NOTE,
        "created_at": created_at,
        "target_url": target_url,
        "recipient_label": clean_recipient,
        "rule_score": score_val,
        "gaps": gaps,
        "subject": subject,
        "body": body,
        "sha256": fingerprint,
    }


def load_signal_file(path: Path) -> list[dict[str, Any]]:
    """Load a local JSON signal file (single object or list) with a bounded 256 KiB read."""
    raw = _read_bounded_bytes(path, MAX_INPUT_BYTES)
    data = json.loads(raw.decode("utf-8"))
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        if len(data) > MAX_BATCH_ITEMS:
            raise ValueError(f"Batch exceeds maximum of {MAX_BATCH_ITEMS} items.")
        if not all(isinstance(x, dict) for x in data):
            raise ValueError("Every item in a batch signal file must be a JSON object.")
        return data
    raise ValueError("Signal JSON must be an object or a list of objects.")


def _safe_draft_path(queue_dir: Path, draft_id: str) -> Path:
    """Validate draft_id and reject symlinks/reparse points BEFORE path resolution."""
    if not _SAFE_ID_RE.match(draft_id):
        raise ValueError("Invalid draft_id format.")
    if _is_link_or_reparse_point(queue_dir):
        raise ValueError("Symlink or reparse point queue root is not permitted.")
    raw_target = queue_dir / f"{draft_id}.json"
    if _is_link_or_reparse_point(raw_target):
        raise ValueError("Symlink or reparse point draft file is not permitted.")
    base = queue_dir.resolve()
    target = raw_target.resolve()
    if target.parent != base:
        raise ValueError("Path traversal blocked.")
    if _is_link_or_reparse_point(target):
        raise ValueError("Symlink or reparse point draft file is not permitted.")
    return target


def save_draft(queue_dir: Path, draft: dict[str, Any]) -> Path:
    """Persist a pending draft to the local approval queue directory."""
    if _is_link_or_reparse_point(queue_dir):
        raise ValueError("Symlink or reparse point queue root is not permitted.")
    queue_dir.mkdir(parents=True, exist_ok=True)
    path = _safe_draft_path(queue_dir, draft["draft_id"])
    path.write_text(json.dumps(draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def list_drafts(
    queue_dir: Path,
    status_filter: str | None = None,
    max_items: int = MAX_LIST_ITEMS,
) -> list[dict[str, Any]]:
    """List drafts stored in the local queue directory, re-verifying approval bindings.

    A draft is returned as "approved_for_manual_use" only when approved_sha256, sha256,
    and the recomputed content hash are all valid 64-hex digests and equal. Otherwise,
    approval is revoked and the returned status is downgraded to "pending_human_review".
    """
    if _is_link_or_reparse_point(queue_dir):
        return []
    if not queue_dir.exists() or not queue_dir.is_dir():
        return []
    base = queue_dir.resolve()
    limit = max(1, min(int(max_items), MAX_LIST_ITEMS))
    results: list[dict[str, Any]] = []
    for file_path in sorted(base.glob("draft-*.json")):
        if len(results) >= limit:
            break
        if _is_link_or_reparse_point(file_path) or not file_path.is_file():
            continue
        if file_path.resolve().parent != base:
            continue
        try:
            raw = _read_bounded_bytes(file_path, MAX_INPUT_BYTES)
            item = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(item, dict):
            continue

        if item.get("status") == "approved_for_manual_use":
            if verify_approval_binding(item):
                item["integrity_valid"] = True
            else:
                item["status"] = "pending_human_review"
                item["approval_invalidated"] = True
                item["integrity_valid"] = False
        else:
            item["integrity_valid"] = verify_draft_integrity(item)

        item["sent"] = False
        if status_filter and item.get("status") != status_filter:
            continue
        results.append(item)
    return results


def decide_draft(
    queue_dir: Path,
    draft_id: str,
    decision: str,
    reviewer: str,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Record a human approval or rejection decision. Never sends anything.

    Approval strictly requires a non-empty 64-hex expected_sha256 matching the
    recomputed content hash.
    """
    if decision not in ("approved_for_manual_use", "rejected"):
        raise ValueError("Decision must be 'approved_for_manual_use' or 'rejected'.")
    if decision == "approved_for_manual_use":
        if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.fullmatch(expected_sha256):
            raise ValueError("Approval requires a valid 64-character lowercase hex SHA-256 fingerprint.")

    path = _safe_draft_path(queue_dir, draft_id)
    if not path.exists():
        raise FileNotFoundError(f"Draft not found: {draft_id}")
    raw = _read_bounded_bytes(path, MAX_INPUT_BYTES)
    draft = json.loads(raw.decode("utf-8"))

    recomputed = compute_draft_sha256(
        draft["subject"],
        draft["body"],
        draft["recipient_label"],
        draft["target_url"],
    )
    if recomputed != draft.get("sha256"):
        raise ValueError("Draft integrity check failed: content hash mismatch.")
    if decision == "approved_for_manual_use" and expected_sha256 != recomputed:
        raise ValueError("Expected SHA-256 does not match current draft content.")

    draft["status"] = decision
    draft["sent"] = False
    draft["reviewed_by"] = sanitize_text(reviewer, max_len=80, fallback="human-reviewer")
    draft["reviewed_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if decision == "approved_for_manual_use":
        draft["approved_sha256"] = recomputed
    path.write_text(json.dumps(draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return draft

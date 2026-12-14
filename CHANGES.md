# Changes

All CQA-approved wording, Palette v2.0 visual assets (`assets/hero-mark.svg`, `assets/hero-mark-preview.png`), license, and offline draft-only boundaries remain unchanged.

## v3 -> v4

1. **MCP list entry check-before-resolve ordering (`mcp_server.py`):**
   - Removed the early `.resolve()` call on `active_root` in `handle_request()` so `list_drafts()` always executes `_is_link_or_reparse_point()` on the original path BEFORE any `Path.resolve()`.
2. **Entry-order regression test (`tests/test_outreach_draft_kit.py`):**
   - Added `test_mcp_list_checks_link_before_resolve` (9 unit tests total) asserting `check` runs strictly before `resolve` and that `resolve` is never called when the queue root is flagged as a link/reparse point.

## v2 -> v3

1. **Three-way approval hash verification in list views (`core.py`):**
   - Added `verify_approval_binding()` and updated `list_drafts()` so a draft is returned as `approved_for_manual_use` only when `approved_sha256`, `sha256`, and the recomputed content digest are all valid 64-character lowercase hex digests and mutually equal.
   - If `approved_sha256` is missing or differs from the current draft digest, approval is revoked and the returned status reverts to `pending_human_review` (`approval_invalidated: true`).
2. **Pre-resolution symlink and Windows reparse-point rejection (`core.py`, `mcp_server.py`):**
   - Added `_is_link_or_reparse_point()` checking `is_symlink()`, `os.lstat()` symlink mode, and Windows `FILE_ATTRIBUTE_REPARSE_POINT`.
   - Updated `_safe_draft_path()`, `save_draft()`, `list_drafts()`, `_read_bounded_bytes()`, and `mcp_server._resolve_fixed_queue_root()` to reject symlinks/reparse points on both the queue root and draft files BEFORE calling `Path.resolve()`.
3. **Expanded unit tests (`tests/test_outreach_draft_kit.py`):**
   - Increased unit test count from 5 to 8, adding dedicated tests for missing/mismatched `approved_sha256` revocation, simulated pre-`resolve()` symlink/reparse-point rejection on queue root and draft files, and n8n workflow node/sanitization checks.

## v1 -> v2

1. **Approval SHA-256 binding & tamper revocation (`core.py`, `cli.py`):** Required non-empty 64-hex `--sha256` on approval and re-verified hashes on `list_drafts()`.
2. **Bounded file reads before allocation (`core.py`):** Replaced `Path.read_bytes()` with `_read_bounded_bytes()` reading at most 262,145 bytes.
3. **MCP server fixed local queue root & UTF-8 stdio (`mcp_server.py`):** Removed caller-supplied `queue_dir` parameter and forced UTF-8 `stdout`/`stderr`.
4. **n8n workflow URL sanitization (`n8n/outreach-draft-approval-workflow.json`):** Parsed and rebuilt URLs via regex-based sanitization to strip credentials (`user:pass@`), query strings, and fragments without external globals.

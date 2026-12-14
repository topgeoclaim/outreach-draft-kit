<p align="center">
  <img src="assets/hero-mark.svg" alt="SignalOS Outreach Draft Kit — optional extension, drafts only, human confirms each, no auto mass send" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/License-MIT-233D4C?labelColor=1B303C&color=ACC8A2" alt="MIT License" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-233D4C?labelColor=1B303C&color=CBDDE9" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Mode-Drafts_Only-233D4C?labelColor=1B303C&color=FD802E" alt="Drafts Only" />
</p>

# SignalOS Outreach Draft Kit

**Optional extension · drafts only · human confirms each · no auto mass send.**

`outreach-draft-kit` is an offline, zero-dependency Python toolkit and local stdio MCP server that turns public website readiness signals (such as JSON output from [`topgeoclaim/geo-signal-check`](https://github.com/topgeoclaim/geo-signal-check)) into structured, human-reviewable English outreach drafts verified by a 64-character SHA-256 fingerprint.

> **Strict Design Boundary:** This repository performs **zero network calls** and contains **no SMTP, IMAP, or message-sending code**. Every draft is saved locally as `pending_human_review`, requires an exact 64-character SHA-256 fingerprint to record human approval for manual use, and reverts to `pending_human_review` if edited after approval.

---

## How It Connects to the SignalOS Ecosystem

1. **Step 1 — Check public website readability:** Run [`topgeoclaim/geo-signal-check`](https://github.com/topgeoclaim/geo-signal-check) or inspect a public site at [`app.topgeoclaim.com`](https://app.topgeoclaim.com).
2. **Step 2 — Prepare human-approved drafts (this repo):** Feed the local signal JSON into `outreach-draft-kit` to generate an English sample draft and lock the approved wording with SHA-256.

*SignalOS is the multi-agent operating team behind the TopGEOClaim app.*

---

## Quick Start (Sample `example.com` Input)

No third-party packages required (Python 3.10+ standard library only):

```bash
# 1. Generate a local pending draft from the sample signal file
python -m outreach_draft_kit.cli --queue-dir ./draft-queue draft examples/sample-signal-input.json \
  --recipient-label "Sample Procurement Team" \
  --sender-org "Sample Operations Team"

# 2. List pending drafts
python -m outreach_draft_kit.cli --queue-dir ./draft-queue list --status pending_human_review

# 3. Record human approval using the exact draft ID and 64-hex SHA-256 fingerprint
python -m outreach_draft_kit.cli --queue-dir ./draft-queue approve <draft_id> \
  --reviewer "Human Reviewer" \
  --sha256 <exact_64_hex_sha256>
```

Approving a draft updates its local status to `approved_for_manual_use` with `sent: false`. Nothing is transmitted over any network.

---

## Local Stdio MCP Server

Run the offline stdio MCP server locally (scoped at startup to a fixed local queue directory, default `./draft-queue`):

```bash
python -m outreach_draft_kit.mcp_server
```

Available tools:
- `generate_outreach_draft`: Converts one public signal object into a pending English draft JSON payload (`sent: false`).
- `list_local_drafts`: Lists pending or reviewed drafts from the server's fixed local queue root (read-only; callers cannot pass arbitrary paths; approval hashes are re-verified on read).

See [`mcp/server.json`](mcp/server.json) for transport metadata.

---

## Optional Local n8n Review Template

[`n8n/outreach-draft-approval-workflow.json`](n8n/outreach-draft-approval-workflow.json) provides a manual-trigger local workflow using `example.com` sample data. It parses and rebuilds URLs to strip credentials, query strings, and fragments, and contains zero credentials and zero sending nodes.

---

## Security & Privacy Safeguards

- **Zero outbound network code:** No HTTP client, no SMTP client, no external API keys.
- **Input & header-injection sanitization:** Both the Python engine and the n8n workflow strip control characters (`\r`, `\n`, `\x00`), query strings, fragments, and URL credentials (`user:pass@`) before generating drafts.
- **Bounded reads & fixed queue root:** Input and draft files enforce a 256 KiB read cap before full-file allocation (plus a 50-item batch cap and 64 KiB stdio MCP line limit); the MCP server pins reads to a fixed local queue root and rejects symlinks and remote paths.
- **Approval integrity & revocation:** Human approval requires a non-empty 64-character hex SHA-256 matching the current draft content. Every list view re-verifies the hash; if an approved draft is edited on disk, its status reverts to `pending_human_review`.
- **Sample-only examples:** All bundled examples use `example.com` and fictional labels.

*Rule counts referenced from public readiness checks are structural indicators only, not a ranking or citation prediction.*

## License

MIT — see [`LICENSE`](LICENSE).

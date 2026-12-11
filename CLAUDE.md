# CLAUDE.md

When working a Synack target (reporting, evidence, form drafts,
`synack-api.py`, `srt` runs), follow [`claude-methodology/`](claude-methodology/README.md).

Synack's General Acceptance Policies and Vulnerability Standards are in the local folder
`~/synack-helpcenter/` (private, never commit them here).

Hard rules from it:
- Draft only: never "Review and Submit", never `synack-api.py submit` without an explicit per-finding request.
- Ask before production writes, wider sweeps or new hosts; scope file first (`claude-methodology/scope2burp.py`).
- Honest, redacted evidence; tokens never written anywhere.

Repo code: `gotools/` (Go, `make build`, tests with `go test ./...`), `synack-api/` and `synack-gui/` (Python/bash).

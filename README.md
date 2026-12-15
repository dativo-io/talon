# Documentation review handoff (not for merge)

This branch holds only machine-readable handoff files for the documentation PRs of December 2026. It shares no history with `main` and is never merged; delete it once the PRs and the website errata are done.

| Directory | For | Contents |
|---|---|---|
| [`v1.18.3-errata/`](v1.18.3-errata/README.md) | #711 and talon-www #191 | Stable errata for v1.18.3 (`274f8ee8`) from `fix/v1.18.x` at `c43cb4b5` (#711 as merged; same tree as its head `e78c8e90`): `errata-all.json` (40 files, 148 hunks: original/corrected blob, source commit, hunks, review), `docs-publication.json` (30 published errata), `talon-www-pr191.patch`, sha256 and validation in the README, `tools/` to regenerate (reproduces all three files byte for byte) |
| [`consolidation/`](consolidation/REPORT.md) | #726, #727 and the review | `REPORT.md` (merge readiness), `relocation-manifest.json` (139 moves: old and new file and anchor, old anchor available, website mapping needed), `limitations-traceability.json` (112 original LIMITATIONS bullets and where each went), `configuration-verification.json`, `word-counts.json`, `BACKLOG.md` |

# v1.18.3 stable-documentation errata handoff

Generated 2026-12-15 from the Talon repository. These files replace every `HANDOFF_711_*` and `HANDOFF_www_*` file at the repository root, which are older and superseded.

## Provenance

| Field | Value |
|---|---|
| Release | v1.18.3, commit `274f8ee8151486a82b3b37cf23fce8621299244f` (unchanged; no retag) |
| Corrections | `fix/v1.18.x` at `c43cb4b5547274c0175935b1d62ce54901758a77` (#711 rebase-merged 2026-12-15; same tree as the PR head `e78c8e90`) |
| Review | https://github.com/dativo-io/talon/pull/711 |
| Website base | talon-www PR #191 at `43557e6` (manifest v1.18.3, `"errata": []`) |

Regenerate whenever the errata branch moves (from a talon checkout: `ERRATA_TIP=<fix/v1.18.x ref> python3 tools/generrata.py out.json && ERRATA_JSON=out.json TALON_REPO=. WWW_REPO=../talon-www bash tools/handoff.sh`): each erratum carries `originalBlob`, `correctedBlob`, `sourceCommit` and `lastChangedIn`, so any new commit on the branch changes the files.

## Files

| File | sha256 | Contents |
|---|---|---|
| `errata-all.json` | `bc5f708f15a2c754c1556b831f5e4ea62676808ae6a18184a543e0716563613a` | Every changed Markdown file between v1.18.3 and the errata tip: 40 files, 148 hunks (`startLine`, `remove`, `insert`). |
| `docs-publication.json` | `0621cc558993dce40d8b0eeec476ad15d9a64ac9022504612a8a2f129014cc06` | talon-www's `docs-publication.json` with the 30 errata for pages the site publishes. |
| `talon-www-pr191.patch` | `d9cf5e2b1118e86d4c9edfa55a8c0893d1d096f8e7c6e9cc8fa9676a17726ef0` | The same change as a patch against PR #191 (5 files: manifest, catalogue, reference library and the mapped pages). |

## Validation run on these files

- The website's own `docs-publication.cjs check`, against a clean v1.18.3 checkout: "Verified stable Talon checkout and 30 errata: v1.18.3".
- The website sync plus `validate-docs-contract.mjs`: "Validated docs publication contract for 79 synced docs".
- Residual text in the synced pages: chained installer 0, main-branch installer 0, invalid commands 0, main-only content 0. One "independently verifiable" match remains: a v1.18.0 release note in `CHANGELOG.md` about verifying the installer's checksums. It is history, not an evidence claim, and stays unchanged.

## Applying it (website maintainer)

```bash
cd talon-www && git switch <pr-191 branch>
git apply --check /path/to/talon-www-pr191.patch && git apply /path/to/talon-www-pr191.patch
```

Nothing in this directory is committed to either repository; talon-www was not modified.

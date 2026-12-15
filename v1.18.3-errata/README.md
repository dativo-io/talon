# v1.18.3 stable-documentation errata handoff

Generated 2026-12-15 from the Talon repository. These files replace every `HANDOFF_711_*` and `HANDOFF_www_*` file at the repository root, which are older and superseded.

## Provenance

| Field | Value |
|---|---|
| Release | v1.18.3, commit `274f8ee8151486a82b3b37cf23fce8621299244f` (unchanged; no retag) |
| Corrections | branch `docs/v1.18.x-errata`, tip `e78c8e9073225707389c6269f3abb5bb103ea823` |
| Review | https://github.com/dativo-io/talon/pull/711 |
| Website base | talon-www PR #191 at `43557e6` (manifest v1.18.3, `"errata": []`) |

Regenerate whenever the errata branch moves (from a talon checkout: `python3 tools/generrata.py out.json && ERRATA_JSON=out.json TALON_REPO=. WWW_REPO=../talon-www bash tools/handoff.sh`): each erratum carries `originalBlob`, `correctedBlob`, `sourceCommit` and `lastChangedIn`, so any new commit on the branch changes the files.

## Files

| File | sha256 | Contents |
|---|---|---|
| `errata-all.json` | `5d77d0ee6c43825470c4de6707598477dba69c1db25838b8d5b7bff60b0d3d78` | Every changed Markdown file between v1.18.3 and the errata tip: 40 files, 148 hunks (`startLine`, `remove`, `insert`). |
| `docs-publication.json` | `341d0616154ad699bfbdcbad4ba6dc80b1deb4d104af1de8e3bc1ebb7a794bc8` | talon-www's `docs-publication.json` with the 30 errata for pages the site publishes. |
| `talon-www-pr191.patch` | `ab765f59c6273d1fc23958401e6b381019c1934a9ce642267f2eef996585e504` | The same change as a patch against PR #191 (5 files: manifest, catalogue, reference library and the mapped pages). |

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

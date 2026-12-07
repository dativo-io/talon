#!/usr/bin/env python3
"""Deterministic download packages of the n8n templates, from examples/n8n/catalogue.json.

  python3 scripts/n8n-template-packages.py <out-dir>

For every template: talon-n8n-<id>.zip with its workflow, README, policy
snippets and samples at their repository paths (so the README's relative links
between them keep working), and one checksum file for all packages and the
standalone workflow files (talon-n8n-templates.SHA256SUMS: a release asset, so not
the bare name). The same source tree always gives the same bytes:
sorted entries, a fixed timestamp, fixed permissions. Nothing is copied into
the source tree; the catalogue stays the only list. The release workflow uploads
the output to every release and scripts/verify-release.sh (check 7) checks it.
"""
import hashlib
import json
import os
import shutil
import sys
import zipfile

repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "dist/n8n-templates")
cat = json.load(open(os.path.join(repo, "examples/n8n/catalogue.json")))
os.makedirs(out, exist_ok=True)
STAMP = (1980, 1, 1, 0, 0, 0)
SUMS = "talon-n8n-templates.SHA256SUMS"
sums = []


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


for t in sorted(cat["templates"], key=lambda t: t["order"]):
    files = sorted(set([t["workflow"], t["readme"], *t["policy"], *t["samples"]]))
    name = "talon-n8n-%s.zip" % t["id"]
    path = os.path.join(out, name)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        manifest = {"id": t["id"], "title": t["title"], "talon_min_version": t["talon_min_version"],
                    "tested": t["tested"], "files": files, "docs": cat["docs"]}
        for rel in ["talon-n8n-%s/manifest.json" % t["id"]] + files:
            info = zipfile.ZipInfo(rel if rel.startswith("talon-n8n-") else "talon-n8n-%s/%s" % (t["id"], rel), STAMP)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            data = (json.dumps(manifest, indent=2) + "\n").encode() if rel.endswith("manifest.json") else open(os.path.join(repo, rel), "rb").read()
            z.writestr(info, data)
    sums.append((sha256(path), name))
    standalone = os.path.basename(t["workflow"])
    shutil.copyfile(os.path.join(repo, t["workflow"]), os.path.join(out, standalone))
    sums.append((sha256(os.path.join(out, standalone)), standalone))

with open(os.path.join(out, SUMS), "w") as f:
    for digest, name in sorted(sums, key=lambda s: s[1]):
        f.write("%s  %s\n" % (digest, name))
print("wrote %d files and %s to %s" % (len(sums), SUMS, out))

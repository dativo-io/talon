#!/usr/bin/env node
// Merge the reviewed v1.18.3 errata (talon PR #711) into talon-www's stable
// publication manifest and map the two missing canonical pages.
//
// Run from the root of a talon-www checkout (main, or the WP5 branch):
//   node tools/HANDOFF_www_apply_errata.cjs \
//        errata-all.json [--map]
//
// - Refuses unless the manifest already names release v1.18.3 at commit
//   274f8ee8151486a82b3b37cf23fce8621299244f (it does not move the release;
//   the website change that moves it is reviewed on its own).
// - Takes the errata for every path mapped in docs-site/src/source-map.cjs
//   (plus the two pages --map adds), replaces the manifest's errata array,
//   validates with the site's own validate(), and writes the file.
// - --map adds 'langchain-langgraph.md' and 'error-contract.md' to the source
//   map if absent. Sidebar placement is left to the reviewer (the site's
//   navigation rules decide where they go).
// Afterwards run the site's own check against a clean talon checkout at
// v1.18.3:  node scripts/docs-publication.cjs check <path-to-talon@v1.18.3>
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const [allPath, flag] = process.argv.slice(2);
if (!allPath) throw Error('usage: HANDOFF_www_apply_errata.cjs <HANDOFF_711_errata_all.json> [--map]');
const root = process.cwd();
const manifestPath = path.join(root, 'scripts/docs-publication.json');
const sourceMapPath = path.join(root, 'docs-site/src/source-map.cjs');
const RELEASE = {tag: 'v1.18.3', commit: '274f8ee8151486a82b3b37cf23fce8621299244f'};
const ADD = {'langchain-langgraph.md': 'docs/integration/langchain-langgraph.md', 'error-contract.md': 'docs/reference/error-contract.md', 'limitations.md': 'LIMITATIONS.md'};

const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
if (manifest.release?.tag !== RELEASE.tag || manifest.release?.commit !== RELEASE.commit)
  throw Error(`manifest names ${manifest.release?.tag} ${manifest.release?.commit}; move it to ${RELEASE.tag} ${RELEASE.commit} first`);

if (flag === '--map') {
  let src = fs.readFileSync(sourceMapPath, 'utf8');
  const map = require(sourceMapPath);
  const missing = Object.entries(ADD).filter(([page, source]) => !Object.values(map).includes(source) && !(page in map));
  if (missing.length) {
    const close = src.lastIndexOf('}');
    if (close < 0) throw Error('cannot find the end of the source map object');
    const before = src.slice(0, close).replace(/\s*$/, '');
    const sep = before.endsWith(',') || before.endsWith('{') ? '' : ',';
    src = before + sep + '\n' + missing.map(([p, s]) => `  '${p}': '${s}',`).join('\n') + '\n' + src.slice(close);
    fs.writeFileSync(sourceMapPath, src);
    delete require.cache[require.resolve(sourceMapPath)];
    console.log('mapped:', missing.map(([p]) => p).join(', '));
  }
}

const mapped = new Set(Object.values(require(sourceMapPath)));
const all = JSON.parse(fs.readFileSync(allPath, 'utf8'));
if (all.release.commit !== RELEASE.commit) throw Error('errata file is not based on v1.18.3');
manifest.errata = all.errata.filter(e => mapped.has(e.path)).map(({lastChangedIn, ...e}) => e);
const lib = require(path.join(root, 'scripts/docs-publication.cjs'));
lib.validate(manifest);
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
const skipped = all.errata.filter(e => !mapped.has(e.path)).map(e => e.path);
console.log(`errata written: ${manifest.errata.length}; not mapped (not published): ${skipped.join(', ')}`);

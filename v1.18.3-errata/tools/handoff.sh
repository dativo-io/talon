#!/usr/bin/env bash
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
T=$(cd "${TALON_REPO:?set TALON_REPO to a talon checkout}" && pwd); W=$(cd "${WWW_REPO:?set WWW_REPO to a talon-www checkout with ref pr-191}" && pwd); H=$(mkdir -p "${OUT_DIR:-$PWD/v1.18.3-errata}" && cd "${OUT_DIR:-$PWD/v1.18.3-errata}" && pwd); mkdir -p $H
cp "${ERRATA_JSON:?set ERRATA_JSON to the output of generrata.py}" $H/errata-all.json
rm -rf $TMPDIR/www191 $TMPDIR/talon1183; mkdir -p $TMPDIR/www191
(cd $W && git archive pr-191 | tar -x -C $TMPDIR/www191)
git clone -q --no-checkout $T $TMPDIR/talon1183; git -C $TMPDIR/talon1183 -c advice.detachedHead=false checkout -q v1.18.3
cd $TMPDIR/www191; git init -q; git add -A; git -c user.name=x -c user.email=x@x commit -qm base
node "$D/HANDOFF_www_apply_errata.cjs" $H/errata-all.json --map | tail -1
python3 - <<'EOF'
def ed(f,pairs):
    s=open(f).read()
    for o,n in pairs:
        assert s.count(o)==1,(f,o[:50]); s=s.replace(o,n)
    open(f,'w').write(s)
ed('docs-site/docs/reference-library.md',[
('- [Desktop apps](./desktop-app-governance.md)\n','- [Desktop apps (not governed; design only)](./desktop-app-governance.md)\n'),
('- [OpenShell](./openshell.md)\n','- [OpenShell](./openshell.md)\n- [LangChain and LangGraph](./langchain-langgraph.md)\n'),
('- [MCP governance extension](./mcp-governance-extension.md)\n','- [MCP governance extension](./mcp-governance-extension.md)\n- [Error contract (machine codes)](./error-contract.md)\n- [Limitations](./limitations.md)\n'),
])
ed('docs-site/summaries/choosing-integration-path.md',[
('- [Coding assistants](./governing-coding-agents.md) — supported routed model and tool paths.','- [Coding assistants](./governing-coding-agents.md) — routed model calls; local tool execution is not governed.'),
('- [OpenClaw](./openclaw-integration.md) — model gateway, not local tool execution.','- [OpenClaw](./openclaw-integration.md) — model gateway, not local tool execution; documented, not tested.'),
('- [CoPaw](./copaw-integration.md) — documented provider endpoint.','- [CoPaw](./copaw-integration.md) — documented provider endpoint; not tested.'),
('- [Create a governed agent](./first-governed-agent.md) — native runtime.','- [LangChain / LangGraph](./langchain-langgraph.md) — routed model calls (`…/v1/proxy/openai/v1`); tools and the graph are not executed by Talon.\n- [Create a governed agent](./first-governed-agent.md) — native runtime.'),
('- [Slack bot](./slack-bot-integration.md) — application integration guide.','- [Slack bot](./slack-bot-integration.md) — application integration guide; documented, not tested.'),
])
ed('docs-site/src/theme/DocItem/Content/index.jsx',[("'reference-library':'Reference',","'reference-library':'Reference','limitations':'Technical reference',")])
EOF
git diff > $H/talon-www-pr191.patch; cp scripts/docs-publication.json $H/docs-publication.json
node scripts/docs-publication.cjs check $TMPDIR/talon1183 | tail -1
export TALON_REPO_PATH=$TMPDIR/talon1183 TALON_DOCS_REF=274f8ee8151486a82b3b37cf23fce8621299244f TALON_DOCS_TAG=v1.18.3
node docs-site/scripts/sync-talon-docs.mjs >/dev/null 2>&1; node docs-site/scripts/validate-docs-contract.mjs 2>&1 | tail -1
cd docs-site/docs; echo "chain:$(grep -il 'evidence chain' *.md|wc -l) main-installer:$(grep -l 'main/scripts/install.sh' *.md|wc -l) bad-cmds:$(grep -l 'talon audit timeline\|talon plan list\|talon agent kill' *.md|wc -l) main-only:$(grep -l 'principals_file\|talon costs receipt\|--period' *.md|wc -l) independently-verifiable:$(grep -il 'independently verifiable\|third party can independently' *.md|wc -l)"
cd $T; rm -rf $TMPDIR/www191 $TMPDIR/talon1183
node -e "const m=require('$H/docs-publication.json');console.log('errata',m.errata.length,'sourceCommit',[...new Set(m.errata.map(e=>e.sourceCommit))].join(),'review',[...new Set(m.errata.map(e=>e.review))].join())"

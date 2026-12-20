# Quickstart migration inventory

Record for the staged migration to two canonical quickstart environments (#659), reviewed separately from the Fleet walkthrough (#661). It lists each older entry point, what would replace it, who still consumes it and what must be true before it is retired. **Nothing here is retired or deprecated by this record**: every path below keeps working, and retirement waits for replacement parity proven on a published release.

State of `main` at `de74652d` (2026-12-20). Consumers were found by searching the repository; consumers outside it (bookmarks, third-party posts, forks) are unknown for every row.

## Entry points

| Old path | Replacement | Consumers in the repository | Checks only it has | Parity proof | Notice today | Disposition | Owner |
|---|---|---|---|---|---|---|---|
| README, documentation index and Quick Start links to the v1.17.0 page `docs/tutorials/quickstart-demo.md` | [Quick Start](../QUICKSTART.md) (Fleet) | `documentation-index.md` (marked historical), `QUICKSTART.md` "After trying it" (marked historical), `tutorials/evidence-integrity-demo.md`, `explanation/copilot-cli-case-study.md` | none: no test or job reads the page | Fleet baseline: `make test-fleet-quickstart`, release verification | page banner "Historical (v1.17.0)" | **keep** the page as history; one unlabelled link corrected in this change (below) | #661 links; page #664 |
| 60-second Compose path, `examples/docker-compose/` | none equivalent yet: Fleet starts no Compose service; the Docker quickstart is planned | `ci.yml` (console Compose smoke), `release.yml` and `install-smoke.yml` (published-image smoke), Makefile `test-console-compose-smoke`, `auditor-pack`, `demo-full`, `verify-flow0`; its `mock-provider` is built by the product-demo smoke, the shortlist demo, the coding-agents demo test and two scanner stacks | positive: the console as a Compose service (pairing, reissue, restart) on development, release and published images; negative: loopback-only exposure and `TestCompose_PublishedImagePathNeverBuilds` | none | none on the directory | **keep**; de-link only after a replacement holds these checks | #664 |
| `scripts/quickstart.sh` (published-image wrapper) | itself: the same Fleet implementation in a container, a delivery method and not a third quickstart | README, Quick Start, `production-pilot.md`; `ci.yml`, `release-build-snapshot.yml`, `docs.yml`, `release.yml`, `install-smoke.yml`, `Dockerfile.goreleaser`, `release-capabilities.sh`, `pilot-acceptance.sh` | positive: the image carries the tools the pack needs; negative: refuses without a version and never fetches from `main` (`TestE2E_QuickstartScript_LocalBinary`); the first-run pin check keys on its URL | not applicable | none | **retain** unchanged, with its wrapper variables | #652 |
| `examples/gateway-minimal/` | `talon init --gateway`, `talon agents add`, a provider connectivity check ([connect an existing application](../guides/add-talon-to-existing-app.md)) | Makefile `demo-gateway` (needs a real key), `documentation-index.md` | none: generic example walkers and shellcheck only | onboarding acceptance covers the replacement commands; no run compares the two | none | **keep** until the index link is redirected and `demo-gateway` has a decision | #661 |
| `examples/gateway/` | the same commands, plus model allow and block lists as in the [Fleet walkthrough](../guides/cost-governance-by-agent.md#fleet-walkthrough) | `examples/gateway-minimal/README.md`, `guides/cost-governance-by-agent.md` §1 | none: generic walkers only | allow, block and fallback: the walkthrough, source build only | none | **keep**: a guide still links its configuration | #661 |
| `examples/fleet-ops/demo.sh` | Fleet quickstart, `talon agents`, `talon costs`, the console's AI Use Cases and Costs pages | none in documentation, Makefile or CI (one archived changelog line) | none: `TestFleetOps_Walkthrough` is independent of the script | fleet view: Fleet acceptance; attention queue and stop: the Go test | none | **candidate** for retirement once the economics path is proven on a published release | #661 |
| `generic` pack | `talon init --gateway` and `talon agents add`; policy fragments in the [policy cookbook](../guides/policy-cookbook.md) | `guides/policy-packs.md`; CLI pack list | `init_pack_test.go` (generation, no routing warnings, no unenforced settings), `init_gateway_test.go` (refused with `--gateway`) | none | none | **keep**; deprecation text only with migration instructions | #663 |
| `fintech-eu`, `ecommerce-eu`, `saas-eu`, `telecom-eu` packs | guides and policy fragments on a normal installation | `reference/configuration-installation.md` and `tutorials/first-governed-agent.md` (`fintech-eu`); CLI help for the other three | `init_pack_test.go`: listed, no routing warnings, no unenforced settings | none | none | **keep** their configuration behaviour; deprecation review pending | #663 |
| hidden `n8n` and `flowise` pack descriptors | the two approved n8n templates and [connect n8n](../guides/connect-n8n.md); nothing for Flowise | no documentation; `talon init --pack n8n` is still accepted and falls back to the default template | `wizard_test.go`: hidden from the list, `n8n` found by id | none | code comments only | **keep**: not proven unused | #666 |
| `examples/observability/` and the collector settings of `deploy/docker-compose/full.yml` | local metrics: `talon metrics`, `GET /api/v1/metrics` ([reference](../reference/gateway-metrics-api.md)) | `OBSERVABILITY.md`, `documentation-index.md`; `tests/integration/example_compose_paths_test.go`, `tests/compose_exposure_test.go` | none that runs the stack | not applicable: Talon has no OTLP exporter | README banner "Not usable with the current Talon" | **keep** the assets; de-link review; `full.yml` mounts a collector file that is not in the repository | #664 |

Retained without change: both approved n8n templates (Customer Support, `examples/n8n-refund/`; Document Processing, `examples/n8n-document-processing/`) with `scripts/n8n-templates-acceptance.sh`, `tests/n8n_*_test.go` and the `n8n-compat` workflow; local metrics and their tests; the native runtime and `talon init` modes.

## Replacement map

| Capability an old path demonstrated | Replacement on the Fleet installation or a normal one | Proof today |
|---|---|---|
| A no-key first run | Fleet quickstart | tested, published artifact (release verification) |
| One application behind the gateway | `talon init --gateway`, `talon agents add` | onboarding acceptance |
| Model allow and block lists, fallback | company and use-case lists, `fallback` chain: the Fleet walkthrough | source build `de74652d`; published archive not run |
| Provider connectivity | `talon doctor`, a first request, the provider's own count | onboarding acceptance (synthetic upstream) |
| Spend and caps | `talon costs`, the console's cost pages, the walkthrough's budget check | source build; published archive not run |
| Personal-data block | the quickstart's second request: `400 pii_policy_violation`, provider count unchanged | Fleet acceptance |
| Personal-data redaction | `pii_action: redact` on a normal installation | **not proven here**: needs an upstream that records what it received; neither Fleet stand-in does |

## Corrected in this change

- `docs/explanation/copilot-cli-case-study.md`: the "60 seconds, no API key" link led to the historical v1.17.0 page without saying so; it now leads to the Quick Start, whose no-key path is tested.

## Residuals

1. Compose path: no replacement holds its console-service and published-image checks.
2. `demo-gateway`: a Makefile target with no CI job and a real-key requirement; no decision.
3. `examples/gateway/`: linked from the cost guide's first section.
4. `examples/fleet-ops/demo.sh`: unreferenced, not retired; parity on a published release is unproven.
5. Industry and generic packs: no migration instructions, so no deprecation text.
6. Hidden descriptors: `--pack n8n` and `--pack flowise` are accepted without a template; whether anyone uses them is unknown.
7. Redaction: no existing fixture gives independent payload proof on Fleet.
8. `deploy/docker-compose/full.yml` references a missing collector file.
9. Model *warn* behaviour was not exercised.
10. External consumers of every path are unknown.

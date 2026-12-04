#!/usr/bin/env bash
# Exact governed-action smoke (#458): one deterministic, no-key run of the
# built binary through the public Action Gateway, with a counting mock
# downstream. Proves DENY = 0 dispatch; REQUIRE_APPROVAL = 0 before and 0
# after the reviewer decision, 1 after the controlled resume; exact replay
# still 1; changed payload = conflict; lost response = UNKNOWN with no
# automatic retry; restart survival; `talon audit verify --operation`
# VALID, and INVALID after a database tamper. Since #425 it also runs the
# ACME company-policy scenario: one `gateway.organization_policy.constraints`
# policy over two use cases (company DENY and approval, no weakening by a use
# case, reviewer matrix with zero dispatch, stale approval invalidated across
# a restart under a changed company rule, lifecycle verified). Since #205 it
# also runs the argument-rule scenario (TestE2E_ActionGateway_ArgumentRules):
# one typed rule form over a refund amount, a deletion count with a dry-run
# flag and a deployment environment — allow, approval and deny for each,
# company rules from talon.config.yaml, changed arguments, replay, restart.
# Since #577 it also runs the investigation regression
# (TestE2E_ActionGateway_Investigation): one denied and one UNKNOWN refund of
# the n8n reference, sent with the orchestrator's execution and workflow
# ids, investigated with `talon audit verify --operation` and the read-only
# Console alone (rule and layer, dispatch, the idempotency key the
# destination itself received, the next step, 0 denied requests next to 1
# denied governed action, tenant-scoped lookups).
#
# Independent of make test-smoke (no provider key, no Docker); also run as
# `make test-action-smoke`, smoke section 41 and a named PR CI step.
set -euo pipefail
cd "$(dirname "$0")/.."
exec go test -tags=e2e ./tests/e2e -run 'TestE2E_ActionGateway' -count=1 -v "$@"

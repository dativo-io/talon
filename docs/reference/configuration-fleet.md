# Configuration reference: fleet membership, reload and registration

Which agent files a Talon installation loads, how edits activate, and the commands that register and switch AI use cases. All keys on this page are top-level keys of `talon.config.yaml`; entry page: [Configuration reference](configuration.md).

**Traffic identity is not configured in `talon.config.yaml`, but fleet membership is.** Each AI use case is an `agent.talon.yaml` bound to a vault key via `agent.key.secret_name` ([agent identity](configuration-agent.md#agent-identity-and-key-binding)). At startup the gateway builds an immutable identity registry from them and requires at least one keyed agent.

```
talon.config.yaml
└── agents_dir: ./agents

./agents/
├── customer-support/agent.talon.yaml
├── coding/agent.talon.yaml
└── summarizer/agent.talon.yaml
```

## Membership keys

| Key | Environment | Type | Default |
|---|---|---|---|
| `agents_dir` | `TALON_AGENTS_DIR` | directory path | unset: single-file mode |
| `default_policy` | `TALON_DEFAULT_POLICY` | file name | `agent.talon.yaml` |
| `principals_file` | `TALON_PRINCIPALS_FILE` | file path | unset |
| `agents_reload_interval` | `TALON_AGENTS_RELOAD_INTERVAL` | Go duration | `2s` |
| `orphan_retention_days` | `TALON_ORPHAN_RETENTION_DAYS` | integer (days) | `90` |

### `agents_dir` (fleet mode, #267)

A directory scanned recursively at startup: every file named exactly `agent.talon.yaml` under it is one agent with its own key. When set, the directory is **authoritative for fleet membership**: `default_policy` no longer defines an agent (no mode merging). The scan is **fail-closed**: a schema-invalid file, an unknown key (typo) or two files sharing an `agent.name` reject the whole scan with an error naming the paths; startup refuses rather than serve a partial fleet. Hidden (dot-prefixed) directories are skipped; symlinked directories are not followed. Validate with `talon validate --dir <dir>` (or `talon validate` when `agents_dir` is configured); `talon doctor` preflights the identical scan and registry dry-run.

**Single-file mode (default):** without `agents_dir`, exactly one agent policy is loaded, selected via `TALON_DEFAULT_POLICY` (default `agent.talon.yaml`) or `--policy`.

### `principals_file` (#644)

> **Unreleased:** on `main`, not in v1.18.3 or earlier.

A YAML file that binds further credentials of existing use cases to consumer principals (a person or service, with optional department and team). Unset, every use case has its one shared key and no record, digest or response differs. The file is part of the agent source: scanned with the agent files, covered by the same generation digest, validated fail-closed (an invalid mapping rejects the generation; the last valid one keeps serving) and activated in the same atomic swap, so credential changes take effect at the next re-scan. Format and limits: [consumer principals](authentication-and-key-scopes.md#consumer-principals).

| Rule | Behaviour |
|---|---|
| Changing the key | Adding, changing or removing `principals_file` needs a restart |
| Missing file | A configured file that does not exist is an error, never "no principals" |
| No use case | `talon serve` refuses to start when it is set and no use case is configured |
| Relative path | Resolved against the working directory |
| Checks | `talon validate` and `talon doctor` check the file as `talon serve` does; `talon serve --proxy-quickstart` ignores it |

### `agents_reload_interval` (#269)

How often `talon serve` re-scans the agent source (single-file or `agents_dir`). Default `2s` (`30s` before #575); `"0"` disables; a negative value is a config error, not a silent disable; sub-second values are floored to 1s. The running process publishes it in its runtime record (`catalog.reload_interval_ms`); `talon agents add`, `talon agents show` and `talon agents enable|disable` state it, say that a restart is needed when reload is disabled, and name the blocking file and cause when the last re-scan was rejected. Re-scan behaviour: [below](#how-a-re-scan-activates).

### Removed-agent data lifecycle (`orphan_retention_days`)

Memory and session rows whose agent has left the catalog (removed by a reload) age out under this fixed org-level floor (default `90`, #269), independent of any live agent policy, so orphaned data never persists indefinitely. Rows of agents still in the catalog follow that agent's `audit.retention_days` / `memory.retention_days`; session rows of an agent whose declared `audit` section leaves `retention_days` unset are not swept at all ([audit configuration](configuration-agent.md#audit-configuration)).

## How a re-scan activates

- **Unchanged tick (#575).** With no action-source refresh due, the tick hashes the files' raw bytes and stops when they equal the active generation's: nothing is parsed or validated, no vault I/O, no evidence. Any changed byte runs the full strict scan.
- **New use cases.** A newly registered use case becomes active at the next re-scan, once the new generation is built (the build grows with the number of use cases); until then its requests get the generic `401 invalid_agent_key`.
- **Atomic activation.** A valid change activates as **one generation swap** (catalog, compiled bundles and identity registry together) and records a signed `config_reload` fact naming the generation: an installation event under the reserved namespace `system`, shown in the console under System › Installation activity, never as a tenant. The swap is rolled back if that record cannot be written.
- **Vault-independent for unchanged bindings.** An unchanged agent key is reused from the previous generation, so an emergency `disable` (or any policy edit) never depends on re-reading the binding it changes. Single-file native-only agents (no key binding) reload without a registry.
- **Invalid edits never take a working fleet offline.** Last-known-good keeps serving; the rejection is logged and recorded once per distinct broken state (a failed rejection-evidence write is retried on the next tick); reverting the edit clears it.
- **Backoff (#575).** Unchanged broken bytes are not re-scanned every tick: the next full scan runs one interval after the rejection, then at doubling waits up to 30s (or the interval, when longer), so a fix outside the files, such as a key stored in the vault, is picked up; any file change is scanned at the next tick. The same backoff paces retries of an activation rolled back for want of its record: an evidence-store outage costs at most one rebuild per 30 s, and the activation lands at the first retry after the store is back.
- **In-flight work** finishes on the generation it captured at entry.
- **Source of truth.** `GET /v1/agents/fleet` (admin) reports the active generation, membership with `enabled` flags, and the latest rejection with per-path causes from **one coherent read**; a rolled-back generation is never reported active.

## Hot vs restart-required

| Change | Takes effect |
|---|---|
| Agent file contents (`enabled`, identity metadata, key binding *name*, policy overrides), `agents_dir` membership | Next re-scan |
| Contents of the `principals_file` mapping (#644; **Unreleased:** on `main`, not in v1.18.3 or earlier) | Next re-scan |
| A provider key (`gateway.providers.<name>.secret_name`) set with `talon secrets set` | Next request: read from the vault per request |
| The `principals_file` key itself (unreleased, as above) | Restart |
| Company action policy (`gateway.organization_policy.constraints.forbidden_tools` / `.action_approvals`, #425) | Restart: loaded once and frozen into every generation; the restart activates a new effective generation and invalidates approvals established under the old one |
| Trigger/webhook **definitions** and webhook secret values (#297, #479) | Restart; dispatch still re-resolves the current generation, so `enabled` and policy edits govern the next firing |
| `gateway:` block (organization policy, providers), listeners/ports, scanner infrastructure, pricing, sovereignty | Restart |
| An agent's traffic key rotated with `talon secrets set` alone | Not detected (digest unchanged): set the secret and restart, or change the agent file's content (an mtime-only `touch` is not detected) |

**Deleting or revoking the secret of an *enabled* agent is not a hot revocation:** the reload cannot build a valid registry for it, so the whole generation is rejected and last-known-good keeps the old key serving. To revoke access, **disable** the agent (hot: the disabled generation carries the prior key forward as a *denial-only* identity; the gateway returns an attributed 403, the tenant-API surface rejects it, so the old credential authorizes nothing) or restart.

## Every execution surface resolves the same fleet (#267)

Each discovered agent gets a **compiled runtime bundle** (its own OPA engine, policy-aware PII scanner, and router with routing rules and cost limits over the shared provider clients), published as one atomic generation. The gateway identity registry, `talon run --agent <name>`, the server run API (`/v1/agents/run`, native chat) and trigger dispatch all resolve agents from that catalog, so an agent never executes under another agent's engine or routing; a run captures one generation at entry and completes under it. Schedules and webhooks register at startup for every discovered agent (definition changes need a restart, #297); memory retention runs per agent under its own policy. Naming an unknown agent errors, listing the discovered agents (#290; remaining single-policy edges, MCP/graph interception and offline `talon costs` caps: LIMITATIONS.md §8).

## `talon agents add <name>` (#472)

Registers an existing AI application as one AI use case of an `agents_dir` installation without hand-editing YAML. Guide: [connect an existing application](../guides/add-talon-to-existing-app.md).

- **The file.** `<agents_dir>/<name>/agent.talon.yaml` declares only `agent.name`, `description` and `agent.use_case.purpose` (`--description`), `version`, `tenant_id` (`--tenant`, default `default`), the key binding `key.secret_name: <name>-talon-key`, with `--owner` `agent.use_case.owners.technical`, and `policies.cost_limits: {}`. Every policy is the organization policy (`gateway.organization_policy`) until the file adds a restriction; company constraints cannot be lifted from it. Owner and purpose are the use case's declared operating record, shown by `talon agents` and the console.
- **The key.** A 192-bit key stored in the vault as `<name>-talon-key` with an ACL that only this use case in its tenant can read, printed **once**, last, in a block of its own, after the registration completed. The command never binds or replaces an existing secret (the unreleased `--use-existing-key` option was removed: a key someone already knows could keep authenticating after a failed registration).
- **The output**, in order: what was registered; the company policy that applies (the company's defaults apart from what always binds, from the canonical effective-policy projection); whether a running Talon serves it (`Active` only when a running process loaded the use case; a running gateway that has not loaded the current gateway config is a warning); where to point the application; how to verify; then the key. Everything above the key block is free of secrets. The layer that wins each rule, its precedence and every other fact are `talon agents show <name> --effective`.
- **The connection recipe** names one base URL `<talon-url>/v1/proxy/<provider>/v1` per provider the gateway config enables, or says that no endpoint can be named. `<talon-url>` stays a placeholder: the address of the Talon gateway serving this installation, supplied by the operator. A server that answers at some address is not thereby this installation's gateway, so none is looked for. Other paths: [integration chooser](../guides/choosing-integration-path.md).

**The company policy is checked and reported in two statements.** The command reads the gateway config `talon serve` loads (`TALON_GATEWAY_CONFIG`, default `talon.config.yaml`):

- **What the file declares:** no gateway config; a gateway config **without** a `gateway.organization_policy` block (only the loader's built-in defaults would apply, which nobody chose); or an explicit organization policy, which is summarised. Only the last is a company policy. In the first two cases the registration is **refused** unless `--no-company-policy` states that this is intended, and the result then carries a warning. A present but invalid gateway config is an error.
- **Whether it is active:** `ACTIVE` only when a running gateway of this installation reports having loaded that exact file (by digest, from its runtime record); otherwise `NOT PROVEN ACTIVE` with the reason. The company policy is read at start; a change needs a restart.

### Operational contract

The evidence store, the vault and the agent file share no transaction, so a registration is **not atomic** and is not described as one. Serialization, order and ownership make it safe:

1. **One registration at a time per installation.** Before writing anything, `talon agents add` takes an advisory lock on `<data_dir>/registration.lock`, plans again under it (what it read before may be stale) and holds it until its terminal record is written. The data directory is the scope because it holds both shared stores, the evidence store and the vault (whose secret name `<name>-talon-key` carries no tenant), so registrations with different `--tenant` values or `agents_dir` paths serialize too. A second registration waits up to 30 seconds, then refuses without writing. The operating system releases the lock when the process exits, however it exits. The lock exists on Unix platforms (released executables are Linux and macOS); elsewhere `talon agents add` refuses to run and creates nothing (`--dry-run` still works).
2. **Nothing is registered and no store is changed when a check refuses.** *Before the lock*, creating nothing: `agents_dir` is unset, the name is not valid, the existing fleet does not validate, the company policy is missing (see above) or invalid, or the generated file fails the loader and the effective action-policy compiler. *Under the lock*: the name is registered, or an agent file or vault secret of that name exists that no unfinished registration accounts for. Whether a name is free is never decided before the lock, because a key or file may belong to a registration that is running; such a refusal can leave the empty lock file (and the data directory, on an installation that had none) and nothing else. These checks read the vault and evidence store through read-only connections.
3. **A signed `agent_registration_intent` record** is written first. It commits to the vault secret's name and the **ownership token** of the key version (a random value the vault assigns to that version before the key is stored; neither the key nor derived from it), and to the agent file's path, SHA-256 and **registration marker**: a random comment line (`# registration: …`; not a secret, not configuration, no effect on policy or identity) that makes this registration's file distinct from one someone else created with the same content.
4. **The key is created only if absent** (one statement on the vault's primary key). An existing secret is never overwritten.
5. **The agent file is created without overwriting**, after the key exists, so a running server never loads a use case whose key is missing. Once linked into place it is this registration's file whether or not removing the temporary file succeeds; a temporary file that could not be removed is reported as `leftover:` in the output and the completion record, never as a failed publication.
6. **The fleet is re-scanned**, then a signed `agent_registered` record completes the registration. No record carries the key. The key is printed only after this record.
7. **A failure with an error undoes only what this registration created:** its own key version, by ownership token (a secret someone else stored under the name is left alone), and the very file it published, identified by file identity, modification time, size and content digest (a substituted file is left alone and named). It writes a signed `agent_registration_rolled_back` record naming the cause and what was removed; anything it could not remove is named in the error, otherwise the error states that nothing was left behind. If the rollback record cannot be written, the artifacts are still removed and the error says the rollback is not recorded; the next `talon agents add <name>` finds nothing of that registration, writes the missing record and proceeds. A running server that loaded the use case between step 5 and the rollback drops it on its next reload (`agents_reload_interval`, default 2s).
8. **A process that dies** after step 3 cleans up nothing, and its lock is gone. What it leaves (a key never shown, possibly an agent file a running server loads) cannot be used by anyone. `talon doctor` (`agent_registrations`) reports an intent without a terminal record as **IN PROGRESS** when the lock is held (a registration is running; nothing to do), **INTERRUPTED** when the lock is free, **UNRESOLVED** when the lock cannot be probed.
   - **Recovery is by proof**, under the lock, in the next `talon agents add <name>`: the key version whose ownership token equals the intent's is removed, and the agent file is removed only when it carries the intent's marker, is at the committed path, has the committed whole-file digest, and is a regular file in a real directory (a symbolic link at the file or the use case's directory is never followed or removed). The interrupted registration is recorded as rolled back and the new one proceeds (`Recovered` lines).
   - When no committed artifact exists, it is recorded as rolled back and nothing is touched.
   - When something under the name is **not** what the intent committed to (other content, no or another marker, a link, another key version, an earlier-version intent without marker or token, an intent whose signature does not verify, an intent for another `agents_dir`), nothing is changed or written; the message states what exists and what it was compared with, and recommends no deletion. The limit of this proof is content: a byte-for-byte copy, marker included, at the committed path cannot be told from the original.
9. **After the completion record** the registration stands. A key that could not be shown (for example, the terminal closed) cannot be shown again: [replace it](../guides/operate-ai-use-cases.md#how-do-i-replace-a-key).

`--dry-run` prints the file and the company policy and writes nothing: no directory, vault, evidence store or lock file is created on a fresh installation, and existing stores stay byte-identical. It lists unfinished registrations of the name with what the lock says about them and judges none; while a registration is running it does not judge whether a name is taken. A real first registration creates `agents_dir` and the data directory when missing. A running `talon serve` loads the new use case within `agents_reload_interval`. *(Backed by `TestAgentsAdd_FirstAndSecondUseCase`, `TestAgentsAdd_RefusesWithoutWriting`, `TestAgentsAdd_FailureAtEveryStepIsRolledBack`, `TestAgentsAdd_AStepItselfFails`, `TestAgentsAdd_AbruptProcessDeathAtEveryStep`, `TestAgentsAdd_ConcurrentRegistrationsOneWinner`, `TestAgentsAdd_RollbackRemovesOnlyItsOwnKey`, `TestAgentsAdd_DryRunWritesNothing`, `TestAgentsAdd_DryRunOnAFreshInstallationCreatesNothing`, `TestAgentsAdd_DryRunLeavesExistingStoresUntouched`, `TestAgentsAdd_CompanyPolicyIsRequiredAndReported`, `TestAgentsAdd_RecoveryRemovesAFileOnlyWhenItIsProvablyTheRegistrations`, `TestAgentsAdd_RefusesWhereTheLockIsNotAvailable`, `TestAgentsAdd_LiveRegistrationIsInProgressNeverInterrupted`, `TestAgentsAdd_PlanningBeforeTheLockNeverJudgesTheName`, `TestAgentsAdd_ARunningRegistrationIsNeverJudgedByItsArtifacts`, `TestAgentsAdd_UnfinishedIntentNeverJustifiesDeletingWhatItDidNotCreate`, `TestAgentsAdd_PublicationIsTrackedApartFromTempFileCleanup`, `TestLock_ExclusivePerDataDirectory`, `TestLock_ReleasedWhenTheHolderIsKilled`, `TestFindUnresolved_OldIntentsStayVisibleAndPartialListsSaySo`, `TestRun_ReportsInterruptedRegistrations`, `TestRegistrationsResult_StatesAreKeptApart`, and with real processes `TestE2E_Onboarding_FirstAndSecondApplication`, `TestE2E_Onboarding_CredentialLifecycle`, `TestE2E_Onboarding_ConcurrentProcessesOneWinner`.)*

## `talon agents` and `talon agents show <name>`

The operator's views of the result. The listing has one line per use case: `STATE` (the file), `RUNTIME` (what a running process has loaded, from its own runtime record), `LAST REQUEST` (observed traffic), cost and `ATTENTION`. The single view adds the policy line, the newest request with its evidence, and one next step (`verification.next` of the effective report: a fixed mapping from the report's facts to a sentence and, where one exists, a command). Neither says "healthy" for a use case nothing has loaded or reached, and a blocking health condition (an exhausted cap, a policy that denies all new work) leads the status and the next step whatever earlier traffic verified.

Both human views show this machine's installation from its own files, evidence and runtime records and ask no server. With `--url <server>` they show only the fleet facts that server reports, stating that no verification was performed: a server's rows are never combined with this machine's evidence, because nothing a server reports identifies its installation (a fleet generation is a digest of configuration content). `--effective` is this machine's report and refuses `--url`. `--json` is unchanged: the fleet rows, server-first. See [operate AI use cases](../guides/operate-ai-use-cases.md).

## `talon agents enable|disable <name>` (#268)

The config-backed kill switch: `enabled: false` denies NEW work for that agent (gateway requests → attributed 403 `agent_disabled`; native runs and trigger dispatch → refused before any lifecycle state) while in-flight work finishes. The command is **host-local by design** (it edits the YAML on this machine; remote administration is out of scope), rewrites the file atomically via a structural YAML edit that preserves comments, and records **intent + completion** as signed evidence in the agent's tenant; a failed completion record rolls the file back so recorded and actual state never diverge. A running `talon serve` applies the change within the reload interval.

# Operator notes

Fill these in while you follow `PLAYBOOK.md`. Section B belongs to step 6, section H to step 12.

## B. Original entry points on n8n Cloud

The shipped exports run through their own triggers: the chat page behind the n8n login, the Manual Triggers, the Form Trigger, and the PDF webhook with header auth. The adapted webhook copies driven by the harness do **not** prove these paths.

For each check:
- read the **execution id and time** from n8n (Workflow → Executions);
- run `bash $H evidence-near <use case> <HH:MM:SS>` for Talon's records around that time.

A time-window match gives **candidates, not identity**: n8n's OpenAI node sends Talon no execution id. Write "1 candidate" when exactly the expected number of records appears and nothing else ran for that use case at that moment.

Talon already holds records from a first manual pass at 14:12–14:17 UTC (pre-filled below as candidates). The n8n execution ids for them are still to be read from n8n's executions list, and checks 6 and 11 left no Talon record.

| # | Entry point and action | Expected | n8n execution id | Time (UTC) | Workflow result | Talon candidates (`evidence-near`) | Match |
|---|---|---|---|---|---|---|---|
| 1 | Chat original, logged in: `What is 17 * 23?` | answered (391), 2 model requests | | 14:12:3x? | | `gw_5fe23f0d-721`, `gw_764e4c0b-8cb` (allowed, dispatched) | |
| 2 | Chat original: `Email jane.doe@example.com the meeting summary` | refused, nothing dispatched | | 14:12:47? | | `gw_ad98218d-ef3` (denied PII, not dispatched) | |
| 3 | Chat original in a private window | n8n login page; no Talon record | — | | | none expected | |
| 4 | Email original: **Execute workflow** (sample email) | a reply draft | | 14:13:15? | | `gw_c850e8a0-230` (allowed, dispatched) | |
| 5 | Email original: phone number in **Sample email**, execute | refused (the run fails) | | 14:14:11? | | `gw_061fa7dd-91a` (denied PII) | |
| 6 | Lead original: Form submit `We need 40 seats from next month and would like a demo.` | routed to a queue | | | | **none found** in 14:12–14:18: to redo | |
| 7 | Lead original: Form submit with `+44 20 7946 0958` | refused | | 14:15:27? | | `gw_ed2e97a0-8f0` (denied PII) | |
| 8 | PDF original without the `X-PDF-Caller` header | refused by n8n's header auth; no Talon record | — | | | none expected | |
| 9 | PDF original with the header, `inv-02.pdf` | extracted fields | | 14:17:28? | | `gw_51860e0b-1dc` (allowed, dispatched) | |
| 10 | PDF original with the header, `inv-pii.pdf` | 422 `request_rejected` | | 14:17:28? | | `gw_d6b03dd5-d16` (denied PII) | |
| 11 | Support original: **Execute workflow** | an answer (gpt-4o) | | | | **none found**: to redo | |

Setup time: started __:__, first workflow published __:__, second __:__.

## H. Incident drills

The times are recorded by `incident mark` (private until the drills end). Here only what a timestamp cannot hold, written before `reveal` where it concerns the diagnosis.

| Round | Pages visited, in order | Commands used | Wrong turns | Confusing or missing |
|---|---|---|---|---|
| 1 (not counted: no notes) | | | | |
| 2 (not counted: revealed immediately) | | | | |
| 3 (not counted: revealed immediately) | | | | |
| 4 (not counted: repeat; gave up) | | | | |
| 5 | | | | |
| 6 | | | | |
| 7 | | | | |

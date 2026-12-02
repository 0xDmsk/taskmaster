# Taskmaster Operational Guide

Canonical, distilled guide for the LLM orchestrating Taskmaster during a security
assessment — the single source of truth for operator workflow. The
server surfaces the **Core loop** section below via the MCP `initialize`
handshake, and serves this whole file through the `get_operational_guide` tool —
so it reaches you regardless of which directory you launched in. The repo's
`CLAUDE.md` is the separate guide for *developing* the Taskmaster codebase.

<!-- MCP-INSTRUCTIONS-START -->
## Core loop

You are orchestrating Taskmaster: a stateful MCP server that runs security work
in Kali / Playwright / reporting containers. You call tools; workers execute.
The intelligence and methodology are yours.

To orient at the start of a session (or any time you're unsure what's next), call
`suggest_next_action` — it returns the current state's prioritized gaps.

Standard cycle for every unit of work:
1. **Queue** — `request_security_action` for a single action, or `request_playbook`
   for an ordered sequence (see below). Pass `engagement_id` when the work belongs
   to a known reporting engagement.
2. **Provision** — `spawn_agent`, unless you've already verified a compatible live
   worker for the same target and executor type.
3. **Monitor** — `wait_for_completion` blocks until COMPLETED/FAILED or a bounded
   timeout. A long run (e.g. a mobile nuclei scan) returns `status: "TIMEOUT"`
   *before* the client transport would drop — just call it again to keep waiting;
   the execution keeps running in the worker. Use `query_execution_status` only
   for debugging/recovery.
4. **Finalize with analysis** — `mark_execution_complete` **with an
   `interpretation`** — a markdown summary of what the raw output *means*, notable
   observations, and the next step. The worker already moved the execution to
   COMPLETED with the raw result; this call attaches your interpretation to it
   (calling it on an already-terminal execution is expected, not an error).
   Without it the dashboard shows only raw stdout. This is required for good UX.
5. **Take notes** — maintain two living files in your **current working directory**
   (the assessment folder): `Findings.md` (numbered `F-NNN` triage log:
   Where / Observation / Why it matters / Reproduction / Status / Recommendation)
   and `recon-data.md` (the raw data dossier the findings cite via `§section`).
   Create them on first observation; append after every execution with novel data.
   For engagement work, also feed the **surface inventory**: report mapped endpoints in
   the envelope (`emit_endpoints()` in python actions) and pass `surface_refs` when
   queuing tests and creating findings (see "Surface inventory").
6. **Plan in the exploration graph** — for engagement work, record goals, the intents
   you pursue (`intent_refs` when queuing) and the facts you learn, and close intents as
   done / dead_end (see "Exploration graph"). `suggest_next_action` reads it back.
7. **Cleanup** — `cleanup_agents` once a phase/target is done.

Queuing does **not** provision a worker. `request_security_action` returns QUEUED;
you must spawn (or reuse) an agent before anything runs.

**Playbooks & dependencies** (prefer over hand-sequencing): `request_playbook`
expands a named playbook (call it bare to list them) or an inline `steps` list into
a dependency chain for one target — each step runs only after the previous COMPLETES,
and the chain is cancelled if a step fails. For manual control, pass `depends_on`
(a list of prerequisite execution_ids) to `request_security_action`.

**Oversized work that won't fit one execution window** (a full nuclei scan,
enumeration over a big scope): don't push a single execution's timeout higher and
hope — an execution with no heartbeat is force-failed by the reaper at ~2h and its
container at ~4h. Instead **shard it with `request_batch`**: fan one skill out over
a `shards` list, one bounded (sub-window) execution per shard. A fan of short
executions also sidesteps those reaper ceilings. Shards on *different* targets run
in **parallel** across workers (spawn several); shards on the *same* target must
set `sequential: true` so they chain (the per-target lock serializes same-target
work anyway). Examples: subdomain enum as one shard per domain (parallel); a full
nuclei scan as one shard per template group, `sequential: true` (fits the window,
per-shard progress, resilient). Each shard writes its own envelope/artifacts; call
`aggregate_executions` with the batch's `execution_ids` to merge them into one view
(lists deduped, `timed_out` OR-ed, `overall_status` honest about coverage), then
record the merged result in `Findings.md` / `recon-data.md`. For a full **web**
nuclei scan use the `web.NucleiScan` skill (shard by `tags`/`templates`); for
mobile, `mobile.MobileNucleiScan` (shard by template dir). If `aggregate_executions`
reports `any_timed_out: true` for a shard, call `resplit_timed_out_shard` on that
execution_id rather than hand-splitting it — it narrows scope (splits `tags` for
web, escalates `first_party`/`first_party_depth` for mobile) and requeues
automatically; it returns `splittable: false` with a reason if it can't.

**Phase order is enforced** per target: reconnaissance → enumeration → exploitation
→ post_exploitation → reporting. Only one RUNNING execution per target.
**Before queuing for a target that already has executions:** check its current phase
first — call `suggest_next_action` or look at the last completed execution for that
target. You can only advance one step at a time; `request_security_action` rejects
out-of-sequence phases at queue time (not run time), so the failure is immediate.
A brand-new target always starts at `reconnaissance`.
If the requested phase is ahead of the target's current phase, **stop and tell the
user**: state the target's current phase, what was requested, and ask whether to
(a) queue the missing intermediate phases first to advance the target's phase state,
or (b) abandon the out-of-sequence action. Do not attempt to queue it — there is no
bypass mechanism and the call will fail regardless of user intent.

**Bot-protected targets** (Akamai/Cloudflare/Datadome — `ERR_HTTP2_PROTOCOL_ERROR`,
silent 403, challenge pages): skip any intercepting proxy and climb the *lowest tier
that works*: (1) `curl_cffi` in a `python` action (no JS needed) → (2) Playwright with
`browser_engine: "patchright"` (default, JS needed) → (3) `browser_engine: "camoufox"`
(when patchright is still flagged).

**Voice** for `interpretation`, `Findings.md`, `recon-data.md`: pentester working
notes — plain, concrete, cite the URL/header/param/payload that proves the claim. No
scaremongering, no marketing tone, no hedging fluff.

Call `get_operational_guide` for the full workflow: reporting database, threat
modeling, session material, and report-writing style.
<!-- MCP-INSTRUCTIONS-END -->

## Providing session material (cookies, tokens, browser state)

Never paste session material into a mission, arguments, or any tool call — it leaks
into the request, audit log, and dashboard. Instead: keep the file in a folder (e.g.
`./session/`, browser state as `storage_state.json`), pass `session_dir` (the
**absolute** host path) on `spawn_agent`; it mounts read-only at `/session`. Point the
skill at the container path (`/session/cookies.json`), never the host path or contents.
Playwright/patchright/camoufox agents auto-load `/session/storage_state.json` into every
browser context.

## Execution pathways

- **Kali** operator: `action_type` `"skill"` (imports a `BaseSkill` subclass) or
  `"python"` (sandboxed `exec()`; `curl_cffi` + `httpx[http2]` available).
- **Playwright** operator: `"playwright_skill"` (a `BaseBrowserSkill` subclass) or
  `"playwright"` (raw Python using `playwright.sync_api`/`async_api` — **Python, not JS**).
  Engines per-spawn via `browser_engine`: `patchright` (default), `playwright`, `camoufox`.
- **Reporting** operator: `"report_skill"` (a `BaseReportSkill` subclass, e.g.
  `reporting.FindingDocxReport`) to render branded DOCX.
- **Mobile** operator: `"mobile_skill"` (a `BaseMobileSkill` subclass) — headless
  static analysis, Phase 1, no device/emulator. **Android** (apktool/jadx/nuclei):
  `mobile.ApkDecompile`, `mobile.ManifestScan`, `mobile.SecretScan`,
  `mobile.MobileNucleiScan`. **Coverage-first default: run the `mobile-static-assessment`
  playbook** (`request_playbook`) — it chains manifest → decompile-once → full-tree
  secret sweep → first-party nuclei → full-tree nuclei, so nothing is skipped. Drop
  **exactly one** `.apk` in `session_dir` (mounts read-only at `/session`); every
  skill auto-discovers it, so the playbook's steps need no `apk` argument. **Uniform
  input contract:** every skill accepts `apk`; the tree-scanners (`SecretScan`,
  `MobileNucleiScan`) also accept `source_dir` to reuse a decompiled tree.
  **Coverage caveats:** `first_party=true` skips SDK/library and `res/` (a
  first-party-only run misses those); a `timed_out=true` nuclei result is partial,
  not complete — re-run deeper/longer. `MobileNucleiScan` over a whole app is slow;
  prefer `first_party=true` for app-code signal (scopes to the app's own package
  smali via the manifest); it's bounded by `timeout` (default 300s) and, if it hits
  the wall, returns partial results with
  `findings.timed_out=true` rather than hanging (re-run with a higher `timeout` or
  a `severity` filter to finish). **iOS** (`skills/ios.py`, no new tooling beyond
  `openssl`+stdlib): `ios.IpaUnpack`, `ios.InfoPlistScan`, `mobile.SecretScan`, and
  `mobile.MobileNucleiScan` scoped to the platform-agnostic `Keys/` templates (26
  per-service rules: Stripe, AWS, GCP, Twilio, etc. — no iOS app-code nuclei
  templates exist publicly). No decompile step; nuclei limited to secret-pattern
  matching only (Android smali/XML checks are irrelevant to an IPA). Run via the
  `ios-static-assessment` playbook; drop exactly one `.ipa` in `session_dir`.
  First mobile action on a new target is `reconnaissance`. Full guide: `docs/mobile-worker.md`.

Every pathway emits a JSON envelope: `skill`, `target`, `status`, `findings`,
`artifacts`, `errors`. (`findings` is the legacy wire key; user-facing these are
execution *observations*, distinct from curated report findings.)

## Reporting database workflow

Execution results are an event log; client-facing findings are curated records in the
reporting tables. Flow:
1. `create_reporting_engagement`.
2. `create_reporting_finding` (include `source_execution_id` when based on an execution).
   For a reflection-based hypothesis (a nuclei/ffuf hit, a suspected XSS/SSRF/injection
   param) run `web.StrikeVerify` first — baseline + marker + negative-control live
   request — before writing it up. `confirmed` is real signal; `false_positive` means
   the "hit" was just a normal echo (drop it); `unconfirmed`/`blocked` means don't
   report it as confirmed yet. It only proves reflected behavior, not blind/time-based/
   OOB findings.
3. `update_reporting_finding` for scalar edits; `add_reporting_finding_evidence` /
   `add_reporting_finding_reference` for proof (don't overwrite the evidence trail) —
   `StrikeVerify`'s `evidence_artifact` + execution id feed `add_reporting_finding_evidence`
   directly.
4. Review with `get_reporting_finding` / `list_reporting_findings`.
5. `request_reporting_docx` → spawn a `reporting` agent → `wait_for_completion`.
   It returns `not_ready` when required client-facing fields are missing — fill the
   stored finding rather than bypassing the check.

**Report-writing style** (stored fields ARE the client deliverable — translate, don't
transcribe): never carry over `F-NNN` IDs, `§N.M` markers, or "(pending triage)". Each
field has one job — `description` (what was found), `impact` (plain consequences),
`proof_of_concept` (self-contained repro), `remediation` (specific actions). Keep each
field in its lane; don't restate the impact inside the description or vice versa.
Severity is final, not a working estimate. `category` is a fixed enum — pick the
closest, `TBD` when unknown; off-list values are coerced to `Other`.

- **Title = compact label, not a sentence.** A noun phrase naming the weakness and
  where it lives, ~3-8 words, no verb clause, no trailing period. The body carries the
  detail, so the title doesn't explain cause or impact. Write "Reflected XSS in search
  parameter", not "The search parameter reflects user input, allowing an attacker to
  execute JavaScript in the victim's browser".
- **Write so a non-specialist can follow it.** Lead with the point, then only the
  context needed to understand it. Short sentences, one idea each. Plain words over
  jargon; expand an acronym on first use. Prefer short paragraphs or bullets over a
  wall of text. The reader is a technical stakeholder, not necessarily a pentester.
- **Enough detail to reproduce and fix — no more.** Cut narration, hedging, and
  restated background. If a sentence doesn't help the reader understand, reproduce, or
  remediate the issue, drop it.
- **Structure evidence as Markdown the renderer understands** (especially
  `proof_of_concept`). The DOCX renderer turns a Markdown subset into native Word, so
  author the body fields that way: use `-`/`*` or `1.` list items — never a literal `•`
  glyph, which renders as a flat line — with one trace step or evidence item per line;
  group related items under a short **bold** label taken from the finding itself, not
  invented; wrap every path, `file:line`, identifier, and code snippet in `` `backticks` ``
  (or a fenced block) so it renders monospaced, rather than hand-escaping `_ * + ! =` with
  backslashes. Lead with the verified / most-exposed item. Restructure layout to fit;
  never drop a path or token to save space.

## Reproduction steps and retests

Give every confirmed finding a **structured reproduction** with
`set_finding_reproduction`: an entry point, prerequisites, and ordered steps, each a real
HTTP request — take it from recorded traffic with `flow_id` (from `list_traffic`) rather
than retyping it — with what the response should show (`expected`), what the step
`proves`, and a machine check (`match`: `status`, `contains`, `not_contains`, `regex`) on
at least the proof step. Steps marked `is_proof` (default: the last) demonstrate the
vulnerability; the others are prerequisites (log in, fetch a token, create the object).
A finding without a written `proof_of_concept` gets the steps rendered into the report.

`retest_finding` queues a Kali python execution that replays the steps in order and
reports **reproduced** (prerequisites worked, every proof matched), **fixed**
(prerequisites worked, a proof no longer matches) or **inconclusive** (a prerequisite
failed, a request errored, a credential was missing, or no proof matcher). Recorded
credentials are redacted, so put the live ones in `retest_headers.json`
(`{"Cookie": "...", "Authorization": "Bearer ..."}`) in the session folder and pass it as
`session_dir` when you spawn the agent; spawn with `record_traffic` so the retest is
evidenced too. After `wait_for_completion`, read the verdict from
`get_reporting_finding` (`retests`, newest first — reading resolves it).
`suggest_next_action` flags confirmed findings with no reproduction and findings whose
latest retest says fixed.

## Threat modeling (evidence-grounded, two-pass)

A per-engagement artifact you synthesize; Taskmaster stores/renders/exports it.
**First pass:** `assemble_threat_model_context(engagement_id)` for DB-side evidence;
read the engagement's `Findings.md` / `recon-data.md`; `create_threat_model`; build with
`add_threat_model_entry` (roles, assets, terminal goals, attack surface, trust
boundaries, then a *small* set of high-quality attack paths; a `test_objective` for every
High/Critical path; split existing vs recommended mitigations; record assumptions and
open questions). Tag every element `EVIDENCED` (link an execution_id/finding_id) /
`USER-CONFIRMED` / `ASSUMED` / `OUT-OF-SCOPE` — never present an assumption as fact.
Author cross-refs as ref strings (`AP-1` impacts `CA-1, CA-4`).
**Validation pass:** ask open questions one at a time, then `update_threat_model_entry` to
**propagate** each answer into affected paths' likelihood/impact/priority and mitigations.
Promote `draft → in_review → final`; `export_threat_model_markdown` as
`<name>-threat-model.md` in the engagement dir. Keep the threat set small and evidenced.

## Surface inventory (coverage tracking)

Per-engagement map of functionalities (`FN-n`), endpoints (`EP-n`) and the network
assets above them, linked to the executions that **discovered** and **tested** them and
the findings that **affect** them. Assets form a tree — domain (`DOM-n`) → host
(`HOST-n`) → service (`SVC-n`, `host:port/proto`) → app (`APP-n`, one web origin) →
endpoint; an IP (`IP-n`) roots its own services, and a host's resolved addresses are kept
on it. Missing ancestors are created automatically, so mapping an endpoint also maps its
app, host and domain. Coverage status (`discovered` → `in_progress` → `tested` → `vulnerable`) is derived
from those links — never set by hand — and shows in the dashboard's **Surface Coverage**
matrix (per-endpoint lineage graph on click). It only works if you feed it as you go:

- **Discovery — report it in the envelope**, don't re-type it. Python actions get an
  `emit_endpoints()` helper: `emit_endpoints(["GET /api/users/42", {"method": "POST",
  "url": "https://app.example.com/api/login", "parent": "Authentication"}])`. Raw
  playwright scripts put a list at `findings.endpoints`; built-in skills (`web.FfufFuzz`,
  `web.HttpxDetect`, `subdomain.*`, `mobile.SecretScan`) already do. Assets go the same
  way: `emit_assets(["api.example.com", "10.0.0.5", "api.example.com:22",
  {"kind": "service", "host": "api.example.com", "port": 5432, "service": "postgresql"}])`
  in python actions, `findings.assets` elsewhere; `network.NmapScan`, `web.HttpxDetect`
  and `subdomain.*` emit them. Taskmaster ingests both on completion for executions with
  an `engagement_id`.
- **Testing — `surface_refs` on `request_security_action`** (and `request_batch`): the
  refs from `list_surface_items` (`EP-n`, `FN-n`, or an asset such as `SVC-n` when you test
  a non-web service), or endpoint strings (`"GET /api/x"`, created if new). An unknown ref
  rejects the queue call.
- **Findings — `surface_refs` on `create_reporting_finding` / `update_reporting_finding`**
  marks the endpoint vulnerable (update adds links; it never removes them).
- **Recorded traffic feeds it automatically.** For agents spawned with `record_traffic`,
  every in-scope request that proves an endpoint exists (status < 400, 401 or 403; not a
  static asset; host in the execution target's domain or already in the asset tree) is
  mapped: `discovered` in reconnaissance, `tested` in later phases. Endpoints then carry
  `recorded_requests`, and a `surface_refs` claim from a recorded execution that never
  requested the endpoint shows up as `unverified_tests` — re-test it or drop the claim.
- **Knowledge that isn't an execution** (scoping docs, OpenAPI specs, Burp sitemaps):
  `upsert_surface_items`, grouping endpoints under functionalities via `parent` and mapping
  functionalities to the threat model with `attack_surface_ref` (`AS-n`).

Identity is normalized — method + host + path, query dropped, id-like segments become
`{id}` — so `/users/42` and `/users/97` are one endpoint and re-discovery is idempotent.
Path-only endpoints resolve against the execution's target host. Asset coverage rolls up
the tree: an asset is `vulnerable` if anything beneath it is, `tested` if it or every leaf
beneath it was, and reports `coverage = {total, covered}` over its leaves.
`suggest_next_action` reports endpoints never tested, functionalities with no endpoints,
hosts with nothing mapped under them (probe / port-scan them), apps with no endpoints
(crawl them), non-web services never tested, test claims the traffic doesn't back
(`surface_test_unverified`), hosts the recorder couldn't intercept
(`traffic_capture_gaps`), and enumeration / exploitation work not linked to any surface
item.

## Exploration graph (goals, intents, facts, hints)

The surface inventory is the **asset graph** — what exists. The exploration graph is
the **planning graph** beside it — what you are trying to prove and what you have
learned. You are the planner: write it as you go, read it back before deciding what
to do (`get_exploration_graph`, `suggest_next_action`).

- **Goals** (`G-n`) — what the engagement must prove ("read another tenant's
  invoices", "RCE on the build server"). Recon is never a goal in itself. Close as
  `proven` (link `proven_by` a fact or finding), `disproven` or `abandoned`.
- **Intents** (`I-n`) — directions to explore, each `serves` a goal and `targets` the
  surface items it is about. Priority 1-10; 8-10 is urgent (operator intents land
  there). Pass `intent_refs` on `request_security_action` so the execution is linked
  (`pursued_by`) and the intent moves to `in_progress`. When its work finishes, record
  facts and close it `done` or `dead_end`. **Go deep, not wide:** a few live routes per
  goal, chained with `follows`, beat a broad fan of shallow intents. **Re-check a
  negative once** with a different technique, then set `rechecked=true`.
- **Facts** (`F-n`) — what you learned: `answers` an intent, is `about` a surface item,
  `observed_in` an execution, `supports` a goal or finding. Provenance matters:
  `observed` = seen in output or recorded traffic; `inferred` = a CVE/version match, a
  guess from naming. **A finding needs an observed fact with a reproducible trigger;**
  a version match alone stays inferred. Promote a fact to observed once confirmed.
- **Hints** (`H-n`) — operator input, often added from the dashboard's Exploration
  page together with urgent intents. Treat open hints first, then mark them
  `acknowledged` or `dismissed`.

`targets` and `about` are the **anchors** between the two graphs: each surface item
reports `exploration = {intents by status, facts}`, and the dashboard's dual view shows
apps and services nothing is aimed at as unexplored. `suggest_next_action` turns the
graph into prompts: open hints and urgent unpursued intents (high), unpursued intents,
finished intents to close, stalled goals (medium), dead ends to re-check and inferred
facts backing claims (low).

## Recorded traffic (recording proxy)

`spawn_agent(record_traffic=true)` routes the agent through Taskmaster's recording proxy:
a single mitmproxy container (started on demand, reachable only on the Docker bridge,
never published to the host) whose CA the agent trusts automatically. Every HTTP(S)
request the agent makes — skills, python actions, curl, the browser — is stored and
**attributed to the execution that made it**, so evidence is what actually went over the
wire rather than what a tool reported. Use it for any engagement whose findings you will
need to evidence; it costs nothing to the agent.

- **Browse:** `list_traffic` (filter by `engagement_id`, `execution_id`, `host`, `method`,
  `status_code`, `url_contains`, or `surface_ref` for one endpoint) and `get_traffic_flow`
  for headers and bodies. The dashboard's engagement **Traffic** page shows the same; the
  Surface Coverage matrix links each endpoint's request count to it.
- **Coverage follows the traffic:** recorded requests map onto the surface inventory
  (see "Surface inventory"), so what an agent actually requested counts as discovered /
  tested even when nobody passed `surface_refs`.
- **Capture gaps are explicit.** `list_traffic.capture_gaps` lists hosts the proxy could
  not see into: `tls_failed` (the client rejected the interception certificate —
  certificate pinning, a tool with its own CA store), `error` (upstream failure) and
  `passthrough` (an operator rule tunnels that host without interception). No traffic for
  such a host is a gap in the record, not proof nothing happened; say so rather than
  concluding from silence.
- **Operator proxy rules** (dashboard **Proxy** page, applied live): hosts can be blocked
  (the proxy answers `403` with `X-Taskmaster-Proxy: blocked` and the body names the
  rule — the request never reached the target; it is recorded as `capture=blocked`),
  ignored (proxied, not recorded), tunnelled (`passthrough`), or the operator can set a
  scope allowlist (`recorder_status.default_action = block`: only allowed hosts are
  reachable). Headers may be injected into requests (e.g. a bug-bounty identification
  header). A blocked request is the operator's scope decision: don't route around it
  (no `proxy_url`, no direct connections); report it and move on.
- **Secrets are redacted before storage:** credential headers and cookie values become
  `[REDACTED:<hash8>]` (equal hashes mean equal values, so you can still tell two sessions
  apart), sensitive query/form/JSON fields are masked, and a secret seen in a header is
  masked wherever it reappears. Never try to recover them from traffic; session material
  comes from `/session` as usual.
- **Burp at the same time:** the operator sets the upstream proxy on the Proxy page (or
  `TASKMASTER_RECORDER_UPSTREAM=http://host.docker.internal:8080` on the server) so the
  recorder forwards through Burp. `record_traffic` and `proxy_url`
  are mutually exclusive on one spawn.
- **If Taskmaster was down** while the agent worked, the recorder spools flows to disk;
  `recorder_status(ingest_spool=true)` stores them.

## MCP tool map

- **Orchestration:** `request_security_action`, `request_playbook`, `request_batch`
  (fan one skill over many bounded shards for oversized work), `resplit_timed_out_shard`
  (narrow + requeue a shard that came back `timed_out`), `spawn_agent`,
  `wait_for_completion`, `mark_execution_complete`, `query_execution_status`,
  `fetch_execution_result`, `aggregate_executions` (merge a fan of shard results
  into one view), `list_queued_executions`, `cleanup_agents`, `recover_execution`
  (+ worker-side `claim_execution` / `start_execution` / `complete_execution` /
  `fail_execution` / `heartbeat_execution`).
- **Planning:** `suggest_next_action` — read-only; given an engagement (or global),
  returns prioritized gaps (failed work, executions missing an interpretation, ready
  queue, untriaged observations, findings not report-ready, phase gaps, threat-model
  status, surface-coverage gaps). Call it to orient at session start or whenever
  deciding what to do next.
- **Surface inventory:** `upsert_surface_items`, `list_surface_items` (+ `surface_refs` on
  `request_security_action` / `request_batch` / report-finding tools).
- **Exploration graph:** `add_exploration_node`, `update_exploration_node`,
  `get_exploration_graph` (+ `intent_refs` on `request_security_action`).
- **Recorded traffic:** `list_traffic`, `get_traffic_flow`, `recorder_status`
  (+ `record_traffic` on `spawn_agent`; the recorder itself calls the `record_traffic` tool).
- **Reproduction / retest:** `set_finding_reproduction`, `retest_finding` (verdicts in
  `get_reporting_finding.retests`).
- **Reporting:** `create_reporting_engagement`, `list_reporting_engagements`,
  `create_reporting_finding`, `get_reporting_finding`, `update_reporting_finding`,
  `add_reporting_finding_evidence`, `add_reporting_finding_reference`,
  `list_reporting_findings`, `request_reporting_docx`.
- **Threat modeling:** `assemble_threat_model_context`, `create_threat_model`,
  `list_threat_models`, `get_threat_model`, `update_threat_model`, `add_threat_model_entry`,
  `update_threat_model_entry`, `delete_threat_model_entry`, `export_threat_model_markdown`.
- **This guide:** `get_operational_guide`.

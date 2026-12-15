# Changelog

All notable changes to DMARQ will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Report detail now explains failing and mixed rows from the raw authentication
  evidence in the report: which domain SPF was actually evaluated for, whether a
  signature for the domain was present, and whether it broke. Forwarded or relayed
  mail, spoofing through owned infrastructure, a broken signature, and an
  unauthorized envelope domain each get their own next steps instead of the
  generic "check SPF / check DKIM selector" hints.
- Rows that passed DMARC on one mechanism are no longer counted as needing
  authentication review: they show as "Pass" or "Passed with note".
- Guidance for owned infrastructure and the report-level reputation
  recommendation no longer assume a pre-enforcement domain or a provider-side
  setup gap when the published policy is already enforcing.
- The backend runtime now builds SQLite from the upstream session-extension
  security-fix tree and installs it as the image's `libsqlite3-0` package,
  avoiding the still-unpatched Debian Trixie package for CVE-2026-50812 and
  CVE-2026-50813.
- Release deployment dispatch now targets the repository explicitly, so the
  GitOps promotion gate remains reliable after semantic-release runs in its
  containerized action context.
- Remediation queues now keep core DMARC and mail-health actions ahead of optional
  MTA-STS, TLS-RPT, BIMI, and DANE hardening, and label the scope in the primary
  domain action so the next step is unambiguous.
- DNS provider previews now explicitly state that they are read-only, show the
  exact Before/After review step, and confirm that no live DNS change occurred
  until the final apply action.
- Normal report-detail reads now use persisted report/source evidence only;
  PTR, ASN/geo, and reputation enrichment runs during ingest or through an
  explicit progressive-enrichment action instead of blocking the report view.
- Report detail no longer starts progressive enrichment silently after load;
  missing evidence is explained in the page and can be requested explicitly.
- Domain sending-source counts now come from one versioned backend snapshot, so
  filter chips and source rows share the same saved time window and reference clock.
- Remediation queue entries now expose one clear primary action for the current finding; lifecycle, notification, readiness, and provider internals remain available in the evidence details.
- Mail source cards now surface the latest import diagnosis and direct operators to the affected import history when a report attachment cannot be parsed.
- DNS repair previews now report progress and failures inside the affected
  plan card, carry a correlation ID into audit evidence, and include a stable
  plan version so stale provider evidence is rejected before apply. BIMI and
  MTA-STS changes now require a reachable, valid HTTPS asset or policy file
  before a provider mutation can proceed.
- Every recognized or unknown sending source now includes a verification-first
  authorization plan in domain and report detail views. Operators can record
  an exact domain/IP pair as intended, expected forwarding, or unauthorized
  with one click; DMARQ then explains the provider-specific repair and waits
  for a newer aligned pass before treating it as fixed. Forwarding services,
  including Cloudflare Email Routing, explicitly warn against adding shared
  relay IPs to SPF.
- Sender classifications now flow into the domain mailflow diagnosis as well as
  source rows and scheduled health assessment, so an expected forwarding path is
  treated consistently and never becomes an SPF authorization recommendation.
- Settings setup guidance now reads the live domain, report-source, report, and
  notification state, advances one actionable step at a time, and marks optional
  notification setup separately from required intake prerequisites.
- English is now documented as the canonical source language, issue templates
  request English, and CI checks new operator-facing source paths for accidental
  German literals while allowing explicit locale resources.
- Domain remediation and sender projections now expose one deterministic evidence
  version, period, and freshness state so filters, counters, score drivers, and
  queue decisions can be traced to the same persisted report window.
- DMARQ now ingests RFC delivery-status notifications from IMAP, Gmail,
  Microsoft 365, the raw-email webhook, and manual upload, plus authenticated
  provider-neutral delivery webhooks. Recipient addresses and correlation IDs
  are keyed hashes, message bodies are discarded, retention is workspace
  bounded, duplicate events are idempotent, and actual non-delivery evidence
  is kept separate from aggregate DMARC authentication evidence.
- Calm Watch now evaluates persisted mail-health assessments during scheduled
  cycles, maintains one workspace-scoped incident through its lifecycle, and
  sends notifications only when an actionable incident is new, materially
  changed, or a previous notification delivery failed. Stable versioned
  webhook events cover created, changed, and resolved incidents.
- Domain and report detail pages now share the saved Watch, Diagnose, and
  Evidence context. Primary conclusions, warnings, and sender decisions remain
  visible in every context while troubleshooting steps and raw evidence use
  progressive disclosure.
- DNS provider operations now use native, credential-consistent Route 53 and
  Hetzner record reads for human-approved TXT/CNAME preview, apply, and
  provider readback. OVHcloud adds strictly read-only zone discovery/export.
  Operators can also paste a BIND-style zone export as expiring comparison
  evidence; imported values remain visibly separate from public DNS and never
  alter health scores.
- Guided mail-health presentation now comes from one versioned English/German
  catalog instead of template-specific wording. Watch, Diagnose, and Evidence
  combine with guided, standard, or expert detail over the same immutable
  assessment and permissions; the dashboard progressively reveals why,
  observations, unknowns, and exact evidence without hiding the primary action
  or changing the classic opt-in boundary.
- Mail-health interpretation now uses a deterministic, versioned assessment
  contract with stable outcome, impact, urgency and confidence bands, explicit
  facts/inferences/unknowns, evidence windows, one safe next action, and
  sanitized signal references. It compares the previous bounded report window
  to prioritize a regressing legitimate sender, treats expected forwarding and
  quiet low-volume domains without unsafe SPF advice, and directs reported
  bounces with DMARC passes to DSN/SMTP/provider evidence. Exact domain/source
  classifications are workspace-scoped, append-only audit decisions that
  affect future assessments without rewriting report history. The same
  assessment is available through the read-only public API and MCP tool.
- Guided assessments, domain mailflow diagnoses, and sending-source responses
  now expose a versioned protocol-aware mail-signal contract. DMARC
  authentication and receiver-reported policy actions remain separate from
  inferred conclusions and future DSN/provider delivery evidence, with stable
  evidence references, claim levels, delivery certainty, and aggregate-safe
  privacy metadata. Deprecated delivery aliases remain available for existing
  API clients.
- Guided setup now recommends one report-intake path from the operator's saved
  goals and persisted source/import state, with manual upload, local IMAP,
  Proton Mail Bridge, Gmail, Microsoft 365, Cloudflare Worker, AWS SES/Lambda,
  and generic webhook alternatives. The primary CTA stays visible while data
  flow, credentials, public exposure, failure modes, and alternatives use
  progressive disclosure. First-report states distinguish waiting, accepted,
  safely deduplicated, and rejected imports in English and German. The chooser
  never exposes secrets, performs provider I/O, deploys infrastructure, or
  changes DNS.
- Guided setup now uses a resumable, problem-first interview and a versioned
  diagnostic plan built only from persisted domain, DNS-posture, report,
  sender, intake, and provider-readiness evidence. Operators choose one primary
  goal and may retain secondary concerns. Stored DKIM selectors, DMARC report
  destinations, and aggregate/failure/TLS report counts enrich the plan without
  live lookups. It presents one current
  action, a verification condition, up to four later steps, and explicit known
  facts and unknowns in English or German. Fresh and already configured
  single-user installs are covered, while the classic setup remains unchanged
  unless the deployment feature flag is enabled.
- Resumable interview drafts now save without audit noise; completing the
  interview creates the single sanitized workspace configuration event.
- Guidance preferences are now durable and versioned instead of browser-only.
  Each signed-in user can choose explanation depth, Watch/Diagnose/Evidence
  context, and contextual teaching hints without changing colleagues' views;
  auth-disabled single-user installs retain the same choices as a workspace
  fallback. Workspace owners can separately store ordered installation goals,
  a neutral report-data preference, Calm Watch posture, and validated
  non-secret mail context with a sanitized audit trail.
- Domain sender views now start with a report-backed mailflow diagnosis. DMARQ
  maps Header From, Envelope From, SPF domains, DKIM signing domains, and
  selectors from stored ingest projections; distinguishes missing or
  intermittent aligned DKIM from rejected unknown senders; and provides a
  provider-neutral repair checklist whose closure gate is a fresh aligned DKIM
  pass. Provider access is optional, and aggregate reports are not presented as
  proof of message delivery or a specific server-side root cause.
- Added a deployable Cloudflare Email Worker relay for installations that
  already use a DMARQ Gmail or IMAP source. The relay accepts one configured
  collector address, preserves the raw report attachments, and forwards only
  to a Cloudflare-verified destination mailbox.
- DNS change plans now show the observed value, proposed value, exact tag/value
  diff, and the lint rationale for every proposed record. Identical values are
  treated as no-op evidence rather than a misleading DNS change.
- MTA-STS guidance now includes a copyable `testing` policy-file example at
  `https://mta-sts.<domain>/.well-known/mta-sts.txt`, populated with observed
  MX hosts when available. BIMI posture now renders the published logo next to
  its URL on domain detail and cached domain-list views.
- DANE guidance now creates one reviewable TLSA `3 1 1` proposal per MX host
  with cached STARTTLS certificate evidence. DNS plan page reads do not open
  SMTP connections; bounded certificate probes run during DNS prewarming.
- Guided workspaces now persist Calm Watch incidents by workspace, with stable
  identity, material-change detection, `actionable_only` notification posture,
  and auditable acknowledge/snooze actions. Protected unknown-source abuse is
  retained as evidence without interrupting the operator by default.
- Optional MTA-STS, TLS-RPT, and BIMI DNS plans now state their practical
  effect beside the proposed TXT record and link to the relevant standard or
  BIMI reference. The operational DNS instruction remains unchanged.
- The setup assistant now exposes Gmail, Microsoft 365, direct upload, and
  webhook intake routes alongside IMAP, with their relevant operational
  prerequisites before a user starts entering credentials.
- Guided mail-health setup can now capture why a self-hosted operator installed
  DMARQ, retain their preferred explanation depth, and state a safe next step
  without enabling the new dashboard automatically.
- Added an opt-in guided mail-health dashboard for workspaces that want one
  plain-language interpretation before the established operational evidence.
  It distinguishes known sender authentication failures from likely
  unauthorized use already rejected by DMARC, keeps the classic dashboard as
  the default for existing workspaces, and never presents aggregate DMARC data
  as proof of individual message delivery or bounces.
- Guided mail-health preferences now keep a workspace-safe default while
  allowing signed-in users to select their own explanation depth and Watch,
  Diagnose, or Evidence presentation context.
- Added real English and German product localization with a persistent browser
  preference, `LANGUAGE`/`DMARQ_DEFAULT_LOCALE` instance defaults, English
  fallback, localized client-rendered states, and locale-aware date and number
  formatting across the primary DMARC workflows.
- Added an opt-in custom HTTP GeoIP provider for self-hosted and air-gapped
  installations. A configured local endpoint receives sender IPs using the
  documented response contract and suppresses all public enrichment fallbacks.
- Added the versioned DMARQ agent-installation contract and `dmarqctl` control
  surface for machine-readable host preflight, idempotent Compose environment
  bootstrap, browserless first-run setup, secret-safe output, and bounded
  release/intake readiness status.
- Added a supported Kubernetes Helm chart with existing-Secret references,
  bundled or external PostgreSQL, persistence, ingress, health probes, safe
  production defaults, and an idempotent browserless setup Job.
- Added a provisioner-free Terraform module for declarative Kubernetes install,
  upgrade, drift detection, and destroy, plus a disposable-cluster CI acceptance
  path that exercises the complete lifecycle.

### Fixed
- Gmail report discovery now includes DMARC messages classified as spam while
  continuing to exclude Trash. This keeps Cloudflare Email Worker relays and
  other legitimate automated forwarders from silently starving report intake.
- Authenticated domain DNS guidance now carries the same provider-preview
  readiness as the dedicated change-plan API, so concrete TXT/CNAME repairs
  can be previewed and explicitly approved from the domain page instead of
  being incorrectly labelled manual-only.
- A configured per-domain DMARC report mailbox now produces the primary safe
  DNS change when an existing direct DMARC TXT record does not contain it. The
  proposal adds one `rua` destination while preserving policy, alignment,
  forensic reporting, and all existing aggregate destinations. DMARC policies
  inherited through CNAME now get a separately reviewed record-type migration:
  DMARQ copies the effective policy into a local TXT record, adds only the local
  `rua`, leaves the shared target untouched, binds apply to the previewed CNAME
  baseline, and records CNAME rollback evidence. Provider readback plus
  Cloudflare and Google public DNS agreement are required before the migration
  is marked verified. Record-kind provenance is persisted for cached reads,
  and external report destinations must publish their DMARC authorization TXT
  record before the monitored-domain update becomes apply-ready.
- The setup assistant now detects domains owned by another workspace during
  preview and points operators to the existing domain instead of allowing a
  predictable apply-time rollback.
- Sending-source views now distinguish receiver-observed DMARC authentication
  from actual delivery. The UI no longer calls a DMARC pass "delivery" or a
  receiver-reported `disposition=none` a delivered message; additive API fields
  expose evidence kind, claim level, receiver disposition, and unknown delivery
  certainty for integrations.
- DNS posture is now an immutable, versioned projection. Report ingestion only
  requests a coalesced background refresh; normal domain reads use the last
  accepted snapshot and retain it when a resolver fails or a single empty
  lookup is inconclusive.
- Sending-source and daily report reads now use ingestion-time projections even
  while historic backfill is running. A browser visit no longer rebuilds old
  report records for a selected time window.
- Each persisted core mail-health assessment includes a "Path to 100%" plan.
  It distinguishes actionable, score-relevant gaps from waiting for evidence,
  and keeps DMARC protection plus optional hardening out of the core score.
- Persisted health evidence now records DNS cache/fallback provenance, resolver
  route, selector inventory, and factor deltas. The domain detail view explains
  whether a score movement reflects refreshed evidence rather than an unseen
  DNS change; DNS-over-HTTPS is explicitly identified as bypassing port-53
  interception logs.
- Separated core mail health from DMARC protection and optional capability
  coverage. A healthy domain no longer loses its primary grade merely because
  BIMI, MTA-STS, or another optional hardening capability is not configured;
  protection state and monitoring confidence are shown explicitly instead.
- Made the domain health score a single persisted projection. Posture, history,
  cached detail, and remediation now read the same score, grade, factors,
  actions, and evidence timestamp; background refreshes and explicit operator
  refreshes perform the calculation outside normal browser reads.
- Made normal domain-detail and remediation reads use persisted DNS, MTA-STS,
  BIMI, DANE, and reputation evidence instead of triggering live enrichment
  after a cache TTL expires. The UI now reports missing evidence honestly and
  reserves live network checks for explicit refreshes and background prewarming.
- Made domain health history and evidence exports read-only by default. A page
  visit cannot create or overwrite a score snapshot; only an explicit DNS
  refresh or an opt-in maintenance capture may record new evidence.
- Reworked the domain DNS view into an email-authentication workflow. The next
  safe change and core DMARC, SPF, and DKIM evidence lead the view; provider
  connection details, optional standards, selector management, implementation
  guidance, and full lint evidence remain available through clear disclosures.
- Reorganized report records around the operational questions: source, observed
  volume, receiver action, authentication result, and next step. PTR, ASN/geo,
  reputation feeds, raw lookup evidence, and failure detail remain available
  per record without forcing the entire evidence set into every table row.
- Kept localized dashboards responsive by preventing translation and Alpine
  rendering from repeatedly rewriting the same text nodes. Language choices in
  the asynchronously rendered account menu now apply and persist after reload.
- Preserved ASN, country, network, and reputation snapshots when reverse DNS
  returns a transient error. PTR remains retryable in the background without
  blocking the rest of the historical sender evidence.
- Made sender-evidence backfill drain the complete historical report backlog.
  Each background cycle now selects only rows still missing a snapshot, so
  recent enriched senders cannot starve older reports behind the batch limit.
- Kept completed sender ASN, prefix, country, and ownership lookups visible
  when a larger source batch reaches its response budget. Slow DNS lookups no
  longer discard already-resolved network evidence for every other sender.
- Replaced unexplained sender-volume micro-bars with an explicit observed-mail
  and DMARC-failure summary plus an optional 14-day daily evidence view.
  Sender network and reputation evidence now lead with compact trust signals
  and retain provider, feed, and lookup detail behind one disclosure.
- Made a selected but unconfigured Akamai ETP, Infoblox, or custom DNS profile
  explicitly degrade to Public DNS for read-only lookups. Settings and setup
  now show the deployment configuration still required, while domain DNS and
  DANE checks retain fallback evidence instead of failing with HTTP 500.
- Kept the bundled PostgreSQL workload least-privileged but bootable by granting
  only the five capabilities required by the official Alpine image to prepare
  its data directory and drop from root to the `postgres` user.
- Restored sender ASN, network, and country enrichment when a selected private
  DNS resolver is unavailable by falling back to independent public DNS and
  Cloudflare DoH for Team Cymru lookups. Failed enrichments now retry after a
  short cache interval instead of remaining unknown for a full day.
- Reduced dashboard and domain-detail information density without removing
  workflows: health and remediation now lead with one concise status and next
  action, analytics and evidence stay folded until requested, and queue metrics,
  evidence, DNS, sender intelligence, reports,
  migration, and audit context remain directly available through progressive
  disclosure and the existing domain-section navigation.
- Kept public-demo exploration honest and consistent by disabling write controls
  in the browser, matching dashboard intake status to seeded mail sources, and
  returning read-only ownership context instead of a broken demo-domain 404.
- Aligned Dashboard and Reports rolling presets to inclusive UTC calendar days,
  compacted all-time domain rows, and added usable report cards plus complete
  loading, error, and empty states on small screens.
- Removed the provider-console organization-summary N+1 query pattern by
  batching workspaces, billing, subscriptions, entitlements, and active seat
  usage, with a query-count regression test across multiple tenants.
- Added a contextual Billing & Plan action when a provider operator reaches a
  customer seat limit, including structured `plan_limit_exceeded` API errors.
- Recorded the inherited Debian `perl-base` CVEs as a time-bounded security risk
  acceptance with required controls, a review deadline, and explicit exit
  conditions instead of silently suppressing scanner results.
- Classified four historical secret-scanner findings as synthetic test fixtures
  and baselined only their exact fingerprints, leaving all new secret findings
  visible to GitGuardian and Gitleaks.
- Enabled `no-new-privileges` in the supported Docker Compose application
  service so inherited base-image packages cannot gain additional privileges.
- Published `docker-stable`, `docker-latest`, immutable release, and short-SHA
  images for both Linux AMD64 and ARM64, and made the release gate reject an
  incomplete architecture manifest before promotion.
- Distinguished active failing DKIM selectors from active passing, recent,
  historical, and manually configured evidence. Only current selector failures
  now enter the primary DNS remediation flow; rotation history remains visible
  with first/last seen dates and report/message counts under progressive
  disclosure.
- Expanded standalone Docker greenfield verification beyond health checks to
  cover first-run setup, deterministic DMARC fixture ingestion, exact totals,
  duplicate rejection, application-container recreation, and persisted state.
- Kept provider support-session user selection CSP-safe and resolved the
  selected user by ID before stale email fallback state, so multi-user account
  impersonation opens the customer view for the operator's actual selection.
- Kept workspace-scoped status and navigation reads available during long
  SQLite mailbox backfills by avoiding no-op legacy workspace migration writes.
- Kept Docker and Kubernetes HTTP readiness independent from scheduled mailbox
  scans by moving blocking connector work off the application event loop and
  delaying the first cycle until startup completes.
- Recognized common provider subjects such as `Report domain:` during IMAP
  connection tests, ignored unrelated archives without parse-error noise, and
  parsed quoted Gmail folder names correctly.
- Restored report-detail and forensics interactions under strict CSP and kept
  each DKIM remediation card tied to its matching selector.
- Stopped remediation queues from advertising provider previews when the
  connector exists but its credentials are not configured; manual DNS guidance
  remains available until a provider connection is ready.
- Labeled the dashboard health score as traffic-weighted so a high-volume
  healthy domain cannot visually hide the separate count of domains needing
  attention.

### Added
- Added unattended Microsoft 365 shared-mailbox ingestion through Entra
  application permissions, including tenant-specific client credentials,
  explicit mailbox targeting, folder discovery, connection tests, manual and
  scheduled imports, backfills, encrypted secrets, and Exchange Online RBAC
  safety guidance without requiring a redirect URI or interactive user.
- Added state-aware self-hosted onboarding that recognizes existing domains,
  mailbox health, imported evidence, DNS-provider credentials, and notification
  setup, then routes operators to the first required incomplete step instead of
  reopening a blank setup form.
- Added one dashboard next-action surface with report-backed domain scope,
  explicit scheduled-import state, and progressively disclosed analytics so
  remediation or mailbox recovery leads before secondary metrics.
- Added report investigation summaries and provider/network source clusters,
  with failing traffic first, compact IP evidence, paginated raw records, and
  destructive report deletion moved into an overflow menu.
- Clarified domain-remediation priority so active DMARC and sender-alignment
  blockers lead while optional BIMI, MTA-STS, and TLS posture work is identified
  as secondary when no higher-impact issue is active.
- Added honest, incremental IMAP backfill diagnostics with checked, recognized,
  new, existing, ignored, and warning counts plus persisted polling progress.
- Replaced the wide Mail Sources account table with responsive account rows,
  a clear Import action, direct historical backfill access, and progressively
  disclosed connection, history, edit, and delete controls.
- Simplified the first-run information hierarchy without removing capabilities:
  the core navigation now leads with dashboard, domains, reports, mail sources,
  and settings; specialized tools remain available under More and Advanced;
  dashboard, settings, and domain detail views expose one clear next action
  before expandable diagnostic, remediation, migration, and provider context.
- Hardened fresh-install and domain workflows for small screens and strict CSP,
  including responsive action headers, contained horizontal content, safe
  nested-data rendering, and working empty-domain visibility controls.
- Added a published-image Docker installation path with generated persistent
  secrets, an internal-only PostgreSQL service, a clean-host verification
  script, registry-image smoke tests, and separate `docker-stable`,
  `docker-latest`, and local source-build channels.
- Added a zero-knowledge greenfield deployment checklist covering setup, DMARC
  fixture ingestion, persistence, Gmail IMAP acceptance, duplicate handling,
  scheduled polling, and the Kubernetes runtime contract.
- Added a product-backed site-manager console at `/provider` with risk-sorted
  customer accounts, domain/report/user/billing drill-down, persistent provider
  provisioning, active plan selection, and mobile account cards.
- Added explicit provider-operator allowlisting and an opt-in, non-destructive
  starter plan bootstrap for fresh persistent ISP/MSP installations.
- Added signed, time-boxed customer support sessions with a required reason,
  target-user RBAC, fixed workspace scope, customer-visible start/end audits,
  persistent context banner, and return-to-provider flow.
- Added an idempotent relational provider-demo seed covering six organizations,
  plans, billing, entitlements, users, memberships, domains, reports, imports,
  health histories, and audit activity.
- Added separate read permissions for customer membership and mail-source status
  so read-only support sessions can inspect configuration without mutating it.
- Added provider-demo workflow polish with an operator checklist, tenant-health
  queue, selected-tenant next action, and a demo-only audited support-session CTA.
- Added provider-demo host routing so multi-user demo deployments start on the
  provider workflow instead of the single-user dashboard.
- Added clearer Settings next-step CTAs, section navigation, local save
  guidance, folded advanced areas, and visible labels for the desktop icon rail.
- Added a separately gated `/provider-demo` surface for ISP/MSP and multi-tenant demo workflows, keeping the self-hosted dashboard demo focused on the single-user story.
- Added focused regression coverage for reputation-feed configuration,
  TLS-report serialization, and TLSA parsing edge cases.
- Added a Settings account/access milestone readiness summary for #12, separating completed auth/workspace/billing/provider foundations from environment-specific setup gates.
- Added mail-source authorization health signals to poll status, operations health, and dashboard intake status so expired or incomplete Gmail OAuth connections request reauthorization instead of appearing simply connected.
- Added recovery diagnostics to manual dashboard mail polling results so failed Gmail/Microsoft 365 imports surface the likely action, such as reconnecting the mailbox.
- Added early Gmail backfill reauthorization checks when a source has no refresh token, preventing long-running backfills from failing later with opaque provider errors.
- Documented shipped mail-health surfaces separately from future roadmap work
  so health scoring, evidence exports, read-only API/MCP access, and sender
  reputation no longer read as purely future features.
- Added in-product release metadata with version, image, git ref, build date, recent changes, and a link to the full changelog.
- Added a domain-level DMARC/SPF/DKIM mail-authentication wizard entry point that renders generated target records as ordered setup steps.
- Added an explicit AI redaction mode for operators who want to preserve email addresses and domains in AI context while still protecting secrets and opaque tokens.
- Added Cloudflare OAuth rights profiles for read-only zone import, read-only plus Radar enrichment, and full DNS repair.
- Added configurable mail-authentication setup defaults so generated DMARC/TLS-RPT guidance can use central report mailboxes.
- Added source intelligence context for sending IPs, including provider recognition, network details, Radar links, and report activity history.
- Added human-approved DNS repair groundwork for provider-connected domains.
- Added self-hosted demo refinements focused on the single-user, multiple-domain workflow.
- Added richer remediation-loop verification context, including priority bands, risk labels, safe-automation flags, verified-fixed totals, and next-check evidence for resolved items that no longer appear in the active queue.
- Added a domain remediation queue refresh control and expandable evidence-verified repair list for operators reviewing historical fixes.
- Added explicit remediation repair-progression context so each queue item shows whether it is preview-ready, blocked by a prerequisite, waiting for sender classification, manual-only, or pending fresh verification evidence.
- Added remediation action-plan decision checkpoints and rollback guidance so operators can review evidence freshness and recovery paths before approving or closing a repair.
- Added remediation verification closure gates and stale-evidence warnings so resolved items are not confused with evidence-verified repairs.
- Added queue-level closure-gate and rollback-guidance counters to highlight remediation items that still need fresh evidence or a recovery path.
- Added remediation repair-readiness levels, scores, reasons, and blockers so operators can distinguish preview-ready work from manual, blocked, classification, and reputation-review work.
- Added first-screen remediation freshness and closure-gate context so the top domain action panel shows what evidence must be current before closure.
- Added top-panel remediation evidence controls so operators can open the relevant evidence section or run the safe read-only evidence refresh without scrolling.
- Added verified-repair freshness counters so stale or unknown repair-history evidence is visible before opening individual entries.
- Added dashboard remediation verification freshness and closure gates so workspace cards match domain-level repair semantics.
- Added dashboard remediation verification plans in the API so workspace cards and domain queue cards share the same closure semantics.
- Added dashboard remediation verification counters for operator approval, sender review, reputation review, fresh-evidence checks, and missing provider values.
- Added dashboard remediation verification badges, failure modes, and evidence-needed summaries to keep closure guidance visible on each card.
- Added dashboard remediation summary breakdowns for approval waits, sender/reputation review, manual evidence checks, and missing provider values.
- Added dashboard remediation filters for approval verification, sender review, and report-evidence follow-up work.
- Added explicit domain-detail remediation state labels so approval-ready items do not expose raw internal state names.
- Added top-level domain remediation verification status, evidence-needed, and failure-mode context before the full remediation queue.
- Added next-remediation readiness context and verified-repair freshness gates so operators see the next safe action before opening or closing remediation work.
- Added dashboard remediation-card readiness reasons, blockers, and next-safe-action text so operators can triage fixes before opening the domain queue.
- Added dashboard remediation sorting, last-refresh context, a queue refresh control, and domain remediation filters for preview-ready, blocked, evidence-gated, manual, and reputation-review work.
- Added domain remediation queue sorting by priority, repair readiness, or severity, plus filters for notification-ready and operator-waiting work.
- Added an expandable domain remediation queue view so operators can open every matching item instead of only seeing the compact six-item list.
- Added fresh-evidence refresh paths to remediation items so operators can see whether DNS, reports, source intelligence, reputation, or provider values must be refreshed before closure.
- Added dashboard fresh-evidence counters and remediation-card refresh paths so workspace triage shows whether DNS, reports, reputation, or provider prerequisites should be handled next.
- Added dashboard remediation filters, sorting, compact/show-all controls, and matching empty states so operators can triage large remediation workspaces by preview readiness, fresh evidence, blockers, manual work, or reputation review before opening a domain.
- Added clearer dashboard remediation filter chips with compact counts, empty-filter affordances, and hover text that explains what each filtered queue would show.
- Added domain remediation fresh-evidence and provider-value queue filters plus freshness sorting so closure-blocking evidence work is easier to isolate on domain detail pages.
- Added stale-evidence remediation filters and direct dashboard links into the relevant domain evidence section, such as DNS records or sending sources.
- Fixed dashboard remediation state rendering so backend `approval_ready` queue items are labeled as needing approval and evidence anchors fall back safely if malformed.
- Added report-detail reputation filters and record-level reputation next steps so risky, listed, authentication-review, unchecked, and clean source records can be isolated without leaving the report.
- Added sending-source risk filters, compact reputation counters, activity badges, and logarithmic recent-volume bars on domain detail pages so current risky senders stand out from stale or low-volume history.
- Added domain-list DNS state badges for queued, cached, fallback, partial, stale, and failed DNS evidence so resolver uncertainty is visible instead of silently degrading scores.
- Added explicit remediation provider-repair plans so DNS queue items show preview availability, apply-after-approval readiness, apply blockers, provider-value prerequisites, record metadata, and manual fallback without changing live DNS behavior.
- Added remediation provider repair checklists so DNS repair items show before-apply checks, after-apply evidence checks, blast radius, and operator warnings before any provider write path is exposed.
- Added a domain remediation filter and summary counter for provider repair checklists so operator-review work can be isolated quickly.
- Added remediation provider apply-confirmation metadata and attempt-history placeholders so future live DNS repair controls have an explicit confirmation phrase, blocker list, and audit-trail slot before any write behavior is enabled.
- Added dashboard remediation notification profiles and payload previews so workspace filters can identify approval, manual-action, and investigation notifications from backend data before dispatch previews are attached.
- Added a dashboard remediation notification summary card so approval, manual-action, investigation, and summary-only notification profiles are visible before dispatch activity exists.
- Added domain-list remediation notification badges so per-domain approval, action, and investigation profiles are visible before dispatch activity exists.
- Added domain-list remediation notification totals so profile and summary-only counts match the dashboard notification summary card.
- Added dashboard stuck-work remediation filtering and next-action callouts so blocked provider values, apply prerequisites, dispatch blockers, and verification prerequisites are visible before opening a domain.
- Added remediation follow-up aging on dashboard cards and domain rows so stale operator follow-up is visible before opening a queue.
- Added an aging follow-up remediation filter and overdue styling so operator follow-up older than 24 hours or 7 days is easier to triage.
- Added aging follow-up counts to the dashboard health summary, dispatch activity card, and domain rows so stale manual work is visible without opening the remediation queue.
- Changed the dashboard dispatch follow-up sort to put older operator follow-ups ahead of fresher follow-ups within the same dispatch state.
- Added filter-specific empty states to the dashboard remediation cards so empty filter views explain the next useful operator action.
- Added a dashboard remediation empty-state reset control so operators can return from an empty filtered view to the full remediation card list.
- Added remediation empty-state context showing how many dashboard remediation cards exist outside the selected empty filter.
- Added domain remediation refresh result messages and clearer empty-queue states so operators can tell whether no work is open, recent verified repairs exist, or data has not loaded yet.
- Added domain remediation filter chip counts, empty-filter styling, and explanatory labels so queue filters behave consistently with dashboard remediation filters.
- Added remediation-loop completion gates on the dashboard and domain queue so parent roadmap issues are only considered ready after priority, evidence, action-plan, automation, approval, verification, notification, and summary criteria are represented.

### Changed
- Changed the dedicated provider-demo shell to use provider-specific navigation
  and the Sofia Weber site-manager persona instead of inheriting the single-user
  DMARQ navigation and local-admin identity.
- Changed the provider demo data contract from mixed organizations/workspaces to
  persisted provider-owned customer accounts so every drill-down uses the same
  scoped product APIs as a normal customer session.

- Domain detail, reports, and onboarding pages now lead with clearer primary
  CTAs, move secondary actions into overflow/progressive disclosure, and give
  empty/error states an explicit next step.
- Settings and workspace onboarding defaults now load existing rows in bulk,
  avoiding per-item database lookups while preserving idempotent setup behavior.
- Domain summary DNS refreshes now run with bounded concurrency instead of resolving each domain sequentially.
- Startup DNS cache prewarming now prioritizes domains with observed reports and message volume before empty monitored domains.
- Cloudflare OAuth profile selection now controls the requested scopes instead of being overridden by the legacy static scope setting.
- The full Cloudflare DNS repair profile now requests DNS write access plus Radar read access so one-click repair and IP enrichment can work from the same consent flow.
- Dashboard and domain detail pages now expose more actionable remediation context around DNS, DMARC, source authentication, and ownership state.
- Remediation queues now expose incident families, loop state, priority scores, operator decisions, and provider/self-hosted/manual tracks across the domain detail UI, public API, and MCP.
- Domain remediation cards now explain the verification method, freshness requirement, failure mode, and operator decision summary before an item can be treated as fixed.
- Dashboard remediation cards now use the same priority-band, remediation-track, risk, and operator-decision language as the domain detail queue.
- Domain remediation actions now capture optional operator notes and show every notification dispatch blocker instead of only the first reason.
- Domain remediation cards now show confidence and prerequisite context before the operator opens or approves a repair.
- Dashboard action-plan cards now deep-link to the selected domain remediation queue instead of the generic domain overview.
- Remediation queue summaries now expose hidden verified-repair counts separately from the visible compact list.
- Remediation notification payloads now include the same repair-progression gates shown in the UI, keeping webhook/ticket previews aligned with human review.
- Domain remediation pages now show repair-progression gates in the top next-remediation panel and render preview/verification states as operator-readable labels.
- Dashboard remediation-loop cards now expose the same repair-gate language and workspace counters for preview-ready, evidence-gated, and blocked repair work.
- Dashboard and domain remediation views now show repair-readiness counters and per-item readiness scores before an operator opens or dispatches remediation work.
- Dashboard, domain remediation queue, and sending-source reputation refreshes now keep previously loaded evidence visible while a manual refresh runs.
- Dashboard remediation rows now expose the top incident and fresh-evidence action directly in the workspace view, and the domain-compliance refresh control reloads the backend summary again.
- Domain remediation cards now offer focused read-only evidence refresh actions that reload the relevant backend data and rebuild the queue without applying DNS or provider writes.
- Public API and read-only MCP remediation queues now strip provider preview/apply endpoints from both item data and notification payload previews while keeping read-only provider-repair context visible.
- Public API and read-only MCP remediation queues now label provider repair approval gates as read-only and warn that provider write endpoints are intentionally omitted.
- Dashboard remediation notification filters now treat backend notification profiles as ready-to-notify candidates instead of requiring a dispatch preview object on every workspace card.
- Public API and read-only MCP remediation queues now also clear provider apply confirmation phrases and mark confirmation metadata as read-only blocked.
- Domain remediation provider-repair cards now show the operator confirmation prompt and current provider-apply history state alongside the existing pre/post apply checks.
- Domain remediation provider-repair cards now render provider apply audit entries with provider, record, timestamp, verification status, and detail when history exists.
- Domain remediation queues now include a provider-history filter so previously recorded provider apply attempts can be isolated from preview-only work.
- Dashboard remediation filters now mirror provider apply, apply-blocked, and provider-history states from domain remediation queues.
- Dashboard remediation summaries now count provider previews, apply-after-approval items, blocked applies, and missing provider values.
- Dashboard remediation summaries and domain rows now also surface provider apply attempts and verified provider applies.
- Dashboard remediation summaries and domain rows now surface notification dispatches and operator follow-up activity.
- Dashboard remediation cards can now be filtered and sorted by notification dispatch readiness, dispatched work, operator follow-up, and dispatch blockers.
- Dashboard remediation filters now receive a larger bounded working set from the backend instead of only the first compact card page.
- Domain remediation rows now show the latest operator or dispatch activity label and timestamp beside the active remediation workload.
- Domain remediation queue summaries now count provider apply attempts and verified provider applies from audit history.
- Reorganized repository: moved development docs (`AGENTS.md`, `ROADMAP.md`, `ISSUE_GENERATION_SUMMARY.md`, `generated_issues/`) into `docs/`
- Added root-level `CHANGELOG.md` and `TODO.md`
- Cleaned up root directory for clarity

### Fixed
- Fixed the greenfield Compose deployment contract so documented ports,
  database credentials, CORS parsing, setup behavior, health checks, and image
  selection match the running containers without undocumented maintainer input.
- Fixed provider drill-down for suspended customers so an exactly scoped,
  read-only support session can still inspect customer domains, organizations,
  and members without reactivating the tenant or permitting mutations.
- Fixed support-target defaults and labels so the console prefers a primary
  workspace owner and shows the role that will actually govern the customer
  session, instead of defaulting to a limited billing or analyst identity.
- Fixed provider support sessions leaking standalone demo statistics, TLS,
  forensic, mail-source, and DNS-policy fixtures into customer-scoped views.
- Fixed provider customer provisioning lookups after organization slug
  normalization and persisted initial domain and billing fields atomically.
- Fixed the provider console header showing an unrelated customer workspace
  selector and injecting that workspace into global provider API requests.
- TLSA parsing now preserves association data that contains whitespace after the
  first three TLSA fields, with focused tests for malformed and warning cases.
- Aggregate and TLS report pages now keep the last loaded data visible when a manual refresh or API retry fails.
- Retired stale roadmap issue-generator guidance and made the docs-site
  changelog point at the canonical root changelog.
- Fixed remediation verified-repair totals so older resolved items are counted
  from the latest lifecycle marker instead of a capped audit-row scan.
- Fixed domain posture scoring so optional MTA-STS/BIMI gaps stay visible as actions without collapsing otherwise healthy DMARC/SPF/DKIM domains to an F-grade impression.
- Fixed Docker release metadata so the in-product build SHA, ref, and date come from the checked-out image source instead of the workflow trigger commit.
- Fixed Cloudflare OAuth recovery so invalid-scope callbacks offer a read-only retry path and stale legacy scopes such as `user.read` are filtered from DMARQ-generated requests.
- Fixed report detail views so sender-IP reputation appears as a dedicated score and assessment column instead of being buried in source metadata.
- Fixed sending-source reputation visibility so checked age, listed/feed evidence, and recommended next steps are shown beside the source rows operators already review.
- Fixed DNS fallback behavior so independent public resolvers are checked in parallel before a transient timeout can make records appear missing.
- Fixed domain sending-source loading so PTR and network enrichment run in parallel instead of pushing report-backed source rows past the UI timeout.
- Fixed the remediation queue API schema so `repair_progression` is preserved in typed domain remediation responses.
- Fixed dashboard and domain remediation refresh failures so transient backend errors no longer blank already-loaded operator evidence.
- Fixed domain-list refresh failures so a transient DNS/API error no longer clears the previously loaded domain rows.
- Fixed sending-source refresh failures so existing source rows remain visible during date-window or reputation refresh retries.
- Fixed source-intelligence refresh failures so previously loaded region and anomaly evidence stays visible while the retry warning is shown.
- Fixed the Cloudflare permissions picker so selecting the full DNS repair profile no longer falls back to read-only scopes.
- Fixed the release modal coverage so recent operator-facing work is visible from inside the app.
- Fixed the remaining Settings page startup hook so CSP hardening no longer depends on template-level page initialization.
- Fixed several CSP-hardening regressions by moving legacy inline handlers, explicit page initialization, and styles out of templates.

### Security
- Cloudflare DNS write capabilities remain tied to explicit full-repair selection and human-confirmed DNS changes.
- Release metadata is sanitized for display and does not expose secrets.
- Domain-specific DMARC aggregate-report mailbox overrides now feed DNS lint and
  the mail-authentication wizard before falling back to the workspace default.
- The default browser policy no longer allows inline scripts; Alpine expression
  compatibility still keeps `unsafe-eval` until the CSP runtime migration is
  complete.

## [0.3.0] - 2026-02-09

### Added
- Database persistence with SQLAlchemy ORM (SQLite and PostgreSQL support)
- Database migrations with Alembic
- Persistent storage replacing in-memory data store

### Security
- Fixed missing authentication on admin endpoints (CRITICAL)
- Replaced default SECRET_KEY with secure auto-generation (CRITICAL)
- Replaced ElementTree with defusedxml to prevent XXE attacks (HIGH)
- Fixed IMAP credentials exposure in URL query parameters (HIGH)
- Added multi-layer file upload validation (HIGH)
- Added security headers middleware (CSP, X-Frame-Options, HSTS, etc.) (MEDIUM)
- Restricted CORS configuration (MEDIUM)
- Sanitized error responses to prevent information disclosure (MEDIUM)
- Added comprehensive security test suite

## [0.2.0] - 2026-01-15

### Added
- IMAP integration for automatic DMARC report fetching
- Background task scheduler for periodic mailbox polling
- IMAP configuration UI with connection testing
- Manual sync trigger and status indicators

## [0.1.0] - 2025-12-01

### Added
- Initial release of DMARQ
- DMARC XML report parsing (supports XML, ZIP, and GZIP formats)
- In-memory storage of report data for up to 5 domains
- Simple dashboard UI showing DMARC compliance statistics
- Report upload via web interface
- Domain overview with compliance rates and email statistics
- Docker Compose deployment support
- FastAPI backend with Jinja2 templates and Tailwind CSS

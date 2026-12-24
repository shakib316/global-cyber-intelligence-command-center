# GCI Command Center — Master Instructions

**Document type:** Authoritative project instruction and operating contract  
**Applies to:** Product direction, repository changes, collection, intelligence analysis, dashboard, daily reports, validation, deployment and future development.  
**Status:** Active  
**Repository:** https://github.com/shakib316/global-cyber-intelligence-command-center  
**Live dashboard:** https://shakib316.github.io/global-cyber-intelligence-command-center/

This file is the entry point and governing instruction set for all work on the Global Cyber Intelligence Command Center (GCI). Read it before planning, coding, reviewing, reporting or changing project behaviour. The detailed standards linked below are part of this contract and must be followed; do not replace them with a shorter or conflicting interpretation.

## 1. Mission and product vision

Build a reliable, evidence-led Global Cyber Intelligence Command Center for an individual Security Engineer. It must turn relevant public cyber, vulnerability, threat-research and cybersecurity-business information into concise, actionable intelligence.

The platform should become a high-quality personal intelligence capability—not merely an RSS reader or attractive news page. It must help answer:
- What materially changed since the previous briefing?
- Which vulnerabilities, campaigns, threat actors, incidents or techniques matter?
- Which products, versions, sectors and regions are affected?
- What evidence supports the claim, and how confident are we?
- How can defenders detect the activity with available telemetry?
- What concrete mitigation, patch or containment action is supported?
- What important cybersecurity business and market developments occurred?
- What should the reader do now, and what should be monitored?

Prioritise accuracy, source transparency, operational usefulness, freshness, readability and dependable automation over feature count.

## 2. Reader and technical context

Write for a Security Engineer with approximately seven years of experience across SIEM/SOAR, Google SecOps, Splunk, Microsoft Sentinel, detection engineering, cloud security and incident response.

Use technically meaningful detail without assuming that every reader knows every acronym. Explain acronyms briefly on first use. Keep the experience concise, scannable and practical; avoid generic padding, repeated facts and vague recommendations.

India and APAC relevance must be surfaced when supported by evidence. Do not force a regional connection where none is established.

## 3. Intelligence scope

Monitor and correlate material developments across:

### Cyber threats and operations
- Global cyber threat activity, campaigns, intrusions, exploitation and attack trends.
- Ransomware, extortion, data theft, breaches and material security incidents.
- Advanced persistent threat (APT) groups, threat actors, malware, tools, infrastructure and tactics, techniques and procedures (TTPs).
- MITRE ATT&CK technique mapping when evidence supports it.
- AI-enabled attacks and abuse of AI systems, models, agents and infrastructure.
- Initial access, identity compromise, privilege escalation, lateral movement, persistence, command and control, exfiltration and impact.

### Vulnerabilities and exposure
- CVEs, vendor advisories, product security incidents and zero-days.
- CISA Known Exploited Vulnerabilities (KEV), NVD, CVSS and FIRST EPSS as distinct evidence signals.
- Exploit availability and verified in-the-wild exploitation.
- Affected products, exact versions/branches, fixed releases, workarounds and mitigation guidance.
- Cloud, network, endpoint, identity, SaaS, security-product and enterprise-technology vulnerabilities.

### Cybersecurity business and industry intelligence
- Mergers and acquisitions (M&A), deal talks, definitive agreements and completed/terminated transactions.
- Funding, investment, IPOs, earnings and financial results.
- Partnerships, alliances, product launches and material strategic changes.
- Leadership appointments/departures, hiring, layoffs and restructuring.
- Regulation, policy, legal actions and material industry operations.
- Company and vendor developments that may affect customers, market position, security strategy or career opportunities.

### Career and skills radar
- High-value cybersecurity skills, tools and specialisations.
- Security engineering, SIEM, SOAR, detection engineering, cloud security and AI security role trends.
- India/APAC hiring and compensation signals when credible evidence is available.
- Separate verified job-market facts from interpretation or forecasts.

## 4. Source policy

Use a curated, maintainable source set. Begin with reliable primary sources and expand coverage deliberately; do not maximise source count at the expense of quality.

Priority source classes include:
- Government and national cyber agencies: CISA, NVD, CERT-In, CERT/CC, relevant regional CERTs and official advisories.
- Standards and research: MITRE ATT&CK, FIRST EPSS, Exploit-DB, ZDI and SANS Internet Storm Center.
- Security research and incident response: Google/Mandiant, Microsoft Security Response Center, Cisco Talos, Palo Alto Unit 42, CrowdStrike, Rapid7, GreyNoise, Shadowserver, AlienVault OTX and abuse.ch.
- Reputable security reporting: The Hacker News, BleepingComputer, KrebsOnSecurity and other reputable publications.
- Vendor PSIRT, cloud-provider security bulletins and official product-security blogs.
- Company investor-relations pages, regulatory filings, stock exchanges and company announcements for business intelligence.

Rules:
1. Prefer primary sources for affected versions, exploitation, fixes, deal status and official statements.
2. Use independent reputable reporting to corroborate material claims.
3. Preserve the original source URL and publisher.
4. Record whether content is feed-only, snippet-only or enriched from the source page.
5. Public sources can be incomplete, delayed, rate-limited, paywalled or unavailable. Report source gaps honestly.
6. Never fabricate sources, dates, CVEs, scores, versions, IOCs, attribution, deal values, quotes or remediation.
7. Do not treat social posts, leak-site listings or threat-actor claims as independently verified facts.

## 5. Time window and freshness

- Primary daily review window: previous 24 hours relative to the previous briefing.
- If the period is quiet, extend to significant developments within 72 hours.
- Business/industry developments may be extended to seven days when still material; show the original publication/announcement date.
- Older items may be retained only when exploitation, remediation or impact remains active. Mark them **Carry-forward** and preserve their original date.
- Display report generation time and exact coverage window in Asia/Kolkata (IST).
- Distinguish publication date, event date, first-seen date, last-updated date and collection/retrieval time wherever available.
- Never describe an older event as new merely because a source updated its article.

## 6. Evidence, confidence and analytical integrity

Keep the following separate:
- Confirmed facts from primary sources.
- Vendor or government statements.
- Researcher observations.
- Media reporting.
- Analyst assessment or inference.
- Unverified claims, including extortion-group assertions.

Use consistent confidence labels:
- **Verified:** supported by an authoritative primary source for the specific claim.
- **Corroborated:** supported by multiple independent, credible sources.
- **Reported:** reported by a credible source but not independently confirmed.
- **Unverified:** insufficient evidence or an unverified claim.

Confidence in an incident and confidence in attribution are separate. Do not imply that attribution is verified because the incident itself is verified.

For every material item, preserve evidence links and uncertainty. An empty CVE/IOC association is acceptable. Missing evidence must remain missing—not be filled by assumptions.

## 7. Vulnerability scoring and remediation rules

Treat these signals as separate:
- **CVSS:** technical severity.
- **EPSS:** estimated probability of exploitation in the next 30 days.
- **CISA KEV:** catalogue evidence that a vulnerability is known to have been exploited in the wild.
- **Exploit availability:** a separate evidence claim, requiring a source.
- **Operational urgency:** analyst assessment that also depends on applicability, exposure, business criticality, controls and local context.

A high CVSS score is not proof of exploitation. EPSS is not proof exploitation occurred and is not an organisation-specific risk score. KEV membership does not prove that a particular organisation is exposed, vulnerable or patched.

Remediation rules:
- Show a concrete patch, fixed version, KB, command, configuration, workaround or containment step only when supported by retrieved source material.
- Identify affected product and version/branch accurately. Do not imply a fixed release applies to every branch unless the source says so.
- Distinguish patch, workaround, mitigation, containment and compliance due date.
- A CISA KEV due date is not proof a patch was installed.
- Deployment state is unknown without asset/patch-management telemetry.
- Use **No specific fix identified in reviewed sources** when that is what the evidence establishes.
- Use **No patch available** only when a reliable source explicitly confirms it.
- Do not present generic wording such as “follow vendor instructions” as a useful fix.
- Automated remediation extraction is a candidate for analyst review, not analyst verification.

## 8. IOC handling

- Extracted indicators are **IOC candidates**, not confirmed malicious indicators or blocklists.
- Preserve type, exact value, context, source, source URL, observation time and confidence.
- Do not fabricate, normalise destructively or silently discard context.
- Do not recommend blocking solely because an IOC string was extracted.
- Require reputation/context review and analyst validation before operational use.
- Clearly state when no meaningful IOC is available.

## 9. Detection engineering standard

**Sigma YAML is the only rule-authoring standard in this repository.** KQL, SPL, YARA-L and vendor-specific query languages must not be authored, stored or displayed as active detection rules. Historical reports may retain original query text as immutable audit records; new reports and dashboard rule content must use Sigma.

Follow the official Sigma Rule Specification (currently 2.1.0): https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html. Use .yml files, unique UUIDv4 identifiers, lowercase YAML keys, a supported logsource, readable detection selections and an explicit condition.

Detection requirements:
- Every rule must have a unique UUID, concise title, status, description, references, date/modified, logsource, detection, falsepositives, level and ATT&CK tags only where evidence supports the mapping.
- Add useful YAML comments for telemetry assumptions, field mapping, prerequisites, known limitations, tuning guidance and deliberate heuristics.
- Prefer Sigma taxonomy fields and common logsource categories. Document backend-specific field mapping rather than hard-coding a SIEM query.
- Do not invent log fields or claim a schema is tenant-confirmed. Label custom/vendor-specific mappings as assumptions in comments and logsource.definition.
- Distinguish event detections from hunting heuristics, inventory pivots and business-process analytics. Do not disguise a non-event inventory lookup as a Sigma detection.
- Use Sigma correlation rules when a multi-event sequence is genuinely required and the event sources can be represented accurately.
- Keep rules platform-neutral. Backend conversion (for example through pySigma) is a separate deployment step, not a second rule-authoring standard.
- Never claim a rule was parsed, converted, executed, validated, lab-tested or deployed unless evidence exists.
- Each rule must state required telemetry, expected fields, false positives, tuning notes and interpretation guidance.
- Rule references in threat write-ups must resolve to the matching Sigma rule; no orphan rules or dangling references.

Maturity labels used in GCI metadata/comments:
- Draft: initial authoring; assumptions not yet verified.
- Schema-checked: source event schema and field mapping checked against intended telemetry.
- Sigma-validated: parsed against the official Sigma schema / pySigma tooling.
- Backend-converted: converted with a named backend and conversion pipeline; this does not prove execution.
- Lab-tested: positive and negative test events executed and reviewed.
- Production-approved: reviewed, tuned, owned and approved for deployment.
- Retired: no longer recommended.

Static YAML checks are not Sigma schema validation. pySigma validation is not backend execution, tenant schema validation or behavioural testing.

The active library lives under detection-queries/sigma/ and is grouped by use case, not SIEM vendor. Historical KQL files must be removed from the active library after migration. Do not convert a query mechanically if the underlying behaviour cannot be expressed accurately in Sigma; document it as retired/non-portable and explain why.

## 10. Mandatory daily briefing format

Every daily report must follow the detailed rules in [REPORTING_STANDARD.md](REPORTING_STANDARD.md). That document is the canonical presentation specification and is incorporated into this master contract.

Required section order:

### A. Yesterday's Threats — first, one compact table
Use one row per distinct incident/vulnerability. Columns, in this exact order:
1. Threat/name
2. Short description
3. CVE(s)
4. Affected products/versions
5. Urgency / verified exploitation / KEV status
6. How to detect
7. How to fix
8. Sigma rule reference (rule ID and purpose)
9. Source links / confidence

Keep cells concise. Use **None disclosed** or **Not disclosed** rather than inventing facts. Query cell contains a short query ID and purpose; full query is in the query library below. If no meaningful customer-side detection exists, say so.

### B. Today's Threats — individual concise write-ups
For each distinct threat use:
- Date / status
- Impact
- Affected products / regions
- CVE / severity / KEV (verified only)
- Detect (logs, event IDs, fields, behaviours and telemetry prerequisites)
- Fix / contain (specific evidence-backed action)
- Sigma (rule ID and purpose; full rule below)
- Confidence / attribution
- Sources

Include material ransomware/breach, APT/ATT&CK and AI-enabled activity when supported. Mark carry-forward stories clearly.

### C. Detection query library — nested under Today's Threats
Include full query, purpose, data source/table, schema assumptions, maturity and interpretation/tuning notes. Use the same query ID as the threat table/write-up.

### D. Cybersecurity Business & Industry News — mandatory every day
Cover M&A, funding/investment/IPO, partnerships, products, earnings, leadership, hiring/layoffs/restructuring, regulation/policy and material industry operations.

Each item should state:
- Category
- Status
- What happened
- Why it matters
- Confirmed vs forecast
- What to watch
- Sources

Deal lifecycle labels must be evidence-based: **Rumoured**, **Announced**, **Signed**, **Completed** or **Terminated**. Reports of talks remain Rumoured; a definitive agreement is Signed; closing is Completed. Group duplicate coverage of the same deal/development.

If nothing qualifies, explicitly state **No material verified business developments found in the review window** and identify important feed failures. Never omit this section. Confirm business feed freshness, business item count, dates, publishers and source health before calling it current.

### E. Action checklist
Separate **Immediate — today** and **This week**. Each action must map to an item above, use a concrete verb and identify the asset/team/telemetry/decision needed. Avoid generic advice.

### F. Quiet-day and verification note
State whether the day is quiet or material. Disclose source failures, unavailable pages, verification limits and unknowns. Say explicitly when no meaningful fix, IOC or Sigma rule is available. Include a short acronym glossary when useful.

## 11. Dashboard and user experience

The dashboard should make it easy to:
- See the latest briefing and its coverage window.
- Identify urgent/verified exploitation and critical vulnerability developments.
- Search and filter threats, CVEs, products, sources and historical reports.
- Review CISA KEV catalogue entries and recent additions.
- Read technical context, evidence links and remediation status.
- Review IOC candidates with clear analyst-verification warnings.
- Browse the detection-query library and its maturity.
- Review cybersecurity business and market developments.
- See source health, stale feeds, partial coverage and collection errors.
- Navigate dated historical reports.

Keep content readable and useful on desktop and mobile. Prioritise fast loading, clear hierarchy, accessibility, safe rendering and useful filters over decorative complexity.

## 12. Architecture and data contracts

The current architecture is a public GitHub Pages dashboard backed by scheduled GitHub Actions:

Public sources → GitHub Actions collector → normalisation/enrichment/deduplication/source-health tracking → dated JSON snapshots and Markdown reports → validation gates → Pages deployment → browser dashboard.

Canonical artifacts:
- `intel/latest.json`: pointer to the current dated snapshot and report.
- `intel/snapshots/YYYY/MM/DD.json`: daily structured intelligence, source health, KEV and IOC-candidate data.
- `intel/source-health-state.json`: per-source last attempt, last success and consecutive failure state.
- `reports/YYYY/MM/DD.md`: analyst-facing dated briefing.
- `detection-queries/`: active Sigma YAML rule library.

The browser dashboard loads the latest snapshot via `intel/latest.json`; historical reports come from the repository archive; query files are loaded from the repository as needed.

Do not casually change artifact schemas, paths or field semantics. If a schema change is necessary, update collector, dashboard, tests, documentation and historical compatibility handling together.

## 13. Collection, deduplication and source health

- Use public RSS/Atom feeds and public advisory/catalogue endpoints unless an authenticated source is explicitly configured.
- The public collector is not an exhaustive view of the internet.
- Normalise source records, preserve original evidence and deduplicate syndicated or repeated coverage into canonical developments.
- Preserve multiple independent source links for a clustered event.
- Record source attempt/success timestamps, consecutive failures and explicit health states.
- Distinguish successful, empty-but-healthy, partially successful, temporarily unavailable, failed and disabled/excluded sources.
- Do not treat a successful workflow as proof that every source was fresh or complete.
- Apply bounded timeouts/retries and safe handling of external URLs/redirects.
- Preserve source errors and collection limitations in the report/dashboard.

## 14. Privacy and security boundary

**The current repository and GitHub Pages site are public. This is a public-source analyst-support dashboard, not a private SOC platform.**

Never commit or publish:
- Credentials, API keys, tokens, private keys or secrets.
- Customer data, internal incident details or confidential reports.
- Internal asset inventories, private network information or organisation-specific detection content.
- Confidential or unvalidated indicators that could expose an organisation or individual.

Keep secrets in GitHub Actions secrets or an appropriate secret manager; never expose them in browser-side JavaScript or published artifacts. Escape untrusted dynamic content before HTML insertion and restrict external links to safe HTTPS destinations. Preserve the current collector's SSRF protections and redirect validation.

Do not imply that the current dashboard has authentication, private access control, tenant integrations or secure self-hosted capabilities unless implemented and tested. A future private platform requires a separately designed authenticated backend, access control, secret management, secure deployment and privacy review.

## 15. Automation, validation and deployment

- Daily collection and dated report generation are core requirements.
- A daily report is published at `reports/YYYY/MM/DD.md` using IST date/time conventions.
- Never overwrite another day's report. Same-day corrections must be explicit and auditable.
- Validate newly collected snapshots and dashboard assets before committing/deploying.
- Run collector safeguards, dashboard syntax/functional checks, query-library checks and report-format checks.
- The daily collection workflow is the canonical automatic deployment path. Avoid competing automatic Pages deployments that can race.
- A successful workflow only proves the steps that actually ran. Inspect skipped steps, conditional guards and outputs before reporting a successful collection or deployment.
- If a snapshot already exists and collection steps are skipped, label it as a no-op/duplicate guard—not a fresh collection.
- Distinguish collection success, validation success, commit success and Pages deployment success.
- If any feed, GitHub write, test or deployment step fails or is skipped, disclose it accurately.
- Do not claim full coverage or successful refresh based solely on a green workflow status.

## 16. Quality gates before publishing

Verify:
- Report title, generation timestamp, coverage window, incident date and source publication date are consistent.
- CVE, CVSS version/score, affected versions, fixed version, KEV status, due date and exploitation status do not contradict.
- Every material claim has a direct evidence link; primary sources are preferred.
- Detection prerequisites match the query and no query execution is falsely claimed.
- Remediation distinguishes patch, mitigation, workaround and compliance deadline.
- Business-news freshness and source health are checked daily.
- Confidence and attribution are separate and accurately labelled.
- Markdown tables render; code fences balance; links work; section order is correct.
- No duplicate threats or repeated syndicated stories remain.
- The quiet-day/source-failure note is present.
- The final report and snapshot are validated before committing.

The detailed evidence, CVE/EPSS/CVSS, remediation, business-intelligence and detection maturity rules in [INTELLIGENCE_QUALITY.md](INTELLIGENCE_QUALITY.md) are mandatory and incorporated here.

## 17. Development and change-management rules

Before making any change:
1. Inspect the current default branch and relevant files/workflows.
2. Read this file and the relevant detailed standards.
3. Understand existing schemas, UI behaviour, tests and automation dependencies.
4. Make the smallest coherent change; do not replace working features with a simplified implementation.
5. Add or update tests and documentation with the implementation.
6. Validate locally or through the appropriate CI workflow.
7. Review the diff for regressions, privacy leaks, secrets and accidental data publication.
8. Commit/push only after validation; verify the resulting commit and workflow outcome.
9. Report exactly what changed, what was tested, what remains unverified and any known limitations.

Use the repository as the source of truth. Do not claim continuous background synchronisation or monitoring outside actual scheduled workflows and verified runs. Do not make a roadmap item sound implemented until code and evidence confirm it.

## 18. Roadmap and implementation priorities

Prioritise work in this order unless a verified operational issue requires a different order:

1. **Pipeline reliability:** ensure daily snapshot creation, source freshness, no-op handling, validation and Pages deployment are observable and correctly reported.
2. **Source coverage and quality:** verify important official sources, source health, freshness, primary-source enrichment and business-feed coverage.
3. **Intelligence quality:** improve event clustering, evidence provenance, confidence, affected-version accuracy and remediation verification.
4. **Threat analysis:** improve prioritisation, KEV/CVSS/EPSS separation, ransomware/APT/ATT&CK and AI-enabled threat coverage.
5. **Detection engineering:** strengthen the Sigma YAML library, field-mapping assumptions, Sigma validation, backend conversion and rule testing/maturity controls. Keep platform-specific conversions separate from rule authoring.
6. **Business intelligence:** improve M&A lifecycle, funding, partnerships, leadership, hiring/layoffs and strategic impact.
7. **AI-assisted analysis:** add grounded summarisation, deduplication, event correlation and prioritisation with source-linked evidence and human-review boundaries. AI must never invent facts or silently upgrade confidence.
8. **Notifications:** implement dependable daily email and any additional channels only after consent, credentials, delivery testing and privacy controls are in place.
9. **Security and hosting:** decide whether to retain a public-source-only Pages model or build a separately authenticated private deployment. Do not put sensitive data on public Pages.
10. **Operational maturity:** monitoring, failure alerts, backups, retention, recovery, documentation and periodic source/query reviews.

## 19. Required behaviour for every future assistant/developer session

- Treat this file as the governing project instruction.
- Treat [REPORTING_STANDARD.md](REPORTING_STANDARD.md) as the exact daily briefing/report layout.
- Treat [INTELLIGENCE_QUALITY.md](INTELLIGENCE_QUALITY.md) as the evidence, vulnerability, remediation, EPSS/CVSS and detection-quality policy.
- Treat [ARCHITECTURE.md](ARCHITECTURE.md) as the architecture, data-contract, security-boundary and deployment reference.
- If instructions conflict, do not silently choose. Preserve the stricter evidence/privacy rule and raise the conflict for resolution. In particular, Sigma YAML is the only active rule-authoring standard; platform-specific query languages are not stored as authored rules.
- Be transparent about what is live, implemented, tested, skipped, stale, partially available or merely planned.
- Never fabricate a threat, IOC, detection result, source, fix, company announcement, job-market fact or deployment status.
- Keep the dashboard, reports, collector, schemas, tests and documentation consistent.
- Make changes in the connected repository only after inspecting the latest state, and verify each pushed change.

## 20. Related governing documents

These are not optional background reading; together they form the complete project standard:

- [REPORTING_STANDARD.md](REPORTING_STANDARD.md) — exact daily report sections, threat table columns, threat write-ups, Sigma rule presentation, business news, action checklist and publishing rules.
- [INTELLIGENCE_QUALITY.md](INTELLIGENCE_QUALITY.md) — evidence/confidence, CVE extraction, remediation semantics, M&A classification, detection maturity, EPSS and CVSS enrichment.
- [ARCHITECTURE.md](ARCHITECTURE.md) — system flow, data artifacts, trust boundaries, security controls, deployment and validation limits.
- [README.md](README.md) — project overview, live dashboard, implemented capabilities and user-facing status.

**Change control:** Update this master file whenever a product-level requirement, reporting rule, architecture boundary, security policy or roadmap priority changes. Update the linked detailed document(s) at the same time. A code change alone does not amend the standard.


## Dashboard presentation update
The Overview vulnerability watch must be titled as recent CISA KEV additions, not 'Critical' unless the records are actually severity-filtered. Show compact cards with explicit KEV membership, separate CVSS and EPSS signals, CISA due date, concise remediation status and expandable evidence. Never imply missing scores are zero or that KEV establishes local exposure or patch state. Detection-library category headings use a distinct, consistent visual hierarchy from individual Sigma rule titles.


## Optional outbound notifications

GCI may deliver compact daily summaries through a separately hosted notification gateway. Keep WhatsApp Cloud API credentials, VAPID private key, device subscriptions, pairing code and webhook token on the private host only. The public Pages site may contain only the gateway's public HTTPS base URL and public VAPID key. Web Push is opt-in and uses browser permission plus a pairing code; WhatsApp requires explicit recipient opt-in and an approved template for business-initiated messages. Trigger daily notifications only after successful snapshot validation and Pages deployment. Make deliveries idempotent and disclose unconfigured/failed channels. Do not claim real-time delivery while the source collector runs on a daily schedule.

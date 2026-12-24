# Sigma Detection Rule Changelog

Record every new rule, material logic/schema change, maturity promotion and retirement. Link the pull request or commit where possible.

## 2026-12-24 — Sigma migration
- Adopted Sigma YAML as the sole detection-rule authoring standard across the master instructions, reporting standard, quality standard, architecture and live dashboard.
- Replaced the KQL-based Detection Queries tab with searchable use-case categories and expandable, copyable Sigma YAML.
- Added commented Draft Sigma rules for endpoint execution/persistence, identity, Linux, network, cloud/container, vulnerability exploitation, virtualization and business-process abuse.
- Consolidated the payment-change/payment-release sequence into a Sigma multi-document temporal correlation rule.
- Replaced collector-generated KQL IOC hunts with analyst-review Sigma YAML candidates; candidates are not verified IOCs or automatic blocklists.
- Removed legacy KQL templates, active hunts and generated KQL artifacts. Historical daily reports remain dated audit records and are not rewritten.
- Retired rare-destination frequency analysis because its rarity/cardinality logic is environment-specific and cannot be preserved accurately as a simple portable event rule.
- Retired software inventory review because it is an inventory pivot, not an event-based detection.
- Added Sigma YAML structural validation and GitHub Actions quality checks. Current rules remain Draft; no tenant validation, backend conversion, lab testing or deployment is claimed.

## Entry template
- Date:
- Sigma rule ID:
- Change: Added / Updated / Promoted / Retired
- Reason and source:
- Logsource / field mapping changes:
- Validation evidence:
- Reviewer:

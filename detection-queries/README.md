# Sigma Detection Rule Library

**Authoring standard:** Sigma YAML only (Sigma Rule Specification 2.1.0).  
**Dashboard:** Detection Queries tab in the [live GCI Command Center](https://shakib316.github.io/global-cyber-intelligence-command-center/).

The library is grouped by defensive use case rather than SIEM vendor. Each rule is portable Sigma YAML; a SIEM-specific query is generated only as a separate deployment/conversion artifact.

## Browse by use case

| Category | Folder | Coverage |
|---|---|---|
| Endpoint & Execution | [sigma/endpoint](sigma/endpoint/) | Browser process flags, PowerShell execution, scheduled-task/service persistence |
| Identity & Access | [sigma/identity](sigma/identity/) | Entra role and application changes |
| Linux & Persistence | [sigma/linux](sigma/linux/) | SSH authentication bursts, router persistence strings |
| Network & Egress | [sigma/network](sigma/network/) | Scoped private-network egress from self-hosted Mail Assure |
| Cloud & Containers | [sigma/cloud](sigma/cloud/) | Kubernetes Secret access |
| Vulnerability Exploitation | [sigma/vulnerability](sigma/vulnerability/) | MONAI Label, Xen Orchestra, Wing FTP and Idunno.AntiCsrf investigation rules |
| Business-Process Abuse | [sigma/business](sigma/business/) | Payment beneficiary changes and payment-release correlation |
| Virtualization | [sigma/virtualization](sigma/virtualization/) | vCenter management-plane investigation keywords |

## Required rule metadata and comments

Every rule must include a unique UUIDv4, title, status, description, references where available, date, modified date, logsource, detection, false positives, level and evidence-backed ATT&CK tags. Add comments for telemetry prerequisites, source-field mapping, schema assumptions, tuning and known limitations.

Use Sigma taxonomy fields wherever practical. Custom log sources and fields must be explicitly documented; never claim they are confirmed in a tenant unless verified.

## Maturity lifecycle

- **Draft** — initial authoring; source schema and field assumptions not verified.
- **Schema-checked** — source event schema and field mapping checked.
- **Sigma-validated** — parsed against the Sigma schema / pySigma tooling.
- **Backend-converted** — converted with a named backend; this is not proof of execution.
- **Lab-tested** — positive and negative test events executed and reviewed.
- **Production-approved** — owned, tuned and approved for deployment.
- **Retired** — no longer recommended, with reason recorded.

All current rules are Draft. They have not been validated against the user's tenant, parsed through pySigma, converted to a backend, lab-tested or deployed.

## Portability and retired legacy hunts

Two legacy KQL entries were not converted into active Sigma rules:
- Rare-destination frequency hunt: its distinct-source cardinality and rarity baseline are environment-specific behavioural analytics, not safely preserved by a direct event-rule translation.
- Software inventory review: this is an asset inventory pivot, not an event detection. Map software/version inventory to vulnerability exposure management rather than presenting it as a Sigma alert.

Historical daily reports remain unchanged as dated audit records.

## Engineering and validation

- Keep Sigma YAML as the source of truth.
- Use Sigma correlation rules for multi-event relationships when the backend supports the required grouping and temporal semantics.
- Backend conversion must name the target, pySigma backend/plugin and processing pipeline. Unsupported features must fail or be called out; never silently weaken a rule.
- Add positive/negative test fixtures before promoting maturity.
- Do not auto-block, disable accounts or perform response actions from these rules without a separately approved response workflow.

Run locally:

```bash
python -m pip install pysigma\npython scripts/validate_detection_queries.py
```

The repository validator performs structural checks and uses pySigma (and PyYAML) when installed. It is not a substitute for official Sigma schema validation, pySigma parsing, backend conversion, target-schema validation or behavioural testing.

## Official references

- [Sigma Rules Specification 2.1.0](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
- [Sigma Correlation Rules Specification 2.1.0](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
- [Sigma rule writing guide](https://sigmahq.io/docs/basics/rules.html)

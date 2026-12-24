#!/usr/bin/env python3
"""Structural checks for the GCI Sigma YAML rule library.

This is not a replacement for the official Sigma JSON schema or pySigma validation.
"""
from pathlib import Path
import re
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
RULE_ROOT = ROOT / "detection-queries" / "sigma"
REQUIRED_RULE_KEYS = {"title", "id", "status", "description", "logsource", "detection", "falsepositives", "level"}
REQUIRED_CORRELATION_KEYS = {"title", "id", "status", "description", "correlation", "falsepositives", "level"}
VALID_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
VALID_LEVEL = {"critical", "high", "medium", "low", "informational"}

def error(errors, path, message):
    errors.append(f"{path}: {message}")

def load_yaml_documents(path, content, errors):
    """Use PyYAML when present; retain explicit limited checks when absent."""
    try:
        import yaml
    except ImportError:
        return None
    try:
        docs = list(yaml.safe_load_all(content))
    except Exception as exc:
        error(errors, path, f"invalid YAML: {exc}")
        return []
    return [doc for doc in docs if doc is not None]

def check_uuid(value):
    try:
        parsed = uuid.UUID(str(value))
        return parsed.version == 4
    except (ValueError, TypeError, AttributeError):
        return False

def validate():
    errors = []
    rules = sorted(RULE_ROOT.rglob("*.yml")) if RULE_ROOT.exists() else []
    if not rules:
        errors.append("No Sigma YAML rules found under detection-queries/sigma/")
    all_ids = {}
    all_names = set()
    correlation_references = []
    for path in rules:
        rel = path.relative_to(ROOT)
        content = path.read_text(encoding="utf-8")
        if not content.endswith("\n"):
            error(errors, rel, "missing final newline")
        if not re.search(r"^# GCI category:", content, re.M):
            error(errors, rel, "missing GCI category comment")
        if not re.search(r"^# GCI maturity:", content, re.M):
            error(errors, rel, "missing GCI maturity comment")
        if re.search(r"(?i)\b(TODO|REPLACE_ME|YOUR_TENANT_HERE)\b", content):
            error(errors, rel, "unresolved placeholder")
        if re.search(r"(?im)^\s*(let |DeviceProcessEvents|AuditLogs|CommonSecurityLog|Syslog|AzureDiagnostics)\b", content):
            error(errors, rel, "vendor query language detected in active Sigma YAML")
        docs = load_yaml_documents(rel, content, errors)
        if docs is None:
            # Fallback is deliberately limited: check the key structure but do not claim YAML parsing.
            for key in ("title:", "id:", "status:", "description:", "logsource:", "detection:", "condition:"):
                if key not in content:
                    error(errors, rel, f"missing expected Sigma key {key}")
            docs = []
        is_correlation_file = any(isinstance(item, dict) and 'correlation' in item for item in docs)
        for index, doc in enumerate(docs, 1):
            if not isinstance(doc, dict):
                error(errors, rel, f"document {index} is not a YAML mapping")
                continue
            title = doc.get("title")
            rule_id = doc.get("id")
            if not title:
                error(errors, rel, f"document {index} missing title")
            if not check_uuid(rule_id):
                error(errors, rel, f"document {index} ID must be a UUIDv4")
            elif rule_id in all_ids:
                error(errors, rel, f"duplicate rule ID {rule_id} also used by {all_ids[rule_id]}")
            else:
                all_ids[rule_id] = str(rel)
            if "correlation" in doc:
                missing = REQUIRED_CORRELATION_KEYS - set(doc)
                for key in sorted(missing):
                    error(errors, rel, f"correlation document {index} missing required Sigma key {key}")
                if doc.get("status") not in VALID_STATUS:
                    error(errors, rel, f"correlation document {index} has unsupported/missing status")
                if doc.get("level") not in VALID_LEVEL:
                    error(errors, rel, f"correlation document {index} has unsupported/missing level")
                corr = doc.get("correlation") or {}
                for key in ("type", "rules", "group-by", "timespan"):
                    if key not in corr:
                        error(errors, rel, f"correlation document {index} missing correlation.{key}")
                if corr.get("type") not in {"event_count", "value_count", "temporal", "temporal_ordered"}:
                    error(errors, rel, f"correlation document {index} has unsupported correlation type")
                correlation_references.extend((str(ref), str(rel)) for ref in corr.get("rules", []))
            else:
                # Sigma correlation constituent documents carry only event-rule fields and a name.
                # The Sigma specification reserves descriptive metadata for the outermost meta-rule.
                required = {"title", "id", "name", "logsource", "detection"} if is_correlation_file else REQUIRED_RULE_KEYS
                missing = required - set(doc)
                for key in sorted(missing):
                    error(errors, rel, f"document {index} missing required Sigma key {key}")
                if is_correlation_file:
                    forbidden = {"status", "description", "author", "references", "date", "modified", "falsepositives", "level", "tags"}
                    present = forbidden & set(doc)
                    if present:
                        error(errors, rel, f"correlation constituent document {index} must not define outer-rule metadata: {', '.join(sorted(present))}")
                else:
                    if doc.get("status") not in VALID_STATUS:
                        error(errors, rel, f"document {index} has unsupported/missing status")
                    if doc.get("level") not in VALID_LEVEL:
                        error(errors, rel, f"document {index} has unsupported/missing level")
                detection = doc.get("detection") or {}
                if not isinstance(detection, dict) or "condition" not in detection:
                    error(errors, rel, f"document {index} detection must contain a condition")
                logsource = doc.get("logsource") or {}
                if not isinstance(logsource, dict) or not any(k in logsource for k in ("category", "product", "service")):
                    error(errors, rel, f"document {index} logsource must declare category, product or service")
            name = doc.get("name")
            if name:
                if name in all_names:
                    error(errors, rel, f"duplicate Sigma rule name {name}")
                all_names.add(name)

    for reference, source in correlation_references:
        if reference not in all_names and reference not in all_ids:
            errors.append(f"{source}: correlation references unknown Sigma rule name/ID {reference}")

    legacy = sorted((ROOT / "detection-queries").rglob("*.kql"))
    if legacy:
        errors.append("Legacy KQL files remain in active detection-queries/: " + ", ".join(str(p.relative_to(ROOT)) for p in legacy))

    pysigma_available = False
    try:
        from sigma.collection import SigmaCollection
        # pySigma parses ordinary rules and multi-document correlation rule files as a ruleset.
        SigmaCollection.load_ruleset([RULE_ROOT])
        pysigma_available = True
        print("pySigma parsing: passed for the complete Sigma ruleset.")
    except ImportError:
        print("pySigma parsing: unavailable; PyYAML structural parsing only.")
    except Exception as exc:
        errors.append(f"pySigma ruleset parsing failed: {exc}")

    print(f"Scanned {len(rules)} Sigma YAML files; found {len(all_ids)} unique UUIDv4 identifiers.")
    try:
        import yaml  # noqa: F401
        print("PyYAML syntax parsing: available.")
    except ImportError:
        print("PyYAML syntax parsing: unavailable; only limited structural checks ran.")
    if errors:
        print("\nQUALITY CHECK FAILURES:")
        print("\n".join(f" - {item}" for item in errors))
        return 1
    print("Structural Sigma metadata checks passed.")
    print("LIMITATION: pySigma parsing validates Sigma syntax and rule structure, not backend conversion, tenant schema mapping, execution or behavioural testing.")
    return 0

if __name__ == "__main__":
    sys.exit(validate())

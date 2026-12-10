"""Load and validate Microsoft Sentinel analytics rules stored as YAML."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REQUIRED = [
    "id", "name", "description", "severity", "requiredDataConnectors", "queryFrequency", "queryPeriod",
    "triggerOperator", "triggerThreshold", "tactics", "relevantTechniques", "query", "entityMappings",
    "version", "kind",
]
SEVERITIES = {"Informational", "Low", "Medium", "High"}
TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation",
    "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement", "Collection", "Exfiltration",
    "CommandAndControl", "Impact",
}
ENTITY_IDENTIFIERS = {
    "Account": {"FullName", "Name", "UPNSuffix", "AadUserId", "Sid", "ObjectGuid"},
    "Host": {"HostName", "FullName", "DnsDomain", "AzureID"},
    "IP": {"Address"},
    "URL": {"Url"},
    "CloudApplication": {"Name", "AppId", "InstanceName"},
    "File": {"Name", "Directory"},
    "Process": {"CommandLine", "ProcessId"},
    "DNS": {"DomainName"},
    "AzureResource": {"ResourceId"},
}
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
DURATION_RE = re.compile(r"^(\d+)([mhd])$")
UNIT_MINUTES = {"m": 1, "h": 60, "d": 1440}


def minutes(duration: str) -> int:
    match = DURATION_RE.match(str(duration))
    if not match:
        raise ValueError(f"bad duration '{duration}' (use e.g. 5m, 1h, 14d)")
    return int(match.group(1)) * UNIT_MINUTES[match.group(2)]


def iso_duration(duration: str) -> str:
    """Convert '1h' / '14d' / '5m' to the ISO 8601 form the Sentinel API expects."""
    value, unit = DURATION_RE.match(duration).groups()
    return f"P{value}D" if unit == "d" else f"PT{value}{unit.upper()}"


@dataclass
class Rule:
    path: Path
    data: dict
    errors: list[str] = field(default_factory=list)

    def __getitem__(self, key):
        return self.data[key]


def load_rules(root: Path) -> list[Rule]:
    rules = []
    for path in sorted(root.rglob("*.yaml")):
        with path.open(encoding="utf-8") as fh:
            rules.append(Rule(path, yaml.safe_load(fh) or {}))
    return rules


def _balanced(query: str) -> bool:
    """Cheap sanity check: brackets balance once string literals are removed."""
    stripped = re.sub(r'@?"(?:[^"\\]|\\.)*"|@?\'(?:[^\'\\]|\\.)*\'', '""', query)
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    for ch in stripped:
        if ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack


def validate(rule: Rule) -> list[str]:
    d, errors = rule.data, []

    missing = [k for k in REQUIRED if k not in d]
    if missing:
        return [f"missing fields: {', '.join(missing)}"]

    try:
        uuid.UUID(str(d["id"]))
    except ValueError:
        errors.append("id is not a GUID")

    if d["severity"] not in SEVERITIES:
        errors.append(f"severity must be one of {sorted(SEVERITIES)}")

    bad_tactics = [t for t in d["tactics"] if t not in TACTICS]
    if bad_tactics:
        errors.append(f"unknown tactics: {bad_tactics}")

    bad_tech = [t for t in d["relevantTechniques"] if not TECHNIQUE_RE.match(str(t))]
    if bad_tech:
        errors.append(f"techniques must look like T1234 or T1234.001: {bad_tech}")

    try:
        freq, period = minutes(d["queryFrequency"]), minutes(d["queryPeriod"])
        if freq < 5:
            errors.append("queryFrequency must be at least 5m")
        if period < freq:
            errors.append("queryPeriod must be at least queryFrequency, or events are missed")
        if period > 14 * 1440:
            errors.append("queryPeriod cannot be longer than 14d")
    except ValueError as exc:
        errors.append(str(exc))

    if d["triggerOperator"] not in {"gt", "lt", "eq"}:
        errors.append("triggerOperator must be gt, lt or eq")

    query = str(d["query"])
    if not _balanced(query):
        errors.append("query has unbalanced brackets")

    tables = {t for c in d["requiredDataConnectors"] for t in c.get("dataTypes", [])}
    for table in tables:
        if not re.search(rf"\b{re.escape(table)}\b", query):
            errors.append(f"data type '{table}' is listed but not used in the query")

    for mapping in d["entityMappings"]:
        etype = mapping.get("entityType")
        if etype not in ENTITY_IDENTIFIERS:
            errors.append(f"unknown entity type '{etype}'")
            continue
        for fm in mapping.get("fieldMappings", []):
            if fm.get("identifier") not in ENTITY_IDENTIFIERS[etype]:
                errors.append(f"{etype} has no identifier '{fm.get('identifier')}'")
            column = fm.get("columnName", "")
            if not re.search(rf"\b{re.escape(column)}\b", query):
                errors.append(f"entity column '{column}' does not appear in the query")

    return errors


def validate_all(rules: list[Rule]) -> dict[Path, list[str]]:
    problems: dict[Path, list[str]] = {}
    seen_ids: dict[str, Path] = {}
    seen_names: dict[str, Path] = {}
    for rule in rules:
        errors = validate(rule)
        rid, name = str(rule.data.get("id")), rule.data.get("name")
        if rid in seen_ids:
            errors.append(f"duplicate id (also in {seen_ids[rid]})")
        if name in seen_names:
            errors.append(f"duplicate name (also in {seen_names[name]})")
        seen_ids.setdefault(rid, rule.path)
        seen_names.setdefault(name, rule.path)
        if errors:
            problems[rule.path] = errors
    return problems

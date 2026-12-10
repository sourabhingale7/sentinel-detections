import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build  # noqa: E402
from rules import Rule, iso_duration, load_rules, validate, validate_all  # noqa: E402

RULES = load_rules(ROOT / "rules")
GOOD = RULES[0].data


def broken(**changes):
    data = copy.deepcopy(GOOD)
    data.update(changes)
    return validate(Rule(Path("x.yaml"), data))


def test_repository_rules_are_valid():
    assert len(RULES) >= 10
    assert validate_all(RULES) == {}


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"id": "not-a-guid"}, "GUID"),
        ({"severity": "Critical"}, "severity"),
        ({"tactics": ["Hacking"]}, "unknown tactics"),
        ({"relevantTechniques": ["1110"]}, "techniques"),
        ({"queryFrequency": "1h", "queryPeriod": "30m"}, "at least queryFrequency"),
        ({"queryPeriod": "30d"}, "14d"),
        ({"queryFrequency": "1w"}, "bad duration"),
        ({"query": "SigninLogs | where (a == 1"}, "unbalanced"),
        ({"entityMappings": [{"entityType": "IP", "fieldMappings": [{"identifier": "Address", "columnName": "Nope"}]}]},
         "does not appear"),
        ({"entityMappings": [{"entityType": "Robot", "fieldMappings": []}]}, "unknown entity type"),
    ],
)
def test_validator_catches_mistakes(changes, message):
    errors = broken(**changes)
    assert any(message in e for e in errors), errors


def test_missing_fields_are_reported():
    data = copy.deepcopy(GOOD)
    del data["query"]
    assert "missing fields: query" in validate(Rule(Path("x.yaml"), data))[0]


def test_duplicate_ids_are_caught():
    twin = Rule(Path("twin.yaml"), copy.deepcopy(GOOD) | {"name": "Another name"})
    problems = validate_all([RULES[0], twin])
    assert any("duplicate id" in e for e in problems[Path("twin.yaml")])


def test_brackets_inside_strings_are_ignored():
    assert not broken(query=GOOD["query"] + '\n| extend x = "(unclosed"')


@pytest.mark.parametrize("raw,iso", [("5m", "PT5M"), ("1h", "PT1H"), ("14d", "P14D")])
def test_iso_duration(raw, iso):
    assert iso_duration(raw) == iso


def test_arm_template_shape():
    template = build.arm_template(RULES)
    assert len(template["resources"]) == len(RULES)
    props = template["resources"][0]["properties"]
    assert props["queryFrequency"].startswith("P")
    assert all("." not in t for t in props["techniques"])
    json.dumps(template)  # serialisable


def test_committed_build_output_is_up_to_date():
    committed = json.loads((ROOT / "dist" / "sentinel-rules.json").read_text())
    assert committed == build.arm_template(RULES), "Run python tools/build.py and commit the result"
    assert (ROOT / "docs" / "coverage.md").read_text() == build.coverage_markdown(RULES)

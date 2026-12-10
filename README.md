# Sentinel Detections

[![Validate rules](https://github.com/sourabhingale7/sentinel-detections/actions/workflows/validate.yml/badge.svg)](https://github.com/sourabhingale7/sentinel-detections/actions/workflows/validate.yml)
![Rules](https://img.shields.io/badge/rules-13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A detection-as-code library of **Microsoft Sentinel analytics rules** written in KQL. Each rule is mapped to **MITRE ATT&CK**, with entity mappings and tuning notes. Every change is checked in CI, and the rules are built into an ARM template you can deploy to a Sentinel workspace in one command.

It covers the attacks a SOC sees most in hybrid Microsoft and AWS estates: password spray, MFA fatigue, risky OAuth consent, privilege escalation in Entra ID, mailbox forwarding, credential dumping, log tampering and public S3 buckets.

## Rules

| Area | Rule | Severity | MITRE ATT&CK |
|---|---|---|---|
| Entra ID | [Password spray from a single IP](rules/identity/entra-password-spray.yaml) | Medium | T1110.003 |
| Entra ID | [MFA fatigue: repeated MFA denials](rules/identity/entra-mfa-fatigue.yaml) | High | T1621 |
| Entra ID | [Sign-in from a new country](rules/identity/entra-signin-new-country.yaml) | Medium | T1078.004 |
| Entra ID | [Privileged role assigned outside PIM](rules/identity/entra-privileged-role-outside-pim.yaml) | High | T1098.003 |
| Entra ID | [Consent to an app with high-risk permissions](rules/identity/entra-risky-oauth-consent.yaml) | Medium | T1528 |
| Microsoft 365 | [Inbox rule forwards or redirects mail](rules/m365/exchange-inbox-rule-forwarding.yaml) | Medium | T1114.003 |
| Endpoint | [PowerShell encoded command](rules/endpoint/powershell-encoded-command.yaml) | Medium | T1059.001, T1027 |
| Endpoint | [LSASS memory dump attempt](rules/endpoint/lsass-credential-dumping.yaml) | High | T1003.001 |
| Windows | [Security event log cleared](rules/endpoint/windows-security-log-cleared.yaml) | Medium | T1070.001 |
| Windows | [Brute force followed by a successful logon](rules/endpoint/windows-brute-force-then-success.yaml) | High | T1110.001 |
| AWS | [CloudTrail logging stopped or changed](rules/aws/aws-cloudtrail-tampering.yaml) | High | T1562.008 |
| AWS | [Root user console sign-in](rules/aws/aws-root-console-login.yaml) | High | T1078.004 |
| AWS | [S3 bucket opened to the public](rules/aws/aws-s3-made-public.yaml) | High | T1530 |

Full coverage by tactic: [docs/coverage.md](docs/coverage.md).

## Example rule

```kql
// MFA fatigue: one user denies or ignores 5+ MFA prompts in an hour
SigninLogs
| where ResultType in ("500121", "50074")
| summarize Denials = count(), SourceIPs = make_set(IPAddress, 20),
            FirstSeen = min(TimeGenerated) by UserPrincipalName
| where Denials >= 5
| join kind=leftouter (
    SigninLogs | where ResultType == "0"
    | summarize LastSuccess = max(TimeGenerated) by UserPrincipalName
  ) on UserPrincipalName
| extend ApprovedAfterPrompts = LastSuccess > FirstSeen   // likely compromise
```

## Rule format

Rules use the same YAML layout as the official [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) repository, plus a `tuning` field with advice for reducing false positives:

```yaml
id: <GUID>
name: MFA fatigue: repeated MFA denials for one user
severity: High
requiredDataConnectors: [{connectorId: AzureActiveDirectory, dataTypes: [SigninLogs]}]
queryFrequency: 1h
queryPeriod: 1h
tactics: [CredentialAccess]
relevantTechniques: [T1621]
query: |
  ...
entityMappings: [...]
tuning: |
  ...
```

## What CI checks

`tools/build.py --check` runs on every push and pull request and fails if a rule:

- is missing a field, or has an invalid GUID, severity, tactic or technique ID
- looks back less than it runs (`queryPeriod` < `queryFrequency`), which would miss events, or over Sentinel's 14-day limit
- lists a table in `requiredDataConnectors` that the query never uses
- maps an entity to a column the query does not output
- has unbalanced brackets in the KQL
- reuses another rule's ID or name

## Deploy to a Sentinel workspace

```bash
python tools/build.py      # writes dist/sentinel-rules.json and docs/coverage.md
az deployment group create \
  --resource-group <rg> \
  --template-file dist/sentinel-rules.json \
  --parameters workspace=<log-analytics-workspace-name>
```

Rules are created enabled. Test in a non-production workspace first, then tune thresholds to your environment.

## Add a rule

1. Copy a YAML file in `rules/<area>/` and give it a new GUID (`python -c "import uuid; print(uuid.uuid4())"`).
2. Write and test the KQL in Sentinel **Logs**.
3. Run `python tools/build.py` and `pytest`, then commit the rule with the regenerated `dist/` and `docs/` files.

## Author

Sourabh Ingale, Cloud Security Engineer · Microsoft SC-500, SC-300, AZ-104 · AWS SA Associate · CEH · [LinkedIn](https://www.linkedin.com/in/soourabhingale7)

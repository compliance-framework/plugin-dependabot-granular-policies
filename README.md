# Dependabot Granular Policies for the Compliance Framework

OPA/Rego policies designed for the **Granular** operational mode of the [CCF Dependabot Plugin](https://github.com/compliance-framework/plugin-dependabot).

## How this differs from `plugin-dependabot-policies`

The CCF Dependabot plugin supports two operational modes that determine how alerts are fed into the policy engine:

| | `plugin-dependabot-policies` (Bundled) | `plugin-dependabot-granular-policies` (Granular) |
|---|---|---|
| **Input unit** | All alerts for a repository | One alert at a time |
| **Evidence produced** | One evidence set per repository | One evidence set per alert / CVE |
| **Policy focus** | Aggregate counts and trends across alerts | State and attributes of a single alert |
| **Plugin config** | `operational-mode: Bundled` (default) | `operational-mode: Granular` |

### Bundled mode — input shape

Policies receive the full set of alerts for a repository in a single evaluation:

```json
{
  "alerts": [
    {
      "state": "open",
      "security_advisory": {
        "cve_id": "CVE-2024-1234",
        "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
        "cvss": { "score": 9.8 }
      },
      "security_vulnerability": { "severity": "critical" },
      "dependency": {
        "package": { "name": "lodash", "ecosystem": "npm" }
      }
    },
    {
      "state": "open",
      "security_advisory": {
        "cve_id": "CVE-2024-5678",
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "cvss": { "score": 7.5 }
      },
      "security_vulnerability": { "severity": "high" },
      "dependency": {
        "package": { "name": "express", "ecosystem": "npm" }
      }
    }
  ],
  "security_team_members": [
    { "login": "alice" },
    { "login": "bob" }
  ]
}
```

Bundled policies can therefore express aggregate rules, for example:

```rego
# Fail if 2 or more critical alerts are open at once
violation[{"id": "too_many_critical_vulnerabilities"}] if {
    open_critical := [a | some a in input.alerts; a.state == "open"; a.security_vulnerability.severity == "critical"]
    count(open_critical) >= 2
}
```

### Granular mode — input shape (this repo)

Each alert is evaluated **independently**. The policy receives a one-element array containing a single alert object:

```json
[
  {
    "state": "open",
    "security_advisory": {
      "cve_id": "CVE-2024-1234",
      "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
      "cvss": { "score": 9.8 }
    },
    "security_vulnerability": { "severity": "critical" },
    "dependency": {
      "package": { "name": "lodash", "ecosystem": "npm" }
    }
  }
]
```

A fixed alert produces an input like:

```json
[
  {
    "state": "fixed",
    "security_advisory": {
      "cve_id": "CVE-2024-1234",
      "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
      "cvss": { "score": 9.8 }
    },
    "security_vulnerability": { "severity": "critical" },
    "dependency": {
      "package": { "name": "lodash", "ecosystem": "npm" }
    }
  }
]
```

Granular policies therefore check the state of the individual alert:

```rego
# Fail if this specific alert is still open
violation[{"id": "open_cve_alert"}] if {
    input[0].state == "open"
}
```

## Requirements

Install [opa](https://www.openpolicyagent.org/docs/latest/#running-opa) for testing and building bundles.

## Testing

```shell
opa test policies
```

Or via Make:

```shell
make test
```

### With the plugin

`opa test` uses inputs that somebody wrote by hand. The CI job `plugin` takes them from
[plugin-dependabot](https://github.com/compliance-framework/plugin-dependabot): it runs the plugin, at the head of its `main`
branch, against an emulator of the GitHub API, and checks what each policy says of a number of states of GitHub.

The states are in the plugin's repo: `e2e/scenarios/plugin-dependabot-granular-policies/<check>/*.yaml`, and an entry for each policy in
`checks.json` there. The job warns about a policy that has none. Merge a new policy here first, and then add its scenarios there.

To run it on your machine, with the programs that the
[plugin's README](https://github.com/compliance-framework/plugin-dependabot#testing-against-the-emulator) names in `PATH`:

```shell
../plugin-dependabot/e2e/check.sh policies granular .
```

## Bundling

```shell
make build
# produces dist/bundle.tar.gz
```

Manual equivalent:

```shell
opa build -b policies -o dist/bundle.tar.gz
```

## Running policies locally

Evaluate a single open alert:

```shell
opa eval -I -b policies -f pretty data.compliance_framework.dependabot_granular_open_alert <<EOF
[
  {
    "state": "open",
    "security_advisory": {
      "cve_id": "CVE-2024-1234",
      "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
      "cvss": { "score": 9.8 }
    },
    "security_vulnerability": { "severity": "critical" },
    "dependency": {
      "package": { "name": "lodash", "ecosystem": "npm" }
    }
  }
]
EOF
```

Expected output for an open alert:

```json
{
  "violation": [{"id": "open_cve_alert"}],
  "title": "CVE-2024-1234 vulnerability is remediated",
  "description": "Dependabot alert CVE-2024-1234 for package lodash (npm) is in state open with severity critical and CVSS score 9.8. Open alerts constitute a compliance violation that must be remediated."
}
```

Evaluate a fixed alert (no violation expected):

```shell
opa eval -I -b policies -f pretty data.compliance_framework.dependabot_granular_open_alert <<EOF
[
  {
    "state": "fixed",
    "security_advisory": {
      "cve_id": "CVE-2024-1234",
      "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
      "cvss": { "score": 9.8 }
    },
    "security_vulnerability": { "severity": "critical" },
    "dependency": {
      "package": { "name": "lodash", "ecosystem": "npm" }
    }
  }
]
EOF
```

## Writing policies

Policies are written in [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) under the `compliance_framework` package.

The input document is always a one-element array containing a **single** GitHub Dependabot alert object.

```rego
package compliance_framework.my_custom_rule

import future.keywords.in

violation[{"id": "open_cve_alert"}] if {
    input[0].state == "open"
}

risk_templates := [{
    "name": "open_cve_vulnerability",
    "title": "{{ .cve_id }}: {{ .severity }} severity in {{ .package_name }}",
    "statement": "{{ .cve_id }} affects {{ .package_name }} ({{ .ecosystem }}) in repository {{ .repository }}.",
    "likelihood_hint": "{{ .severity }}",
    "impact_hint": "{{ .impact }}",
    "violation_ids": ["open_cve_alert"],
    "dedupe_label_keys": ["repository", "organization", "cve_id"],
}]

title := "CVE vulnerability is remediated"
description := "Each open Dependabot alert is evaluated individually."
```

### Available input fields

| Field | Type | Description |
|---|---|---|
| `input[0].state` | string | Alert state: `open`, `fixed`, `dismissed`, `auto_dismissed` |
| `input[0].security_advisory.cve_id` | string | CVE identifier (may be empty) |
| `input[0].security_advisory.ghsa_id` | string | GitHub Security Advisory identifier |
| `input[0].security_advisory.cvss.score` | number | CVSS numeric score |
| `input[0].security_vulnerability.severity` | string | `critical`, `high`, `medium`, or `low` |
| `input[0].security_vulnerability.first_patched_version` | object/null | First patched dependency version, when available |
| `input[0].created_at` | string | Alert creation timestamp |
| `input[0].dismissed_at` | string/null | Alert dismissal timestamp |
| `input[0].dependency.package.name` | string | Affected package name |
| `input[0].dependency.package.ecosystem` | string | Package ecosystem (`npm`, `go`, `pip`, etc.) |

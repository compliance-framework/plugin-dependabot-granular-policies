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

## Add a policy

You need Go, git and [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa). Everything else is fetched for you.

1. Write `policies/my_policy.rego`, and tests for it in `policies/my_policy_test.rego`. `opa test policies` runs them. Give every
   violation an id: `violation[{"id": "too_many_alerts"}] if { ... }`.
2. `make scenarios POLICY=my_policy` writes three files into `scenarios/my_policy/`: `pass.yaml` and `fail.yaml`, on which the
   policy has to pass and to fail, and `unreadable.yaml`, in which the plugin cannot read the data.
3. Write what each `FILL_IN` in them asks for. The scenarios of the other policies are good examples.
4. `make check POLICY=my_policy` runs the policy on them, and says what to do when something is not as expected. `make check`
   runs all policies.
5. Open the pull request. CI runs the same check, and fails when a scenario is missing.

`opa test` uses inputs that somebody wrote by hand. `make check` takes them from
[plugin-dependabot](https://github.com/compliance-framework/plugin-dependabot): it runs the plugin with the real agent
against an emulator of the GitHub API, in the state that the scenario describes. So it finds a field with a wrong name.

You need a change in the plugin's repo only when your policy reads something that the plugin does not collect yet. To try both
together, use `make check PLUGIN=../plugin-dependabot`.

[The guide of the harness](https://github.com/compliance-framework/ccf-plugin-harness/blob/main/docs/policy-test.md) has more, such
as what to write when the data cannot be read.

### The version of the plugin

`scenarios/plugin.yaml` names the version of the plugin that the policies are checked with, a release or a full commit. To take a
new one, change it in a pull request of its own. CI then shows what that changes for the policies.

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

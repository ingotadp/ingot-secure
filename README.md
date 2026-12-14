<a href="https://github.com/ingotadp/ingot-secure">
    <img
        src="/assets/banners/main-banner.png"
        alt="A Modern, Highly Modular Hub-and-Spoke Application Delivery Platform (ADP)"
        width="1100"
        height="250"
        loading="lazy"
    />
</a>

# Ingot - Secure

[![CI](https://github.com/ingotadp/ingot-secure/actions/workflows/policy-ci.yml/badge.svg)](https://github.com/ingotadp/ingot-secure/actions/workflows/policy-ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-green.svg)](https://github.com/ingotadp/ingot-secure/blob/main/LICENSE)

<div align="justify">

> Pre-merge governance, vulnerability scanning, and Policy-as-Code engine for [**IngotADP**](https://github.com/ingotadp).   

</div>

## Overview

<div align="justify">

`ingot-secure` is the Policy-as-Code and supply chain governance spoke of the IngotADP platform. It centralises Open Policy Agent (OPA) / Conftest Rego rules, unit test suites, and secret-detection configurations (`.gitleaks.toml`) into a versioned reusable GitHub Actions workflow (`reusable-security-gate.yml`). Every pull request across [`ingot-core`](https://github.com/ingotadp/ingot-core) and all downstream spokes must pass this gate before merging to `main`.   

</div>

## Repository Structure

```text
ingot-secure/
├── .github/workflows/
│   ├── policy-ci.yml               # Validates Rego formatting and executes OPA unit test suites
│   └── reusable-security-gate.yml  # Organisation-wide reusable pre-merge governance workflow
├── policies/
│   ├── containers/                 # Dockerfile security rules and tests (dockerfile_security.rego)
│   ├── github-actions/             # Workflow permission and pinning rules (workflow_security.rego)
│   └── terraform/                  # WIF and IAM least-privilege policies (wif_iam_security.rego)
└── .gitleaks.toml                  # Custom secret-scanning configuration and allowlists
```

## CI/CD & Governance Workflows

| Workflow | Trigger | Purpose |
| :--- | :--- | :--- |
| `policy-ci.yml` | Pull Request / Push | Runs `opa fmt --fail` and `opa test` across all container, GitHub Actions, and Terraform Rego policy suites, alongside the reusable security gate. |
| `reusable-security-gate.yml` | `workflow_call` | Enforces Gitleaks secret scanning, Trivy misconfiguration checks, and OPA/Conftest policy evaluation across all IngotADP repositories. |

# Licence

<div align="justify">

The `ingot-secure` repository is open source and provided under the [MIT License](https://github.com/ingotadp/ingot-secure/blob/main/LICENSE).   

</div>

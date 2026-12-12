# community-rules

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Vulnesis/community-rules)

A curated, attributed collection of community Rego policies, organized for use with the [Vulnesis CLI](https://github.com/Vulnesis/cli) `--rule` flag.

## Layout

All rules live under `rules/` so that the Vulnesis CLI will discover them:

```
community-rules/
└── rules/
    └── <normalized-source>/
        ├── README.md   ← attribution, license, summary, usage
        └── *.rego      ← rule files sourced from the upstream repo
```

Each `<normalized-source>` directory corresponds to one upstream repository. The naming convention is `<org>-<repo>`, lower-cased with non-alphanumerics collapsed to `-`.

## Usage

Load the whole collection from this repository:

```bash
vulnesis scan --rule Vulnesis/community-rules
```

The Vulnesis CLI walks every `.rego` file under `rules/` recursively, so all subdirectories are picked up automatically.

To use a specific upstream's rules only, create a fork or a thin copy that keeps just one subdirectory under `rules/`.

## Important compatibility notes

Most upstream Rego rule collections were written for other tools — OPA/Gatekeeper, Conftest, Regula, Kubescape — and expect different `input` schemas:

| Tool | `input` shape |
|---|---|
| **Vulnesis** (this CLI) | `{ "file_contents": { "<path>": "<full file text>" } }` |
| Conftest | Parsed YAML/JSON/Terraform/Dockerfile document |
| Gatekeeper | Kubernetes admission review object |
| Regula | Terraform plan / CloudFormation / Kubernetes manifest object |

Rules in this repository that were written against a different `input` schema **will load but will not produce findings** when run under the Vulnesis CLI unless adapted. Each subdirectory README documents the upstream's expected input and whether/how the rules are directly usable.

For rules that are adapted or wrapped for Vulnesis compatibility, the subdirectory README describes the transformation.

## Template rules (inert until tailored)

Some upstream collections ship *sample* governance policies whose verdict depends entirely on organisation-specific data: an allow-list of resource types, regions, AMIs, subnets or registries, or a list of tag names every resource must carry. Upstream filled those lists with placeholder values, and because every repository that loads this collection runs the default branch, the placeholders flagged practically every Terraform resource, Dockerfile and `package.json` they met.

These rules keep their logic but ship with the list empty, and they report nothing until the list is filled in. Each one carries the `template` tag and says so in its metadata description. To use one, fork this repository and fill in the `_*` value named in the rule (the comment above it shows the upstream sample).

The Vulnesis CLI cannot read the tailored values from the scanned repository instead: rules only see `input.file_contents`, the `.vulnesis/` directory is never walked, and JSON files are not handed to Terraform-scoped rules. Forking the pack is the supported way to configure them.

| Rule | Value to fill in |
|---|---|
| SCALR-AWS-0001 | `_allowed_resources` |
| SCALR-AWS-0004 | `_allowed_iam_profiles` |
| SCALR-AWS-0005 | `_allowed_subnets` |
| SCALR-AWS-0006 (alias allow-list half only) | `_allowed_kms_keys` |
| SCALR-AWS-0011 | `_required_sg` |
| SCALR-MGMT-0002 | `_allowed_owners` |
| SCALR-MGMT-0004 | `_aws_types`, `_azure_sizes`, `_gcp_machines` |
| SCALR-MGMT-0006 | `_required_tags` |
| SCALR-MGMT-0007 | `_allowed_amis` |
| SCALR-MOD-0001 | `_pins` |
| SCALR-MOD-0002 | `_required_modules` |
| SCALR-PLACE-0001 | `_aws_regions`, `_azure_locations`, `_gcp_zones` |
| CIGNA-TF-AZ-VM-02 | `valid_vm_sizes` |
| HKSF-S3-002 | `_required_tag_key` |
| RICARDO-S3-TAGS-001 | `_allowed_owners`, `_allowed_classifications` |
| RICARDO-AZ-FN-001 | `_approved_patterns` |
| CTNRSEC-0001 | `_approved_private_registries` |
| PKGSEC-0001 | `_approved_org_scopes` |
| PKGSEC-0003 | `_approved_registries` |
| AWSSEC-0005 | `_minimum_required_tags` |

## Attribution and licensing

Each subdirectory preserves the upstream's copyright and license. See each subdirectory `README.md` for the source URL, original license, and commit SHA at the time of import. Nothing in this collection supersedes an upstream's license — if a rule is Apache-2.0 upstream, it is Apache-2.0 here.

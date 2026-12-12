# Adapted from https://github.com/ricardosnyk/snyk-iac-custom-rules-examples
# Ported to the Vulnesis Rego input schema (input.file_contents).

package vulnetix.rules.ricardo_azure_functions_runtimes

import rego.v1

import data.vulnetix.ricardosnyk.relations

metadata := {
	"id": "RICARDO-AZ-FN-001",
	"name": "Azure Functions runtime must be in allowlist",
	"description": "`azurerm_linux_function_app` / `azurerm_windows_function_app` must declare an application stack that is on the allowlist (`node_version=14` or `powershell_core_version=7`). Tailor to your policy. Template: ships with an empty `_approved_patterns` and reports nothing until you fork the pack and fill it in.",
	"help_uri": "https://learn.microsoft.com/en-us/azure/azure-functions/functions-versions",
	"languages": ["terraform"],
	"severity": "high",
	"level": "error",
	"kind": "iac",
	"cwe": [1104],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["template", "azure", "functions", "runtime", "terraform"],
}

_function_types := {"azurerm_linux_function_app", "azurerm_windows_function_app"}

# TEMPLATE: tailor before use. Upstream shipped sample values here
# (node_version = "14", powershell_core_version = "7") that describe no real environment, so every
# repository scanned with this pack's default branch was flagged. The value
# now ships empty and the rule reports nothing until you fork this pack and
# fill it in with your organisation's own values.
# Each entry is a regex over the resource block, for example
#   `application_stack\s*\{[^}]*node_version\s*=\s*"22"`
_approved_patterns := []

findings contains finding if {
	count(_approved_patterns) > 0
	some path, content in input.file_contents
	relations.is_tf(path)
	some type in _function_types
	some block in relations.resource_blocks(content, type)
	not _has_approved_stack(block)
	offset := indexof(content, block)
	name := relations.resource_name(block)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("%s %q uses a non-allowlisted application_stack.", [type, name]),
		"artifact_uri": path,
		"severity": "high",
		"level": "error",
		"start_line": relations.line_of(content, offset),
		"snippet": sprintf("resource %s %q", [type, name]),
	}
}

_has_approved_stack(block) if {
	some pattern in _approved_patterns
	regex.match(pattern, block)
}

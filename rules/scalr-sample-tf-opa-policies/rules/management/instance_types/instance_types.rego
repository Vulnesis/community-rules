# Adapted from https://github.com/Scalr/sample-tf-opa-policies
# Ported to the Vulnesis Rego input schema (input.file_contents).

package vulnetix.rules.scalr_instance_types

import rego.v1

import data.vulnetix.scalr.tf

metadata := {
	"id": "SCALR-MGMT-0004",
	"name": "VM instance sizes must match per-provider allow-list",
	"description": "AWS `aws_instance.instance_type`, Azure `azurerm_*` `vm_size`, and GCE `google_compute_instance.machine_type` must be in `_allowed_types[provider]`. Template: ships with empty `_aws_types`, `_azure_sizes` and `_gcp_machines` and reports nothing until you fork the pack and fill them in.",
	"help_uri": "",
	"languages": ["terraform"],
	"severity": "low",
	"level": "warning",
	"kind": "iac",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["template", "terraform", "governance"],
}

# TEMPLATE: tailor before use. Upstream shipped sample values here
# (t2.nano/t2.micro, Standard_A0/A1, n1-standard-1/2) that describe no real environment, so every
# repository scanned with this pack's default branch was flagged. The value
# now ships empty and the rule reports nothing until you fork this pack and
# fill it in with your organisation's own values.
# Each provider's check runs only once its own set is non-empty.
_aws_types := set()

_azure_sizes := set()

_gcp_machines := set()

findings contains finding if {
	some path, content in input.file_contents
	count(_aws_types) > 0
	tf.is_tf(path)
	some block in tf.resource_blocks(content, "aws_instance")
	val := tf.string_attr(block, "instance_type")
	not _aws_types[val]
	finding := _type_finding(path, tf.resource_address(block), "instance_type", val, tf.line_of(content, block))
}

findings contains finding if {
	some path, content in input.file_contents
	count(_azure_sizes) > 0
	tf.is_tf(path)
	some t in ["azurerm_virtual_machine", "azurerm_windows_virtual_machine", "azurerm_linux_virtual_machine"]
	some block in tf.resource_blocks(content, t)
	val := tf.string_attr(block, "vm_size")
	not _azure_sizes[val]
	finding := _type_finding(path, tf.resource_address(block), "vm_size", val, tf.line_of(content, block))
}

findings contains finding if {
	some path, content in input.file_contents
	count(_gcp_machines) > 0
	tf.is_tf(path)
	some block in tf.resource_blocks(content, "google_compute_instance")
	val := tf.string_attr(block, "machine_type")
	not _gcp_machines[val]
	finding := _type_finding(path, tf.resource_address(block), "machine_type", val, tf.line_of(content, block))
}

_type_finding(path, address, key, value, line) := finding if {
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("%s %s %q is not in the allow-list.", [address, key, value]),
		"artifact_uri": path,
		"severity": "low",
		"level": "warning",
		"start_line": line,
		"snippet": value,
	}
}

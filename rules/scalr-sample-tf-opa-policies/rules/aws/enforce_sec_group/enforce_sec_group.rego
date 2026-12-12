# Adapted from https://github.com/Scalr/sample-tf-opa-policies
# Ported to the Vulnesis Rego input schema (input.file_contents).

package vulnetix.rules.scalr_enforce_sec_group

import rego.v1

import data.vulnetix.scalr.tf

metadata := {
	"id": "SCALR-AWS-0011",
	"name": "Resources with vpc_security_group_ids must include a required SG",
	"description": "Any resource declaring a `vpc_security_group_ids = [...]` list must include `_required_sg`. Template: ships with an empty `_required_sg` and reports nothing until you fork the pack and fill it in.",
	"help_uri": "",
	"languages": ["terraform"],
	"severity": "medium",
	"level": "warning",
	"kind": "iac",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["template", "aws", "security-group"],
}

# TEMPLATE: tailor before use. Upstream shipped sample values here
# (sg-0434611e67ac24e27) that describe no real environment, so every
# repository scanned with this pack's default branch was flagged. The value
# now ships empty and the rule reports nothing until you fork this pack and
# fill it in with your organisation's own values.
_required_sg := ""

findings contains finding if {
	_required_sg != ""
	some path, content in input.file_contents
	tf.is_tf(path)
	blocks := regex.find_n(`(?s)resource\s+"[^"]+"\s+"[^"]+"\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*?\}`, content, -1)
	some block in blocks
	regex.match(`(?s)vpc_security_group_ids\s*=\s*\[`, block)
	sgs := tf.string_list_attr(block, "vpc_security_group_ids")
	not tf.array_contains(sgs, _required_sg)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("%s does not include required security group %q.", [tf.resource_address(block), _required_sg]),
		"artifact_uri": path,
		"severity": "medium",
		"level": "warning",
		"start_line": tf.line_of(content, block),
		"snippet": tf.resource_address(block),
	}
}

# Adapted from https://github.com/Scalr/sample-tf-opa-policies
# Ported to the Vulnesis Rego input schema (input.file_contents).

package vulnetix.rules.scalr_enforce_aws_resource

import rego.v1

import data.vulnetix.scalr.tf

metadata := {
	"id": "SCALR-AWS-0001",
	"name": "Only allow-listed Terraform resource types may be declared",
	"description": "Resources must match one of `_allowed_resources`; fork and tailor the list to your fleet. Template: ships with an empty `_allowed_resources` and reports nothing until you fork the pack and fill it in.",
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
	"tags": ["template", "terraform", "governance"],
}

# TEMPLATE: tailor before use. Upstream shipped sample values here
# (aws_security_group, aws_instance, aws_s3_bucket) that describe no real environment, so every
# repository scanned with this pack's default branch was flagged. The value
# now ships empty and the rule reports nothing until you fork this pack and
# fill it in with your organisation's own values.
_allowed_resources := set()

findings contains finding if {
	count(_allowed_resources) > 0
	some path, content in input.file_contents
	tf.is_tf(path)
	blocks := regex.find_n(`(?s)resource\s+"([^"]+)"\s+"[^"]+"\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*?\}`, content, -1)
	some block in blocks
	t := tf.resource_type(block)
	not _allowed_resources[t]
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Resource type %q (%s) is not in the allow-list.", [t, tf.resource_address(block)]),
		"artifact_uri": path,
		"severity": "medium",
		"level": "warning",
		"start_line": tf.line_of(content, block),
		"snippet": tf.resource_address(block),
	}
}

# Adapted from https://github.com/Scalr/sample-tf-opa-policies
# Ported to the Vulnesis Rego input schema (input.file_contents).

package vulnetix.rules.scalr_required_tags

import rego.v1

import data.vulnetix.scalr.tf

metadata := {
	"id": "SCALR-MGMT-0006",
	"name": "Resources must declare required organizational tags/labels",
	"description": "Any resource block whose provider uses `tags` (AWS, Azure) or `labels` (GCP) must declare every key in `_required_tags`. Template: ships with an empty `_required_tags` and reports nothing until you fork the pack and fill it in.",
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
	"tags": ["template", "terraform", "tagging", "governance"],
}

# TEMPLATE: tailor before use. Upstream shipped sample values here
# (owner, department) that describe no real environment, so every
# repository scanned with this pack's default branch was flagged. The value
# now ships empty and the rule reports nothing until you fork this pack and
# fill it in with your organisation's own values.
_required_tags := []

findings contains finding if {
	some path, content in input.file_contents
	tf.is_tf(path)
	blocks := regex.find_n(`(?s)resource\s+"[^"]+"\s+"[^"]+"\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*?\}`, content, -1)
	some block in blocks
	_declares_tags(block)
	missing := _missing(block)
	count(missing) > 0
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("%s is missing required tag(s)/label(s): %v.", [tf.resource_address(block), missing]),
		"artifact_uri": path,
		"severity": "low",
		"level": "warning",
		"start_line": tf.line_of(content, block),
		"snippet": tf.resource_address(block),
	}
}

_declares_tags(block) if regex.match(`(?s)\btags\s*=\s*\{`, block)

_declares_tags(block) if regex.match(`(?s)\blabels\s*=\s*\{`, block)

_missing(block) := missing if {
	missing := [tag |
		some tag in _required_tags
		not regex.match(sprintf(`(?m)"?%s"?\s*[:=]`, [tag]), block)
	]
}

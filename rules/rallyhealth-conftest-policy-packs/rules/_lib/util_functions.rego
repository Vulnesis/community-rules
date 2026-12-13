# Adapted from https://github.com/rallyhealth/conftest-policy-packs
# Helper package — not a rule (no metadata/findings).

package vulnetix.rallyhealth.util

import rego.v1

is_tf(path) if endswith(lower(path), ".tf")

line_of(content, offset) := line if {
	offset >= 0
	prefix := substring(content, 0, offset)
	newlines := regex.find_n(`\n`, prefix, -1)
	line := count(newlines) + 1
} else := 1

resource_name(block) := name if {
	captures := regex.find_n(`"([^"]+)"`, block, 3)
	count(captures) >= 2
	name := trim(captures[1], `"`)
}

# A resource body may nest blocks three deep (rule { apply_server_side_encryption_by_default { } }).
resource_blocks(content, type) := blocks if {
	pattern := sprintf(`(?s)resource\s+"%s"\s+"[^"]+"\s*\{(?:[^{}]|\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\})*?\}`, [type])
	blocks := regex.find_n(pattern, content, -1)
}

item_startswith_in_list(item, list) if {
	some x in list
	startswith(item, x)
}

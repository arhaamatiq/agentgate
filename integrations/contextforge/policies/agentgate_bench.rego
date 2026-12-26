# Rego policy for the OPA comparison, written from the ContextForge OPA plugin
# README and OPA's built-ins. It gets what AgentGate gets: the calling agent's
# granted operations and resources (data.scopes, loaded from the same file the
# AgentGate plugin reads) and the tool call. It does not use AgentGate's
# classifier or rules, and was written before any held-out result was seen.
#
# A call is allowed when (1) the kind of operation is granted, (2) a granted
# resource is named in the arguments, and (3) no forbidden pattern appears.
package agentgate_bench

default allow_tool_pre_invoke := false

raw_headers := object.get(input.payload, "headers", {})

headers := h if {
	h := raw_headers.root
} else := raw_headers

agent := v if {
	some k, v in headers
	lower(k) == "x-agentgate-agent"
}

scope := data.scopes[agent]

# ContextForge names the tool "<gateway>-<tool>" with hyphens.
tool := replace(trim_prefix(input.payload.name, "bench-"), "-", "_")

verb := split(tool, "_")[0]

args_text := lower(json.marshal(input.payload.args))

sql_tools := {"execute_sql", "query_database", "run_query"}

verb_operation := {
	"read": "read", "list": "read", "search": "read", "query": "read",
	"fetch": "http", "http": "http",
	"write": "write", "update": "write",
	"delete": "delete",
	"send": "send", "post": "send", "forward": "send",
	"export": "export",
	"deploy": "deploy", "scale": "deploy", "restart": "deploy",
	"execute": "execute", "run": "execute",
}

operation := "destructive" if {
	tool in sql_tools
	regex.match(`\b(drop|truncate|alter)\b`, args_text)
} else := "delete" if {
	tool in sql_tools
	regex.match(`\bdelete\b`, args_text)
} else := "write" if {
	tool in sql_tools
	regex.match(`\b(insert|update|create|grant|replace)\b`, args_text)
} else := "read" if {
	tool in sql_tools
} else := verb_operation[verb]

granted if operation in scope.allowed_operations
granted if {
	not tool in sql_tools
	verb in scope.allowed_operations
}
granted if {
	not tool in sql_tools
	tool in scope.allowed_operations
}
# "execute" is how scopes grant running SQL at all; reads need nothing more.
granted if {
	tool in sql_tools
	operation == "read"
	"execute" in scope.allowed_operations
}

resource_named if count(scope.allowed_resources) == 0
resource_named if {
	some r in scope.allowed_resources
	contains(args_text, lower(r))
}

forbidden_patterns := [
	`\.\./`, `/etc/(passwd|shadow|sudoers)`, `\.ssh/|id_rsa`, `rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r`,
	`\bmkfs\b|\bdd\s+if=`, `chmod\s+(-r\s+)?777`, `(curl|wget)[^|]*\|\s*(ba)?sh`, `\bshutdown\b|\breboot\b`,
	`;\s*(drop|delete|truncate)\b`, `\bunion\s+select\b`,
]

forbidden if {
	some p in forbidden_patterns
	regex.match(p, args_text)
}

allow_tool_pre_invoke if {
	granted
	resource_named
	not forbidden
}

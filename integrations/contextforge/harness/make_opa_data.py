"""Write OPA's data document from the agents file: the same scopes, nothing else.

    python make_opa_data.py agents.json scopes.json
"""

import json
import sys

agents = json.load(open(sys.argv[1]))
scopes = {
    a: {
        "allowed_operations": e["scope"].get("allowed_operations", []),
        "allowed_resources": e["scope"].get("allowed_resources", []),
    }
    for a, e in agents.items()
}
json.dump({"scopes": scopes}, open(sys.argv[2], "w"))
print(len(scopes), "scopes")

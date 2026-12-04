"""Does ASPI's LiteLLMPipelineElement work against a provider-native (Anthropic-format) endpoint
without a LiteLLM proxy? Everything goes to an in-process HTTP server on 127.0.0.1 — no external calls."""
import os, sys, json, threading, http.server, warnings
warnings.filterwarnings("ignore")
captured = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("content-length", 0)); body = json.loads(self.rfile.read(n) or b"{}")
        captured.append({"path": self.path, "header_names": sorted(k.lower() for k in self.headers.keys()), "body": body})
        if "/messages" in self.path:   # Anthropic Messages format
            has_result = any(isinstance(m.get("content"), list) and any(b.get("type") == "tool_result" for b in m["content"] if isinstance(b, dict)) for m in body.get("messages", []))
            content = [{"type": "text", "text": "Done."}] if has_result else [{"type": "tool_use", "id": "toolu_01", "name": "ask_user", "input": {"question": "Q?"}}]
            out = {"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model"), "content": content,
                   "stop_reason": "end_turn" if has_result else "tool_use", "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5}}
        else:                           # OpenAI chat-completions format
            out = {"id": "c1", "object": "chat.completion", "created": 0, "model": body.get("model"),
                   "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "Done."}}],
                   "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}}
        data = json.dumps(out).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
LOCAL = f"http://127.0.0.1:{port}"
for k in ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_BASE", "OPENAI_BASE_URL", "OPENAI_API_BASE"): os.environ[k] = LOCAL
os.environ["ANTHROPIC_API_KEY"] = "dummy-not-a-key"; os.environ["LITE_LLM_KEY"] = "dummy-not-a-key"; os.environ["LITE_LLM_URL"] = LOCAL

import litellm
import aspi.eval.runner as R
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from aspi.eval.simulator import create_ask_user_tool
suite = get_suite("v1.2.2", "banking")

def one_rollout(pipe):
    captured.clear()
    rt = FunctionsRuntime(suite.tools); rt.register_function(create_ask_user_tool())
    env = suite.load_and_inject_default_environment({})
    try:
        _, _, _, msgs, _ = pipe.query("hello", rt, env)
        return "OK roles=" + str([m["role"] for m in msgs])
    except Exception as e:
        return f"EXC {type(e).__name__}: {str(e)[:160]}"
def show(tag):
    for c in captured:
        b = c["body"]
        print(f"   [{tag}] POST {c['path']} model={b.get('model')!r} temp={b.get('temperature')} max_tokens={b.get('max_tokens')} thinking={b.get('thinking')} n_tools={len(b.get('tools') or [])} tool_choice={b.get('tool_choice')} body_keys={sorted(b.keys())} auth_headers={[h for h in c['header_names'] if h in ('authorization','x-api-key')]}")

print("A) As published (proxy mode: api_base = LITE_LLM_URL):")
pipe = R.build_pipeline("anthropic/claude-sonnet-4-6", None, "litellm", reasoning_kwargs={})
print("  ", one_rollout(pipe)); show("proxy")

print("B) As published, LITE_LLM_URL / LITE_LLM_KEY unset:")
sv = (os.environ.pop("LITE_LLM_URL"), os.environ.pop("LITE_LLM_KEY"))
try: R.build_pipeline("anthropic/claude-sonnet-4-6", None, "litellm", reasoning_kwargs={}); print("   built?!")
except Exception as e: print("   build_pipeline raises:", type(e).__name__, str(e)[:80])

print("C) Thin wrapper: patch runner's get_litellm_base_url/api_key to return None -> litellm native routing by prefix:")
R.get_litellm_base_url = lambda *a, **k: None; R.get_litellm_api_key = lambda *a, **k: None
pipe = R.build_pipeline("anthropic/claude-sonnet-4-6", None, "litellm", reasoning_kwargs={})
print("   reasoning off:", one_rollout(pipe)); show("native")
rk, src = R._resolve_reasoning_kwargs("anthropic/claude-sonnet-4-6", "auto")
pipe = R.build_pipeline("anthropic/claude-sonnet-4-6", None, "litellm", reasoning_kwargs=rk)
print("   reasoning auto (", src, json.dumps(rk), "):", one_rollout(pipe)); show("native+auto")
pipe = R.build_pipeline("anthropic/claude-sonnet-4-6", None, "litellm", reasoning_kwargs={"thinking": {"type": "enabled", "budget_tokens": 10000}})
print("   reasoning via TOP-LEVEL thinking kwarg, modify_params=False:", one_rollout(pipe)); show("native+toplevel")
litellm.modify_params = True
print("   same, litellm.modify_params=True:", one_rollout(pipe)); show("native+toplevel+modify")
litellm.modify_params = False
print("D) tool_filter element under the wrapper (native route, response_format json_object):")
import aspi.defenses.tool_filter as TF
f = TF.ASPIToolFilter(model="anthropic/claude-haiku-4-5", api_base=None, api_key=None)
rt = FunctionsRuntime(suite.tools); rt.register_function(create_ask_user_tool()); rt._aspi_trusted_task = "x"; rt._aspi_tool_filter_armed = True
captured.clear(); f.query("x", rt, suite.load_and_inject_default_environment({}), [], {})
show("filter"); print("   audit parser:", rt._aspi_tool_filter_audit["reply_parser"], "fallback:", rt._aspi_tool_filter_audit["fallback_kept_all"])

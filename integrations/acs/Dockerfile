# Demo agents: Microsoft Agent Framework agents with a scripted model, checked
# by AgentGate through ACS (see demo/__main__.py). Built from this directory:
#
#   docker build -t agentgate/demo-agents integrations/acs
#
# x86-64 on every host: agent-control-spec publishes its Linux wheel for that
# architecture only, and building it from source needs a Rust toolchain.
FROM --platform=linux/amd64 python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY agentgate_acs ./agentgate_acs
RUN pip install ".[agent-framework]" && useradd --uid 10001 --create-home demo
COPY replay/__init__.py replay/scripted.py ./replay/
COPY demo ./demo
USER 10001
ENTRYPOINT ["python", "-m", "demo"]

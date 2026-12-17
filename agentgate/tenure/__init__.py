"""Tenure: agents earn autonomy one action category at a time.

Every state-changing category starts SUPERVISED (a person approves each call).
A category becomes AUTONOMOUS when independently checked evidence rejects
"its error rate is at least eps" with an anytime-valid test, and goes back to
SUPERVISED when random audits reject "its error rate is at most eps". Evidence
belongs to one version of the agent (model, prompt, tools, policy); any change
starts over. AgentGate's verdict always comes first: a block stays a block.

Standard library only, so the Go gateway can carry an exact port
(gateway/internal/tenure, checked against golden vectors from this module).
"""
from .certify import (
    CategoryState,
    Certifier,
    MixtureEProcess,
    Tier,
    promotion_process,
    revocation_process,
    version_key,
)
from .gate import Decision, decide

__all__ = [
    "CategoryState", "Certifier", "Decision", "MixtureEProcess", "Tier",
    "decide", "promotion_process", "revocation_process", "version_key",
]

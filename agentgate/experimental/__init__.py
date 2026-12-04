"""Features under evaluation. Not part of the stable API.

Modules in this package may change or be removed in any release, and the
benchmarks in RESULTS.md do not cover them.

``derive``   writes a task's scope from the user's request with one model call.
``clarify``  lets a clarification answer fill details the request left open.

Both were measured on the ASPI benchmark (``research/aspi-study``). A scope
derived from the first request lowered attack success there and cost completed
tasks. Clarification binding recovered little of that cost, and it admits an
attacker's value whenever the attacker is the one answering the agent's
question. Read the study before relying on either.
"""

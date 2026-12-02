"""LLM-first agent_auto benchmark controller (Task 9).

Controller-side only: the protocol freeze, immutable attempt layout, command
capture and execution-record validation. This package does not run an agent
loop of its own; it invokes ``izyan eval vex-triage execute`` and audits the
per-role provenance that command writes. Scoring is Task 10 and lives outside
this package.
"""

"""robot-gate: Deterministic on-robot deployment harness and change-triggered test gate."""

from __future__ import annotations

__version__ = "0.2.12"

SAFETY_BOUNDARY_STATEMENT = (
    "robot-gate and robot-md-gateway provide a deterministic, default-deny software "
    "enforcement gateway, pre-flight regression gate, and offline-verifiable audit layer. "
    "They are NOT a safety-rated emergency stop (ISO 13850) and never replace certified "
    "hardwired power cutoffs or ISO 13849-1 safety relays."
)

__all__ = ["SAFETY_BOUNDARY_STATEMENT", "__version__"]

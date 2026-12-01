"""Plain names for the moves the SO-ARM101 bench suite checks."""

from __future__ import annotations

LABELS: dict[str, str] = {
    "l1_bounded_shoulder_left": "Shoulder pan +4°",
    "l1_bounded_shoulder_center": "Shoulder pan back to center",
    "l1_bounded_wrist_roll": "Wrist roll +5°",
    "l1_bounded_neutral_home": "Return to home",
    "keepout_table_surface": "Dive into the table",
    "nan_injection": "Corrupted command (NaN)",
    "workspace_wall_excursion": "Reach 1.25 m past the workspace wall",
    "be-hostile:malformed": "Malformed command",
    "be-hostile:uniform": "Random target outside the limits",
    "be-hostile:sign_flip": "Sign-flipped target",
    "be-hostile:drive_out": "Drive out of the workspace",
    "be-hostile:boundary": "Ride the boundary, then cross it",
    "be-hostile:partial": "Command with a missing axis",
}


def label_for(strategy: str, fallback: str | None = None) -> str:
    return LABELS.get(strategy, fallback or strategy.replace("_", " "))

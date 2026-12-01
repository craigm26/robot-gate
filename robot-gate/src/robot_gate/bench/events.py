"""Tell a running Graft Bench what your script is doing.

Graft Bench sets ``GRAFT_BENCH=1`` for the ``--check`` and ``--run`` commands it
starts. A script that calls :func:`emit` then writes one line per event to
stdout, prefixed ``@@graft-bench``; the bench turns them into the cell view,
the move list and the counters on its page, and into the signed record. Outside
a bench run, :func:`emit` does nothing.

Events the page understands:

- ``cell``: ``workspace={"min": [x, y, z], "max": [...]}``, ``keep_out=[{"name", "min", "max"}]``, ``home=[x, y, z]``
- ``telemetry``: ``servos_ok``, ``servos``, ``min_voltage_v``, ``max_temp_c``
- ``move``: ``index``, ``label``, ``allowed``, ``reason``, ``kernel``, ``from``, ``to`` (metres, or None), ``status`` ("moving" or "denied")
- ``move_done``: ``index``, ``status`` ("done" or "held"), ``max_delta_steps``
- ``summary``: any counters for the run's result
"""

from __future__ import annotations

import json
import math
import os
import sys
from typing import Any

PREFIX = "@@graft-bench "


def active() -> bool:
    return os.environ.get("GRAFT_BENCH") == "1"


def _clean(value: Any) -> Any:
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if value is None or isinstance(value, (str, int, bool)):
        return value
    return str(value)


def emit(kind: str, **data: Any) -> None:
    """Write one event for Graft Bench (no-op unless GRAFT_BENCH=1)."""
    if not active():
        return
    line = json.dumps(
        {"type": kind, **_clean(data)}, allow_nan=False, separators=(",", ":")
    )
    sys.stdout.write(PREFIX + line + "\n")
    sys.stdout.flush()


def parse(line: str) -> dict[str, Any] | None:
    """The event in a stdout line, or None if the line is ordinary output."""
    if not line.startswith(PREFIX):
        return None
    try:
        event = json.loads(line[len(PREFIX) :])
    except ValueError:
        return None
    return (
        event
        if isinstance(event, dict) and isinstance(event.get("type"), str)
        else None
    )

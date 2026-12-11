"""One table of Microduck facts for robot-gate.

Every robot-gate module that needs a Microduck number reads it from here: the walking
envelope (vx, vy, vyaw), the battery floor, the servo family and the display name.
`microduck_bridge_client`, `microduck_mapper`, the `microduck` preset in `manifest`, and
the connect/MCP labels in `cli` and `mcp_server` all import these values instead of
keeping their own literals.

Each fact carries a `source` (where the number came from) and a `verified` flag. A fact is
`verified=True` only once it has been checked against the production robot or a Pollen
Robotics release. Until then the values are the conservative ones:

  - envelope 0.20 m/s forward, 0.10 m/s lateral, 1.0 rad/s yaw (robotd's own clamp);
  - battery floor 7.0 V, which holds the duck before robotd's own sit-down point (6.6 V).

Changing a number here widens or tightens every surface at once, so a wider value needs the
operator's confirmation and a source that can be checked.

These limits are software checks with 0 PL/SIL credit. They never replace a way to remove
power from the robot by hand.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Fact:
    """One Microduck number or name, with where it came from and whether it is verified."""

    key: str
    value: Any
    unit: str
    source: str
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value,
            "unit": self.unit,
            "source": self.source,
            "verified": self.verified,
        }


DISPLAY_NAME = Fact(
    key="display_name",
    value="Microduck",
    unit="",
    source="Pollen Robotics product name; replaces the older 'Open Duck Mini' wording",
    verified=True,
)

VENDOR = Fact(
    key="vendor",
    value="Pollen Robotics",
    unit="",
    source="Pollen Robotics product page",
    verified=True,
)

DOF = Fact(
    key="dof",
    value=14,
    unit="joints",
    source="Pollen MJCF leg and head joints (the mouth servo has no MJCF joint)",
    verified=False,
)

MAX_VX = Fact(
    key="max_vx",
    value=0.20,
    unit="m/s",
    source="OpenCastor castor/drivers/microduck_driver.py DEFAULT_MAX_VX (assumed to match robotd's robot.move clamp); conservative until the operator confirms production limits",
    verified=False,
)

MAX_VY = Fact(
    key="max_vy",
    value=0.10,
    unit="m/s",
    source="OpenCastor castor/drivers/microduck_driver.py DEFAULT_MAX_VY (assumed to match robotd's robot.move clamp); conservative until the operator confirms production limits",
    verified=False,
)

MAX_VYAW = Fact(
    key="max_vyaw",
    value=1.0,
    unit="rad/s",
    source="OpenCastor castor/drivers/microduck_driver.py DEFAULT_MAX_VYAW (assumed to match robotd's robot.move clamp); conservative until the operator confirms production limits",
    verified=False,
)

BATTERY_FLOOR = Fact(
    key="battery_floor",
    value=7.0,
    unit="V",
    source="Conservative 2S floor chosen to hold before robotd sits the duck down; battery chemistry not yet confirmed",
    verified=False,
)

ROBOTD_SIT_DOWN = Fact(
    key="robotd_sit_down",
    value=6.6,
    unit="V",
    source="robotd low-battery sit-down point as described by the bridge client; for reference only, robot-gate holds at battery_floor first",
    verified=False,
)

SERVO_FAMILY = Fact(
    key="servo_family",
    value="Dynamixel XL330",
    unit="",
    source="DuckKit kinematics notes (XL330 servos); not checked against a production bill of materials",
    verified=False,
)

FACTS: tuple[Fact, ...] = (
    DISPLAY_NAME,
    VENDOR,
    DOF,
    MAX_VX,
    MAX_VY,
    MAX_VYAW,
    BATTERY_FLOOR,
    ROBOTD_SIT_DOWN,
    SERVO_FAMILY,
)

# Plain values for callers that only need the number.
NAME: str = DISPLAY_NAME.value
MAX_VX_MPS: float = MAX_VX.value
MAX_VY_MPS: float = MAX_VY.value
MAX_VYAW_RPS: float = MAX_VYAW.value
MIN_BATTERY_V: float = BATTERY_FLOOR.value
ROBOTD_SIT_DOWN_V: float = ROBOTD_SIT_DOWN.value
SERVO: str = SERVO_FAMILY.value
DOF_COUNT: int = DOF.value

# One label for connect wizards and MCP presets.
CONNECT_LABEL: str = f"{VENDOR.value} {NAME} ({DOF_COUNT}-DoF biped)"


def facts_table() -> list[dict[str, Any]]:
    """Return every fact as a dict, for status pages and JSON output."""
    return [f.to_dict() for f in FACTS]


def unverified_keys() -> list[str]:
    """Return the keys that still need checking against the production robot."""
    return [f.key for f in FACTS if not f.verified]


__all__ = [
    "BATTERY_FLOOR",
    "CONNECT_LABEL",
    "DISPLAY_NAME",
    "DOF",
    "DOF_COUNT",
    "FACTS",
    "Fact",
    "MAX_VX",
    "MAX_VX_MPS",
    "MAX_VY",
    "MAX_VYAW",
    "MAX_VYAW_RPS",
    "MAX_VY_MPS",
    "MIN_BATTERY_V",
    "NAME",
    "ROBOTD_SIT_DOWN",
    "ROBOTD_SIT_DOWN_V",
    "SERVO",
    "SERVO_FAMILY",
    "VENDOR",
    "facts_table",
    "unverified_keys",
]

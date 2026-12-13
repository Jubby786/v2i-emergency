"""Intersection geometry in a local coordinate frame.

The intersection centre is (0, 0), the Y axis points north, X points east.
Heading is measured in degrees clockwise from north.
A vehicle on approach N is north of the intersection and drives south (180 deg).
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from .messages import Approach

# Unit vector "from centre towards the approach" and heading towards the centre
APPROACH_AXIS = {
    Approach.N: ((0.0, 1.0), 180.0),
    Approach.S: ((0.0, -1.0), 0.0),
    Approach.E: ((1.0, 0.0), 270.0),
    Approach.W: ((-1.0, 0.0), 90.0),
}


def position_on_approach(approach: Approach, distance_m: float) -> tuple[float, float]:
    (ux, uy), _ = APPROACH_AXIS[approach]
    return ux * distance_m, uy * distance_m


def heading_to_center(approach: Approach) -> float:
    return APPROACH_AXIS[approach][1]


def angle_diff(a: float, b: float) -> float:
    d = (a - b + 180.0) % 360.0 - 180.0
    return abs(d)


@dataclass(frozen=True)
class IntersectionGeometry:
    intersection_id: str
    region: str
    lane_halfwidth_m: float = 20.0   # allowed lateral deviation from the approach axis

    def distance(self, x: float, y: float) -> float:
        return math.hypot(x, y)

    def lateral_offset(self, approach: Approach, x: float, y: float) -> float:
        """Lateral offset from the approach axis (inf if on the wrong side)."""
        (ux, uy), _ = APPROACH_AXIS[approach]
        along = x * ux + y * uy
        across = abs(-x * uy + y * ux)
        if along < -self.lane_halfwidth_m:   # vehicle is past/behind the intersection
            return float("inf")
        return across

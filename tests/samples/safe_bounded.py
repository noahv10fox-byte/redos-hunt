"""Bounded quantifier, so the engine cannot try more than five digits."""

import re

PIN = re.compile(r"^\d{1,5}$")

"""Username check with an overlapping alternation inside a repeated group."""

import re

USERNAME = re.compile(r"^(a|aa)+$")


def is_user(value: str) -> bool:
    return USERNAME.match(value) is not None

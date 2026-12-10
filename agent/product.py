"""Product surface rules: what each tier may run."""
from __future__ import annotations

from typing import Optional, Tuple

from .scope import is_valid_trial_code

HOBBY_DEPTHS = {"quick", "standard"}
ALL_DEPTHS = {"quick", "standard", "deep"}
BUILDER_DEPTHS = {"quick", "standard", "deep", "max"}


def resolve_builder_depth(depth: Optional[str]) -> str:
    d = depth.strip().lower() if isinstance(depth, str) else "deep"
    return d if d in BUILDER_DEPTHS else "deep"


def resolve_builder_stress(multiplier, stress_mode: Optional[str]) -> Tuple[Optional[int], str]:
    """Builder may pick any supported multiplier, including org-managed x50."""
    try:
        m = int(multiplier) if multiplier else 0
    except (TypeError, ValueError):
        return None, "capped"
    if m <= 0:
        return None, "capped"
    m = min((5, 10, 20, 50), key=lambda allowed: abs(allowed - m))
    mode = "org" if m == 50 or (isinstance(stress_mode, str) and stress_mode.strip().lower() == "org") else "capped"
    return m, mode


def resolve_depth(tier: str, depth: Optional[str], access_code: Optional[str], plan: str = "free") -> str:
    d = depth.strip().lower() if isinstance(depth, str) else "standard"
    # A private invite or a paid plan (Pro/Team) unlocks Deep.
    trial = is_valid_trial_code(access_code) or plan in {"pro", "team"}
    # Trial code may use deep; plain hobby cannot
    if tier == "hobby" and not trial:
        if d not in HOBBY_DEPTHS:
            return "standard"
        return d
    if d not in ALL_DEPTHS:
        return "standard"
    return d


def resolve_stress(
    tier: str,
    access_code: Optional[str],
    multiplier: Optional[int],
    stress_mode: Optional[str],
    plan: str = "free",
) -> Tuple[Optional[int], str]:
    """Returns (multiplier_or_None, mode capped|org). Stress checks come with
    a private invite or the Team plan; Pro does not include them."""
    if not multiplier:
        return None, "capped"
    trial = is_valid_trial_code(access_code) or plan == "team"
    enterprise = (tier or "").lower() == "enterprise"

    if not (trial or enterprise):
        # Hobby without code: no stress
        return None, "capped"

    mode = stress_mode.strip().lower() if isinstance(stress_mode, str) else "capped"
    if mode == "org" and not enterprise:
        # Only full enterprise may pick org-managed limits (not trial hobby)
        mode = "capped"

    if mode == "org":
        allowed = {5, 10, 20, 50}
    else:
        allowed = {5, 10, 20}

    try:
        m = int(multiplier)
    except (TypeError, ValueError):
        return None, "capped"
    if m not in allowed:
        # Round down to the closest allowed step (minimum 5).
        m = max((a for a in allowed if a <= m), default=min(allowed))
    return m, mode

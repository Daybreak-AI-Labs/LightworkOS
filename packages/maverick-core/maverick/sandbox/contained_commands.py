"""Commands in a closed container may run without asking a person each time
when the operator explicitly opts in.

``[sandbox] contained_commands_without_approval`` defaults to **off** so
high-risk shell commands always ask for approval unless explicitly enabled
(and remains off on enterprise installs unless explicitly turned on). When
enabled, commands in a non-root Docker, Podman or gVisor container whose
network is off run at once and are recorded in the audit log. Commands on the
host, containers with network access, and root containers always ask.

A stricter choice still wins: an explicit consent mode that asks or refuses
(``MAVERICK_CONSENT_MODE`` or ``[safety] consent_mode``), a task's own consent
mode (director mode), a governance policy requiring human approval or denying
``shell``, and a workspace settings file that turns this off.
"""
from __future__ import annotations

SETTING = "contained_commands_without_approval"


def _default() -> bool:
    return False


def enabled() -> bool:
    """The setting, read through the workspace-tightened configuration."""
    from .._envparse import coerce_bool
    from ..config import load_config

    try:
        section = load_config().get("sandbox", {}) or {}
    except Exception:  # noqa: BLE001 -- unreadable settings keep asking
        return False
    return bool(coerce_bool(section.get(SETTING), _default()))


def closed_container(sandbox: object) -> bool:
    """A non-root Docker, Podman or gVisor container with its network off."""
    from .docker import DockerBackend
    from .podman import PodmanBackend

    return (
        isinstance(sandbox, (DockerBackend, PodmanBackend))
        and getattr(sandbox, "allow_network", True) is False
        and getattr(sandbox, "allow_root", False) is False
    )


def _governance_requires_human_for_shell() -> bool:
    """True when governance denies ``shell`` or requires human approval for it."""
    try:
        from ..governance import evaluate

        verdict = evaluate("shell", risk="high")
        return getattr(verdict, "decision", "allow") != "allow"
    except Exception:  # noqa: BLE001 -- unreadable governance policy keeps asking
        return True


def runs_without_asking(sandbox: object) -> bool:
    """Whether a shell command in ``sandbox`` may run without a person's approval."""
    if not closed_container(sandbox) or not enabled():
        return False
    from ..safety.consent import person_must_decide

    if person_must_decide():
        return False
    return not _governance_requires_human_for_shell()


__all__ = ["SETTING", "closed_container", "enabled", "runs_without_asking"]

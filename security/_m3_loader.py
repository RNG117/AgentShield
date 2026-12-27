"""
security/_m3_loader.py - Isolated Loader for Member 3's AgentShield Modules

Why this exists:
Both Member 1 (`d:/hackathon ai/security/`) and Member 3
(`d:/hackathon ai/AgentShield/security/`) use the top-level package name
`security`, and Member 3's `risk_engine.py` / `action_binding.py` import
siblings via `from security.intent_validator import ...`.

This loader temporarily swaps `sys.modules["security"]` and `sys.path` while
importing Member 3's modules (inside a lock + `try/finally`), caches the loaded
module objects, and immediately restores Member 1's `sys.modules` state.
Result:
- Zero modifications inside `AgentShield/`.
- Zero namespace collisions between Member 1 and Member 3.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
from pathlib import Path
import sys
import threading
import types
from typing import Any, Dict

M3_ROOT = Path(__file__).resolve().parent.parent / "AgentShield"
_LOAD_LOCK = threading.Lock()
_CACHED_BUNDLE: "Member3Bundle | None" = None


@dataclass(frozen=True)
class Member3Bundle:
    prompt_detector: types.ModuleType
    dlp: types.ModuleType
    intent_validator: types.ModuleType
    action_binding: types.ModuleType
    risk_engine: types.ModuleType
    guardian: types.ModuleType


def _load_module_from_path(full_name: str, file_path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(full_name, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not create module spec for {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[full_name] = module
    spec.loader.exec_module(module)
    return module


def load_member3_modules(m3_root: Path | None = None) -> Member3Bundle:
    """
    Load and cache all 6 Member 3 modules.

    Supports BOTH repository layouts automatically:
    1. Merged repo root (e.g. GitHub branch/main of AgentShield):
       `<repo>/security/prompt_detector.py` and `<repo>/agent/guardian.py`
       live directly alongside Member 1's `gateway.py` / `policy_engine.py`.
    2. Nested local workspace (current `d:/hackathon ai` layout):
       `<workspace>/AgentShield/security/...` loaded via isolated `sys.modules`
       swap so Member 1's `security` and Member 3's `security` never collide.
    """
    global _CACHED_BUNDLE
    if _CACHED_BUNDLE is not None and m3_root is None:
        return _CACHED_BUNDLE

    project_root = Path(__file__).resolve().parent.parent

    # Layout 1: Merged repo root (Member 1 & Member 3 share `security/`).
    if m3_root is None:
        root_sec = project_root / "security"
        root_agent = project_root / "agent"
        if (root_sec / "prompt_detector.py").is_file() and (root_agent / "guardian.py").is_file():
            with _LOAD_LOCK:
                if _CACHED_BUNDLE is not None:
                    return _CACHED_BUNDLE
                import importlib

                bundle = Member3Bundle(
                    prompt_detector=importlib.import_module("security.prompt_detector"),
                    dlp=importlib.import_module("security.dlp"),
                    intent_validator=importlib.import_module("security.intent_validator"),
                    action_binding=importlib.import_module("security.action_binding"),
                    risk_engine=importlib.import_module("security.risk_engine"),
                    guardian=importlib.import_module("agent.guardian"),
                )
                _CACHED_BUNDLE = bundle
                return bundle

    # Layout 2: Nested `AgentShield/` subfolder (isolated import scope).
    root = (m3_root or M3_ROOT).resolve()
    sec_dir = root / "security"
    agent_dir = root / "agent"

    if not sec_dir.is_dir() or not agent_dir.is_dir():
        raise FileNotFoundError(
            f"Member 3 modules not found at repo root ({project_root}) "
            f"or nested repo ({root}). Expected security/prompt_detector.py and agent/guardian.py."
        )

    with _LOAD_LOCK:
        if _CACHED_BUNDLE is not None and m3_root is None:
            return _CACHED_BUNDLE

        saved_modules: Dict[str, Any] = {}
        tracked_prefixes = ("security", "agent")
        for key in list(sys.modules.keys()):
            if key in tracked_prefixes or key.startswith(("security.", "agent.")):
                saved_modules[key] = sys.modules.pop(key)

        saved_path = list(sys.path)
        sys.path.insert(0, str(root))

        try:
            # Create synthetic package shells for Member 3's internal imports.
            m3_sec_pkg = types.ModuleType("security")
            m3_sec_pkg.__path__ = [str(sec_dir)]
            sys.modules["security"] = m3_sec_pkg

            m3_agent_pkg = types.ModuleType("agent")
            m3_agent_pkg.__path__ = [str(agent_dir)]
            sys.modules["agent"] = m3_agent_pkg

            # Load in dependency order so sibling imports bind directly to M3 objects.
            prompt_detector = _load_module_from_path(
                "security.prompt_detector", sec_dir / "prompt_detector.py"
            )
            dlp = _load_module_from_path(
                "security.dlp", sec_dir / "dlp.py"
            )
            intent_validator = _load_module_from_path(
                "security.intent_validator", sec_dir / "intent_validator.py"
            )
            action_binding = _load_module_from_path(
                "security.action_binding", sec_dir / "action_binding.py"
            )
            risk_engine = _load_module_from_path(
                "security.risk_engine", sec_dir / "risk_engine.py"
            )
            guardian = _load_module_from_path(
                "agent.guardian", agent_dir / "guardian.py"
            )

            bundle = Member3Bundle(
                prompt_detector=prompt_detector,
                dlp=dlp,
                intent_validator=intent_validator,
                action_binding=action_binding,
                risk_engine=risk_engine,
                guardian=guardian,
            )
            if m3_root is None:
                _CACHED_BUNDLE = bundle
            return bundle
        finally:
            # Remove Member 3's temporary package entries and restore Member 1's state.
            for key in list(sys.modules.keys()):
                if key in tracked_prefixes or key.startswith(("security.", "agent.")):
                    sys.modules.pop(key, None)
            sys.modules.update(saved_modules)
            sys.path[:] = saved_path

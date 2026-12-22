#!/usr/bin/env python3
"""Print the installed dependency tree (read-only): direct requirements from pyproject.toml, then transitive ones.

Only requirements that apply to THIS environment are followed (environment markers evaluated, extras ignored).
Run with the interpreter of the environment to inspect.
"""

from __future__ import annotations

import importlib.metadata as metadata
import re
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    direct = [Requirement(spec) for spec in project["dependencies"]]
    dev = [Requirement(spec) for spec in project["optional-dependencies"]["dev"]]
    dists = {norm(d.metadata["Name"]): d for d in metadata.distributions()}

    extras_requested: dict[str, set[str]] = {}  # package -> extras some requirer asked for (e.g. pyjwt[crypto])

    def children(name: str) -> list[tuple[str, frozenset[str]]]:
        dist = dists.get(name)
        out: list[tuple[str, frozenset[str]]] = []
        wanted = {""} | extras_requested.get(name, set())
        for line in (dist.requires if dist else None) or []:
            req = Requirement(line)
            if req.marker is not None and not any(req.marker.evaluate({"extra": extra}) for extra in wanted):
                continue
            out.append((norm(req.name), frozenset(norm(e) for e in req.extras)))
        return sorted(set(out), key=lambda item: item[0])

    seen_global: set[str] = set()

    def walk(name: str, depth: int, trail: tuple[str, ...], extras: frozenset[str] = frozenset()) -> None:
        extras_requested.setdefault(name, set()).update(extras)
        dist = dists.get(name)
        version = dist.version if dist else "NOT INSTALLED"
        repeat = name in seen_global
        mark = " (*)" if repeat and children(name) else ""
        label = f"{name}[{','.join(sorted(extras))}]" if extras else name
        print(f"{'    ' * depth}{label} {version}{mark}")
        seen_global.add(name)
        if repeat or name in trail:
            return
        for child, child_extras in children(name):
            walk(child, depth + 1, trail + (name,), child_extras)

    print("# DIRECT runtime requirements (pyproject.toml [project].dependencies)")
    for req in direct:
        walk(norm(req.name), 0, (), frozenset(norm(e) for e in req.extras))
    print("\n# DIRECT dev requirement ([project.optional-dependencies].dev)")
    for req in dev:
        walk(norm(req.name), 0, (), frozenset(norm(e) for e in req.extras))
    reached = set(seen_global)
    leftovers = sorted(n for n in dists if n not in reached and n not in {"pip", "setuptools", "wheel", "claude-cad-bridge"})
    print("\n(*) = already expanded above")
    print(f"packages reached from direct requirements: {len(reached)} | installed but unreachable (excluding tooling): {leftovers or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

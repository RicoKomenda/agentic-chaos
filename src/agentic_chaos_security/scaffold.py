"""``achaos init``: write a starter target and first experiments into a project."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

__all__ = ["DEFAULT_DIRECTORY", "create"]

DEFAULT_DIRECTORY = "chaos_experiments"


def _files(directory: Any, prefix: str = "") -> dict[str, str]:
    found: dict[str, str] = {}
    for item in directory.iterdir():
        if item.is_dir():
            found.update(_files(item, f"{prefix}{item.name}/"))
        elif item.name.endswith((".txt", ".yaml")):
            found[prefix + item.name.removesuffix(".txt")] = item.read_text(encoding="utf-8")
    return found


def create(directory: str = DEFAULT_DIRECTORY, *, root: Path | None = None, force: bool = False) -> list[Path]:
    """Write the starter files to ``directory`` (below ``root``, default: the current directory).

    Existing files are never overwritten unless ``force`` is set. Returns the written paths.
    """
    root = root or Path.cwd()
    parts = Path(directory).parts
    if Path(directory).is_absolute() or not parts or not all(p.isidentifier() for p in parts):
        raise ValueError(f"{directory!r}: use a relative path that is importable from Python, like 'chaos_experiments'")
    module = ".".join([*parts, "agent"])
    contents = {
        root.joinpath(*parts, name): text.replace("__MODULE__", module)
        for name, text in sorted(_files(resources.files("agentic_chaos_security") / "templates").items())
    }
    existing = [str(p.relative_to(root)) for p in contents if p.exists()]
    if existing and not force:
        raise FileExistsError(f"already there: {', '.join(existing)} (use --force to overwrite)")
    for path, text in contents.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return list(contents)

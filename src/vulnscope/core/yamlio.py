"""Strict YAML loading shared by every YAML input (manifests now, organisation records in 1b).

Differences from ``yaml.safe_load``:

* Only the lowercase words ``true`` and ``false`` are booleans. ``yes``, ``no``, ``on``, ``off``,
  ``y``, ``n`` and capitalised forms load as plain strings, so a strict boolean field rejects them
  (the project's tri-state convention, see ``docs/schemas/organisation.md``).
* Duplicate mapping keys are an error instead of silently keeping the last value.
* Only plain data is constructed (no Python objects), as with ``safe_load``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from vulnscope.core.errors import ManifestError

_BOOL_TAG = "tag:yaml.org,2002:bool"


class StrictLoader(yaml.SafeLoader):
    """``SafeLoader`` with strict booleans and duplicate-key detection."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
            except TypeError:  # unhashable key; let the parent raise its own error
                break
            if duplicate:
                raise ManifestError(f"duplicate key {key!r} (line {key_node.start_mark.line + 1})")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


# Rebuild the implicit resolvers without the permissive YAML 1.1 boolean, then add true/false only.
StrictLoader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in resolvers if tag != _BOOL_TAG]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
StrictLoader.add_implicit_resolver(_BOOL_TAG, re.compile(r"^(?:true|false)$"), list("tf"))


def load_yaml_text(text: str) -> Any:
    """Parse ``text`` with the strict loader; any YAML error becomes ``ManifestError``."""
    try:
        return yaml.load(text, Loader=StrictLoader)  # noqa: S506 - StrictLoader derives SafeLoader
    except yaml.YAMLError as exc:
        raise ManifestError(f"invalid YAML: {exc}") from exc


def load_yaml_file(path: Path) -> Any:
    """Read ``path`` as UTF-8 and parse it strictly."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"cannot read {path}: {exc}") from exc
    return load_yaml_text(text)

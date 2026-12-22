"""Tool specification and strict argument/result validation.

Every tool this server can ever run is described by a ``ToolSpec``. Input
schemas must be closed (``additionalProperties: false``); the server validates
the *raw* request arguments against that schema itself, because the SDK's
default behaviour is to silently drop unknown arguments.

Error messages deliberately never echo caller-supplied argument names or values.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator


class ToolArgumentError(ValueError):
    """The caller supplied arguments that violate the tool's input schema."""


class ToolResultError(RuntimeError):
    """A tool handler returned data that violates its own output schema (a server bug)."""


class ToolUserError(RuntimeError):
    """An expected failure whose message is a fixed sentence written by us, safe to show to the caller as is."""


@dataclass(frozen=True)
class ToolSpec:
    """An explicitly approved tool.

    ``read_only`` has NO default on purpose: every tool must declare whether it can change
    state. ``read_only=False`` tools are published with the human-approval marker
    (see ``config.REQUIRES_USER_INTERACTION_META_KEY``) and are refused entirely while
    ``config.ALLOW_STATE_CHANGING_TOOLS`` is False.
    """

    name: str
    title: str
    description: str
    input_schema: Mapping[str, Any]
    output_schema: Mapping[str, Any]
    handler: Callable[[Mapping[str, Any]], dict[str, Any]]
    read_only: bool


def assert_strict_input_schema(schema: Mapping[str, Any]) -> None:
    """Fail closed unless ``schema`` is a valid, closed object schema."""
    Draft202012Validator.check_schema(dict(schema))
    if schema.get("type") != "object":
        raise ValueError("tool input schema must be of type 'object'")
    if schema.get("additionalProperties") is not False:
        raise ValueError("tool input schema must set additionalProperties to false")


def validate_arguments(spec: ToolSpec, arguments: Mapping[str, Any] | None) -> None:
    """Validate raw call arguments against the tool's closed input schema.

    Raises ``ToolArgumentError`` with a value-free message on any violation.
    """
    candidate: Any = {} if arguments is None else arguments
    errors = list(Draft202012Validator(dict(spec.input_schema)).iter_errors(candidate))
    if not errors:
        return
    keywords = sorted({str(error.validator) for error in errors})
    raise ToolArgumentError(
        f"Invalid arguments for tool '{spec.name}': {len(errors)} schema violation(s) "
        f"(rule: {', '.join(keywords)}). This tool accepts exactly the arguments declared "
        "in its input schema and nothing else."
    )


def validate_result(spec: ToolSpec, result: Any) -> None:
    """Validate a handler result against the tool's output schema (fail closed)."""
    if any(Draft202012Validator(dict(spec.output_schema)).iter_errors(result)):
        raise ToolResultError(f"tool '{spec.name}' returned data that violates its output schema")

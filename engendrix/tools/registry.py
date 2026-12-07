"""Lightweight tool registry.

A ``@tool`` decorator turns a plain Python function into a callable tool and
derives a JSON schema from its signature + docstring, so tools can be exposed
to an LLM for function-calling without any heavyweight agent SDK.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, get_args, get_origin, get_type_hints

from engendrix.report.store import FindingStore


@dataclass
class Context:
    """Shared state handed to every tool invocation."""

    target: str = ""
    findings: FindingStore = field(default_factory=FindingStore)
    scratch: dict[str, Any] = field(default_factory=dict)
    scope_hosts: set[str] = field(default_factory=set)
    dry_run: bool = False


_PY_TO_JSON = {
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    list: "array",
    dict: "object",
}


@dataclass
class Tool:
    name: str
    description: str
    func: Callable[..., Any]
    parameters: dict[str, Any]
    wants_context: bool

    def schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def __call__(self, ctx: Context, **kwargs: Any) -> str:
        result = self.func(ctx, **kwargs) if self.wants_context else self.func(**kwargs)
        if isinstance(result, str):
            return result
        return json.dumps(result, default=str)


REGISTRY: dict[str, Tool] = {}


def _json_type(annotation: Any) -> dict[str, Any]:
    origin = get_origin(annotation)
    if origin in (list, set, tuple):
        args = get_args(annotation)
        item = _json_type(args[0]) if args else {"type": "string"}
        return {"type": "array", "items": item}
    if origin is dict:
        return {"type": "object"}
    return {"type": _PY_TO_JSON.get(annotation, "string")}


def tool(_func: Callable[..., Any] | None = None, *, name: str | None = None) -> Any:
    """Register a function as a tool. First param named ``ctx`` is injected."""

    def wrap(func: Callable[..., Any]) -> Tool:
        sig = inspect.signature(func)
        try:
            hints = get_type_hints(func)
        except Exception:
            hints = {}
        doc = inspect.getdoc(func) or ""
        properties: dict[str, Any] = {}
        required: list[str] = []
        wants_context = False
        for pname, param in sig.parameters.items():
            if pname == "ctx":
                wants_context = True
                continue
            prop = _json_type(hints.get(pname, str))
            properties[pname] = prop
            if param.default is inspect.Parameter.empty:
                required.append(pname)
            else:
                prop["default"] = param.default
        t = Tool(
            name=name or func.__name__,
            description=doc.strip(),
            func=func,
            parameters={
                "type": "object",
                "properties": properties,
                "required": required,
            },
            wants_context=wants_context,
        )
        REGISTRY[t.name] = t
        return t

    if _func is not None:
        return wrap(_func)
    return wrap


def get_tools(names: list[str] | None = None) -> list[Tool]:
    if names is None:
        return list(REGISTRY.values())
    return [REGISTRY[n] for n in names if n in REGISTRY]


def ok(**data: Any) -> str:
    return json.dumps({"success": True, **data}, default=str)


def err(message: str, **data: Any) -> str:
    return json.dumps({"success": False, "error": message, **data}, default=str)

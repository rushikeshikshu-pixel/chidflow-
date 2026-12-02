"""Guard declared FastAPI tool routes with a PolicyEngine.

FastAPI is an optional extra. This module imports it. ``import chidflow`` does
not. Install with ``pip install -e '.[fastapi]'``.

A route is checked only when it uses :meth:`FastAPIGuard.tool` or
:meth:`FastAPIGuard.dependency` and names the nodes that tool reads or writes.
Nodes named by ``writes_to`` must already exist on the graph. ``PolicyEngine``
does not create a sink for a name that was never added.
:meth:`FastAPIGuard.mark_untrusted` records that a webhook, email, or document
body entered the session.

A denied call responds with HTTP 403. Pass the FastAPI app to
:class:`FastAPIGuard`, or call :meth:`FastAPIGuard.install`, so the body is the
JSON-RPC object ``PolicyEngine`` already builds. ``error.code`` is -32001, the
JSON-RPC ``id`` is the tool name, and ``error.message`` names the
untrusted-source path to the sink.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import weakref
from typing import Any, Callable, Dict, List, Optional

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from chidflow.models import SecurityClassification, ToolCallRequest, ToolCallVerdict
from chidflow.policy import PolicyEngine

BLOCKED_HTTP_STATUS = 403

_INSTALLED_APPS: "weakref.WeakSet[Any]" = weakref.WeakSet()


class ChidFlowBlocked(HTTPException):
    """A declared tool call was denied by ``PolicyEngine``.

    ``status_code`` is 403. ``body`` is the JSON-RPC error object the engine
    stores on the verdict (``error.code`` -32001). The message names the
    untrusted-source path. Inside a FastAPI app that has
    :meth:`FastAPIGuard.install` applied, that object is the response body.
    """

    def __init__(self, body: Dict[str, Any]) -> None:
        self.body = body
        super().__init__(status_code=BLOCKED_HTTP_STATUS, detail=body)


class FastAPIGuard:
    """Session guard for FastAPI tool routes.

    The ``PolicyEngine`` graph is the session. Taint recorded by
    :meth:`mark_untrusted` stays on that graph for later calls. Construct one
    guard for the engine you want those calls to share.

    Use :meth:`tool` or :meth:`dependency` on a route, not both. The latest
    registration for a tool name is the one ``PolicyEngine`` keeps.
    """

    def __init__(
        self,
        policy_engine: PolicyEngine,
        *,
        caller_node: str = "agent_memory",
        app: Any = None,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine")
        if not isinstance(caller_node, str) or not caller_node:
            raise ValueError("caller_node must be a non-empty string")
        self.policy_engine = policy_engine
        self.caller_node = caller_node
        if app is not None:
            self.install(app)

    def install(self, app: Any) -> None:
        """Render :class:`ChidFlowBlocked` as HTTP 403 with the JSON-RPC body.

        Without this handler, FastAPI still returns HTTP 403, and the JSON-RPC
        object sits under ``detail``. Installing the handler makes the response
        body the same object the JSON-RPC proxy returns.
        """
        if app in _INSTALLED_APPS:
            return

        @app.exception_handler(ChidFlowBlocked)
        async def chidflow_blocked_handler(
            _request: Request, exc: ChidFlowBlocked
        ) -> JSONResponse:
            return JSONResponse(status_code=exc.status_code, content=exc.body)

        _INSTALLED_APPS.add(app)

    def tool(
        self,
        *,
        reads_from: Optional[List[str]] = None,
        writes_to: Optional[List[str]] = None,
        tool_name: Optional[str] = None,
        caller_node: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorate a tool function so the call is evaluated before it runs.

        ``reads_from`` and ``writes_to`` are the tool's declaration. A function
        decorated with neither does not touch a sink, so a tainted session does
        not deny it. Place this decorator under the FastAPI route decorator.
        """
        reads = _node_list(reads_from, "reads_from")
        writes = _node_list(writes_to, "writes_to")

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            name = _require_name(tool_name or func.__name__, "tool_name")
            self.policy_engine.register_tool(
                name=name,
                reads_from=reads,
                writes_to=writes,
            )

            def gate(args: tuple, kwargs: Dict[str, Any]) -> None:
                self._deny_if_blocked(name, _call_arguments(args, kwargs), caller_node)

            if inspect.iscoroutinefunction(func):

                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    gate(args, kwargs)
                    return await func(*args, **kwargs)

                return _wrap(async_wrapper, func)

            def wrapper(*args: Any, **kwargs: Any) -> Any:
                gate(args, kwargs)
                return func(*args, **kwargs)

            return _wrap(wrapper, func)

        return decorator

    def dependency(
        self,
        tool_name: str,
        *,
        reads_from: Optional[List[str]] = None,
        writes_to: Optional[List[str]] = None,
        caller_node: Optional[str] = None,
    ) -> Callable[..., Any]:
        """Return a FastAPI dependency that evaluates one declared tool.

        The arguments sent to ``PolicyEngine`` are the JSON object body, or
        ``{}`` when the body is empty or not a JSON object. Pass the result to
        ``fastapi.Depends`` when the route is defined:

            _gate = Depends(guard.dependency("pay_invoice", writes_to=["payment_rail"]))
        """
        name = _require_name(tool_name, "tool_name")
        reads = _node_list(reads_from, "reads_from")
        writes = _node_list(writes_to, "writes_to")
        self.policy_engine.register_tool(
            name=name,
            reads_from=reads,
            writes_to=writes,
        )

        async def chidflow_tool_guard(request: Request) -> None:
            self._deny_if_blocked(name, await _json_object(request), caller_node)

        chidflow_tool_guard.__name__ = f"chidflow_guard_{name}"
        return chidflow_tool_guard

    def mark_untrusted(
        self,
        source_id: str,
        content: Any = None,
        *,
        description: str = "",
        caller_node: Optional[str] = None,
        taint_label: str = "",
    ) -> str:
        """Taint the session from one untrusted input.

        ``source_id`` names the webhook, email, or document the agent just
        read. A missing node is added as ``UNTRUSTED_SOURCE``. An existing node
        must already have that classification; this method does not relabel it.
        A directed edge is added from that node to the caller (``agent_memory``
        unless ``caller_node`` is set), using ``taint_label`` or
        ``untrusted:<source_id>``.

        ``content`` is not stored on the graph. A SHA-256 digest is recorded on
        the node. The session is still one node, not a per-value trace. A later
        call is denied only when that tool declares a write to a
        ``CRITICAL_SINK`` and the min-cut from an untrusted source is positive.

        Returns the taint label on the edge. A second call with the same
        source, caller, and label keeps the existing edge.
        """
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("source_id must be a non-empty string")
        caller = self._resolve_caller(caller_node)
        if source_id == caller:
            raise ValueError("source_id and caller_node must be different nodes")

        graph = self.policy_engine.graph
        existing = graph.nodes.get(source_id)
        if existing is None:
            graph.add_node(
                source_id,
                SecurityClassification.UNTRUSTED_SOURCE,
                description=description,
            )
        elif existing.classification != SecurityClassification.UNTRUSTED_SOURCE:
            raise ValueError(
                f"Node '{source_id}' is {existing.classification.value}, not "
                "UNTRUSTED_SOURCE. mark_untrusted does not relabel an existing node."
            )

        if content is not None:
            graph.nodes[source_id].metadata["content_sha256"] = _content_digest(content)

        if caller not in graph.nodes:
            graph.add_node(
                caller,
                SecurityClassification.AGENT_CONTEXT,
                description="Agent working context",
            )

        label = taint_label or f"untrusted:{source_id}"
        already = any(
            edge.source == source_id and edge.target == caller and edge.taint_label == label
            for edge in graph.edges
        )
        if not already:
            graph.add_edge(source_id, caller, taint_label=label)
        return label

    def _resolve_caller(self, caller_node: Optional[str]) -> str:
        chosen = self.caller_node if caller_node is None else caller_node
        if not isinstance(chosen, str) or not chosen:
            raise ValueError("caller_node must be a non-empty string")
        return chosen

    def _deny_if_blocked(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        caller_node: Optional[str],
    ) -> None:
        verdict = self.policy_engine.evaluate(
            ToolCallRequest(
                rpc_id=tool_name,
                tool_name=tool_name,
                arguments=arguments,
                caller_node=self._resolve_caller(caller_node),
            )
        )
        if not verdict.allowed:
            raise ChidFlowBlocked(_blocked_body(verdict))


def _blocked_body(verdict: ToolCallVerdict) -> Dict[str, Any]:
    raw = verdict.simulated_error
    if not isinstance(raw, dict):
        raw = {
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": -32001,
                "message": verdict.violation_reason or "Policy Violation",
                "data": {
                    "choke_points": verdict.choke_points,
                    "violating_path": None,
                },
            },
        }
    return json.loads(json.dumps(raw))


def _require_name(name: str, label: str) -> str:
    if not isinstance(name, str) or not name:
        raise ValueError(f"{label} must be a non-empty string")
    return name


def _node_list(value: Optional[List[str]], arg_name: str) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{arg_name} must be a list of node ids")
    nodes: List[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise TypeError(f"{arg_name} must be a list of node ids")
        nodes.append(item)
    return nodes


def _wrap(wrapper: Callable[..., Any], func: Callable[..., Any]) -> Callable[..., Any]:
    wrapped = functools.wraps(func)(wrapper)
    try:
        wrapped.__signature__ = inspect.signature(func)  # type: ignore[attr-defined]
    except (TypeError, ValueError):
        pass
    return wrapped


def _call_arguments(args: tuple, kwargs: Dict[str, Any]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    positional = [_to_jsonable(value) for value in args if not _is_framework_object(value)]
    if positional:
        payload["_args"] = positional
    for key, value in kwargs.items():
        if _is_framework_object(value):
            continue
        payload[str(key)] = _to_jsonable(value)
    try:
        json.dumps(payload)
    except TypeError:
        payload = json.loads(json.dumps(payload, default=str))
    return payload


def _to_jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool, type(None))):
        return value
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return _to_jsonable(dump())
    if isinstance(value, dict):
        return {str(key): _to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]
    return value


def _is_framework_object(value: Any) -> bool:
    module = getattr(type(value), "__module__", "") or ""
    return module.startswith("fastapi.") or module.startswith("starlette.")


async def _json_object(request: Request) -> Dict[str, Any]:
    body = await request.body()
    if not body:
        return {}
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return {}
    if isinstance(parsed, dict):
        return parsed
    return {}


def _content_digest(content: Any) -> str:
    if isinstance(content, bytes):
        raw = content
    elif isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raw = json.dumps(
            content,
            sort_keys=True,
            default=str,
            separators=(",", ":"),
        ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


__all__ = [
    "BLOCKED_HTTP_STATUS",
    "ChidFlowBlocked",
    "FastAPIGuard",
]

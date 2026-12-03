"""Optional OpenAI-compatible client for open-weight models.

Nothing else in ChidFlow imports this module. A model is called only when
you call :func:`build_llm_client` or :func:`guarded_chat_completion`.

The ``openai`` package is an optional extra::

    pip install "chidflow[llm]"

It is imported inside :func:`build_llm_client`, not at import time.

``CHIDFLOW_LLM_PROVIDER`` selects a preset. ``CHIDFLOW_LLM_BASE_URL``,
``CHIDFLOW_LLM_MODEL``, and ``CHIDFLOW_LLM_API_KEY`` override that preset.
API keys are read only from the environment.

Presets
-------
ollama
    Local server at ``http://localhost:11434/v1``. No API key.
    Default model ``qwen2.5-coder:7b`` (a small model for a CPU-only
    machine with 16 GB of RAM). This is the default provider.
vllm
    Self-hosted server. Default base URL ``http://localhost:8000/v1``.
    Set ``CHIDFLOW_LLM_MODEL`` to the id that server is serving, and
    ``CHIDFLOW_LLM_BASE_URL`` when the server is elsewhere.
openrouter
    ``https://openrouter.ai/api/v1``. The key is read from
    ``OPENROUTER_API_KEY`` (or ``CHIDFLOW_LLM_API_KEY``). Default model
    id ``amazon/ergo-1.0``.

Weights stay under their own licenses, not ChidFlow's BSL-1.1. Amazon Ergo
is under the Amazon Ergo Open-Weights License (open weights, not open
source). Qwen models are under the Qwen license. Ergo's smallest published
weights are 626 GB and need a multi-GPU server, not a laptop.

Tool calling through OpenRouter has been reported unreliable at launch.
Test a tool-calling loop before you depend on it. This helper sends one
chat completion and does not run a tool loop.

A cleared call can carry an HMAC-SHA256 receipt. That tag uses a shared
secret. It is not non-repudiation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from chidflow.models import ToolCallRequest
from chidflow.policy import PolicyEngine

CHIDFLOW_LLM_PROVIDER_ENV = "CHIDFLOW_LLM_PROVIDER"
CHIDFLOW_LLM_BASE_URL_ENV = "CHIDFLOW_LLM_BASE_URL"
CHIDFLOW_LLM_MODEL_ENV = "CHIDFLOW_LLM_MODEL"
CHIDFLOW_LLM_API_KEY_ENV = "CHIDFLOW_LLM_API_KEY"
OPENROUTER_API_KEY_ENV = "OPENROUTER_API_KEY"

DEFAULT_LLM_PROVIDER = "ollama"
OLLAMA_BASE_URL = "http://localhost:11434/v1"
VLLM_BASE_URL = "http://localhost:8000/v1"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:7b"
DEFAULT_OPENROUTER_MODEL = "amazon/ergo-1.0"

# OpenAI's client constructor requires a non-empty api_key. Local servers
# do not check it. This is a placeholder, not a credential.
LOCAL_API_KEY_PLACEHOLDER = "not-required"

# Fail a down server quickly. This is a client socket timeout, not a
# measured latency figure.
_CLIENT_TIMEOUT_SECONDS = 20.0


class LLMConfigError(RuntimeError):
    """Provider, base URL, or model id is missing or unknown."""


class MissingLLMAPIKeyError(LLMConfigError):
    """A hosted provider was selected and no API key is in the environment."""


@dataclass(frozen=True)
class ProviderPreset:
    """Built-in base URL, model, and key rule for one provider name."""

    base_url: str
    model: str
    api_key_required: bool
    api_key_env: str = ""


@dataclass(frozen=True)
class LLMProviderConfig:
    """Resolved OpenAI-compatible settings for one call."""

    provider: str
    base_url: str
    model: str
    api_key: str
    api_key_required: bool


PROVIDER_PRESETS: Dict[str, ProviderPreset] = {
    "ollama": ProviderPreset(
        base_url=OLLAMA_BASE_URL,
        model=DEFAULT_OLLAMA_MODEL,
        api_key_required=False,
    ),
    "vllm": ProviderPreset(
        base_url=VLLM_BASE_URL,
        model="",
        api_key_required=False,
    ),
    "openrouter": ProviderPreset(
        base_url=OPENROUTER_BASE_URL,
        model=DEFAULT_OPENROUTER_MODEL,
        api_key_required=True,
        api_key_env=OPENROUTER_API_KEY_ENV,
    ),
}


def resolve_llm_config() -> LLMProviderConfig:
    """Resolve provider settings from the environment.

    Unset ``CHIDFLOW_LLM_PROVIDER`` selects ``ollama``. Existing ChidFlow
    commands do not call this function.
    """
    raw_provider = os.environ.get(CHIDFLOW_LLM_PROVIDER_ENV, "").strip().lower()
    provider = raw_provider or DEFAULT_LLM_PROVIDER
    preset = PROVIDER_PRESETS.get(provider)
    if preset is None:
        known = ", ".join(sorted(PROVIDER_PRESETS))
        raise LLMConfigError(
            f"Unknown {CHIDFLOW_LLM_PROVIDER_ENV} {provider!r}. "
            f"Expected one of: {known}."
        )

    base_url = os.environ.get(CHIDFLOW_LLM_BASE_URL_ENV, "").strip() or preset.base_url
    model = os.environ.get(CHIDFLOW_LLM_MODEL_ENV, "").strip() or preset.model
    if not base_url:
        raise LLMConfigError(
            f"Provider {provider!r} needs a base URL. Set {CHIDFLOW_LLM_BASE_URL_ENV}."
        )
    if not model:
        raise LLMConfigError(
            f"Provider {provider!r} needs a model id. Set {CHIDFLOW_LLM_MODEL_ENV} "
            "to the id your server is serving."
        )

    generic_key = os.environ.get(CHIDFLOW_LLM_API_KEY_ENV, "").strip()
    if generic_key:
        api_key = generic_key
    elif preset.api_key_required:
        key_env = preset.api_key_env or OPENROUTER_API_KEY_ENV
        api_key = os.environ.get(key_env, "").strip()
        if not api_key:
            raise MissingLLMAPIKeyError(
                f"{key_env} is not set. Export it, or set {CHIDFLOW_LLM_API_KEY_ENV}, "
                f"before using the {provider} provider. "
                "The key is read only from the environment."
            )
    else:
        api_key = LOCAL_API_KEY_PLACEHOLDER

    return LLMProviderConfig(
        provider=provider,
        base_url=base_url,
        model=model,
        api_key=api_key,
        api_key_required=preset.api_key_required,
    )


def build_llm_client(config: Optional[LLMProviderConfig] = None) -> Any:
    """Build an OpenAI-compatible client for the resolved provider.

    Imports ``openai`` on first use. Raises :class:`ImportError` with an
    install hint when the optional extra is missing, and
    :class:`MissingLLMAPIKeyError` when a hosted provider has no key.
    """
    resolved = config or resolve_llm_config()
    if resolved.api_key_required and not resolved.api_key.strip():
        raise MissingLLMAPIKeyError(
            f"{OPENROUTER_API_KEY_ENV} is not set. "
            f"Export it, or set {CHIDFLOW_LLM_API_KEY_ENV}, "
            f"before using the {resolved.provider} provider. "
            "The key is read only from the environment."
        )
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise ImportError(
            "The openai package is not installed. "
            "Install the optional extra: pip install 'chidflow[llm]'"
        ) from exc
    return OpenAI(
        base_url=resolved.base_url,
        api_key=resolved.api_key,
        timeout=_CLIENT_TIMEOUT_SECONDS,
        max_retries=0,
    )


def guarded_chat_completion(
    messages: List[Dict[str, Any]],
    policy_engine: PolicyEngine,
    *,
    tool_name: str = "llm_chat_completion",
    reads_from: Optional[List[str]] = None,
    writes_to: Optional[List[str]] = None,
    client: Any = None,
    config: Optional[LLMProviderConfig] = None,
) -> Dict[str, Any]:
    """Evaluate one chat completion on the flow graph, then send it if allowed.

    The completion is registered as ``tool_name``. A denied verdict is
    returned without constructing a client or contacting the network.
    ``client`` is for tests; leave it unset to build one from ``config``
    or the environment.

    Returns a dict with ``allowed``, ``verdict``, ``completion``, and ``text``.
    The receipt on an allowed verdict is HMAC-SHA256. It is not non-repudiation.
    """
    resolved = config or resolve_llm_config()
    policy_engine.register_tool(
        name=tool_name,
        reads_from=list(reads_from or []),
        writes_to=list(writes_to or []),
    )
    request = ToolCallRequest(
        rpc_id="llm-chat",
        tool_name=tool_name,
        arguments={
            "provider": resolved.provider,
            "model": resolved.model,
            "messages": messages,
        },
        caller_node="agent_memory",
    )
    verdict = policy_engine.evaluate(request)
    if not verdict.allowed:
        return {
            "allowed": False,
            "verdict": verdict,
            "completion": None,
            "text": "",
        }

    llm = client if client is not None else build_llm_client(resolved)
    completion = llm.chat.completions.create(
        model=resolved.model,
        messages=messages,
    )
    return {
        "allowed": True,
        "verdict": verdict,
        "completion": completion,
        "text": _completion_text(completion),
    }


def _completion_text(completion: Any) -> str:
    try:
        content = completion.choices[0].message.content
    except (AttributeError, IndexError, TypeError):
        return ""
    if content is None:
        return ""
    return str(content)


__all__ = [
    "CHIDFLOW_LLM_API_KEY_ENV",
    "CHIDFLOW_LLM_BASE_URL_ENV",
    "CHIDFLOW_LLM_MODEL_ENV",
    "CHIDFLOW_LLM_PROVIDER_ENV",
    "DEFAULT_LLM_PROVIDER",
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OPENROUTER_MODEL",
    "LOCAL_API_KEY_PLACEHOLDER",
    "LLMConfigError",
    "LLMProviderConfig",
    "MissingLLMAPIKeyError",
    "OLLAMA_BASE_URL",
    "OPENROUTER_API_KEY_ENV",
    "OPENROUTER_BASE_URL",
    "PROVIDER_PRESETS",
    "ProviderPreset",
    "VLLM_BASE_URL",
    "build_llm_client",
    "guarded_chat_completion",
    "resolve_llm_config",
]

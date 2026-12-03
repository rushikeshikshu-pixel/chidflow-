"""One ChidFlow-guarded chat completion against an OpenAI-compatible server.

Provider comes from ``CHIDFLOW_LLM_PROVIDER`` (``ollama``, ``vllm``, or
``openrouter``). When that variable is unset, the preset is local Ollama.

Exits 0 with a message when the API key is missing, the optional ``openai``
package is not installed, or the server cannot be reached. No request is
sent in those cases, except a failed connection attempt when a local or
hosted server was selected and then refused the connection.

The call is one plain chat completion. Tool calling through OpenRouter has
been reported unreliable at launch; this script does not send tool calls.
Weights stay under their own licenses (Amazon Ergo Open-Weights License,
Qwen license). Ergo's smallest published weights are 626 GB and need a
multi-GPU server, not a laptop.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from chidflow.integrations.llm_providers import (
    LLMConfigError,
    MissingLLMAPIKeyError,
    guarded_chat_completion,
    resolve_llm_config,
)
from chidflow.policy import PolicyEngine

_UNAVAILABLE_MODULES = {"openai", "httpx", "httpx2", "httpcore", "httpcore2"}


def _is_unavailable(exc: BaseException) -> bool:
    """True for a down server, a refused connection, or an HTTP client error."""
    if isinstance(exc, OSError):
        return True
    return type(exc).__module__.split(".")[0] in _UNAVAILABLE_MODULES


def main() -> int:
    messages = [
        {
            "role": "user",
            "content": "Reply with one short sentence. Do not call tools.",
        }
    ]
    try:
        config = resolve_llm_config()
        print(
            f"ChidFlow-guarded completion via {config.provider} "
            f"model {config.model} at {config.base_url}"
        )
        # reads_from / writes_to stay empty, so this completion is not a
        # path from an untrusted source to a critical sink. A tool that
        # did write a CRITICAL_SINK after an UNTRUSTED_SOURCE read would
        # be denied here, before any request was sent.
        result = guarded_chat_completion(messages, PolicyEngine())
    except (MissingLLMAPIKeyError, LLMConfigError, ImportError) as exc:
        print(str(exc))
        return 0
    except Exception as exc:
        if not _is_unavailable(exc):
            raise
        provider = os.environ.get("CHIDFLOW_LLM_PROVIDER", "ollama") or "ollama"
        print(
            f"LLM provider {provider} is unavailable: {exc} "
            "No completion was returned."
        )
        return 0

    if not result["allowed"]:
        reason = result["verdict"].violation_reason or "Policy denied the completion."
        print(reason)
        return 0

    print(result["text"])
    receipt = result["verdict"].receipt
    if receipt is not None:
        print(
            f"Cleared with HMAC-SHA256 receipt {receipt.receipt_id}. "
            "The tag uses a shared secret. It is not non-repudiation."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

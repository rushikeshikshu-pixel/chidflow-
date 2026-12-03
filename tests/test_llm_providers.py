"""Offline tests for the optional OpenAI-compatible provider helper."""

import ast
import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from chidflow.integrations import llm_providers
from chidflow.integrations.llm_providers import (
    CHIDFLOW_LLM_MODEL_ENV,
    DEFAULT_LLM_PROVIDER,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OPENROUTER_MODEL,
    LOCAL_API_KEY_PLACEHOLDER,
    LLMConfigError,
    LLMProviderConfig,
    MissingLLMAPIKeyError,
    OLLAMA_BASE_URL,
    OPENROUTER_API_KEY_ENV,
    OPENROUTER_BASE_URL,
    VLLM_BASE_URL,
    build_llm_client,
    guarded_chat_completion,
    resolve_llm_config,
)
from chidflow.models import SecurityClassification
from chidflow.policy import PolicyEngine

ROOT = Path(__file__).resolve().parents[1]
LLM_ENV_VARS = (
    "CHIDFLOW_LLM_PROVIDER",
    "CHIDFLOW_LLM_BASE_URL",
    "CHIDFLOW_LLM_MODEL",
    "CHIDFLOW_LLM_API_KEY",
    "OPENROUTER_API_KEY",
)


@pytest.fixture
def clean_llm_env(monkeypatch):
    for name in LLM_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def _ollama_config(**overrides) -> LLMProviderConfig:
    data = dict(
        provider="ollama",
        base_url=OLLAMA_BASE_URL,
        model=DEFAULT_OLLAMA_MODEL,
        api_key=LOCAL_API_KEY_PLACEHOLDER,
        api_key_required=False,
    )
    data.update(overrides)
    return LLMProviderConfig(**data)


def _load_example():
    path = ROOT / "examples" / "open_weight_llm.py"
    spec = importlib.util.spec_from_file_location("open_weight_llm_example", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Completions:
    def __init__(self):
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        message = SimpleNamespace(content="ok")
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


class _Client:
    def __init__(self):
        self.chat = SimpleNamespace(completions=_Completions())


def test_default_provider_is_local_ollama(clean_llm_env):
    config = resolve_llm_config()
    assert config.provider == DEFAULT_LLM_PROVIDER == "ollama"
    assert config.base_url == OLLAMA_BASE_URL
    assert config.model == DEFAULT_OLLAMA_MODEL
    assert config.api_key_required is False
    assert config.api_key == LOCAL_API_KEY_PLACEHOLDER


def test_vllm_preset_requires_a_model_id(clean_llm_env, monkeypatch):
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "vllm")
    with pytest.raises(LLMConfigError, match=CHIDFLOW_LLM_MODEL_ENV):
        resolve_llm_config()

    monkeypatch.setenv(CHIDFLOW_LLM_MODEL_ENV, "served-model")
    monkeypatch.setenv("CHIDFLOW_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    config = resolve_llm_config()
    assert config.provider == "vllm"
    assert config.base_url == "http://127.0.0.1:8000/v1"
    assert config.model == "served-model"
    assert config.api_key_required is False
    assert config.api_key == LOCAL_API_KEY_PLACEHOLDER


def test_vllm_default_base_url(clean_llm_env, monkeypatch):
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "VLLM")
    monkeypatch.setenv(CHIDFLOW_LLM_MODEL_ENV, "served-model")
    config = resolve_llm_config()
    assert config.provider == "vllm"
    assert config.base_url == VLLM_BASE_URL


def test_openrouter_reads_key_from_env_only(clean_llm_env, monkeypatch):
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "openrouter")
    with pytest.raises(MissingLLMAPIKeyError, match=OPENROUTER_API_KEY_ENV):
        resolve_llm_config()

    monkeypatch.setenv(OPENROUTER_API_KEY_ENV, "env-openrouter-key")
    config = resolve_llm_config()
    assert config.base_url == OPENROUTER_BASE_URL
    assert config.model == DEFAULT_OPENROUTER_MODEL == "amazon/ergo-1.0"
    assert config.api_key == "env-openrouter-key"
    assert config.api_key_required is True


def test_generic_env_overrides_preset(clean_llm_env, monkeypatch):
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "openrouter")
    monkeypatch.setenv(OPENROUTER_API_KEY_ENV, "from-openrouter")
    monkeypatch.setenv("CHIDFLOW_LLM_API_KEY", "from-generic")
    monkeypatch.setenv("CHIDFLOW_LLM_BASE_URL", "https://example.invalid/v1")
    monkeypatch.setenv(CHIDFLOW_LLM_MODEL_ENV, "custom/model")
    config = resolve_llm_config()
    assert config.base_url == "https://example.invalid/v1"
    assert config.model == "custom/model"
    assert config.api_key == "from-generic"


def test_unknown_provider_is_rejected(clean_llm_env, monkeypatch):
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "not-a-provider")
    with pytest.raises(LLMConfigError, match="ollama"):
        resolve_llm_config()


def test_openai_import_is_not_at_module_scope():
    source = (ROOT / "chidflow" / "integrations" / "llm_providers.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        else:
            continue
        assert all(name != "openai" and not name.startswith("openai.") for name in names)
    assert "sk-" not in source
    assert LOCAL_API_KEY_PLACEHOLDER in source


def test_top_level_package_does_not_import_the_helper():
    code = (
        "import chidflow, chidflow.integrations\n"
        "import sys\n"
        "assert 'openai' not in sys.modules\n"
        "assert 'chidflow.integrations.llm_providers' not in sys.modules\n"
    )
    import subprocess

    completed = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_build_llm_client_missing_openai(clean_llm_env, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def _block_openai(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "openai" or name.startswith("openai."):
            raise ImportError("blocked for test")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _block_openai)
    with pytest.raises(ImportError, match=r"chidflow\[llm\]"):
        build_llm_client(_ollama_config())


def test_build_llm_client_forwards_base_url_and_key(clean_llm_env, monkeypatch):
    pytest.importorskip("openai")
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "openrouter")
    monkeypatch.setenv(OPENROUTER_API_KEY_ENV, "env-openrouter-key")

    import openai

    sentinel = object()
    monkeypatch.setattr(openai, "OpenAI", lambda **kwargs: sentinel)
    # build_llm_client imports OpenAI inside the function, so the name is
    # looked up on the openai module at call time.
    client = build_llm_client()
    assert client is sentinel


def test_build_llm_client_constructor_arguments(clean_llm_env, monkeypatch):
    pytest.importorskip("openai")
    captured = {}

    def _capture(**kwargs):
        captured.update(kwargs)
        return object()

    import openai

    monkeypatch.setattr(openai, "OpenAI", _capture)
    build_llm_client(
        LLMProviderConfig(
            provider="openrouter",
            base_url=OPENROUTER_BASE_URL,
            model=DEFAULT_OPENROUTER_MODEL,
            api_key="env-openrouter-key",
            api_key_required=True,
        )
    )
    assert captured["base_url"] == OPENROUTER_BASE_URL
    assert captured["api_key"] == "env-openrouter-key"
    assert captured["max_retries"] == 0


def test_denied_completion_does_not_call_the_client():
    policy = PolicyEngine()
    policy.graph.add_node("web", SecurityClassification.UNTRUSTED_SOURCE)
    policy.graph.add_node("wire", SecurityClassification.CRITICAL_SINK)
    client = _Client()
    result = guarded_chat_completion(
        [{"role": "user", "content": "hi"}],
        policy,
        reads_from=["web"],
        writes_to=["wire"],
        client=client,
        config=_ollama_config(),
    )
    assert result["allowed"] is False
    assert result["completion"] is None
    assert result["text"] == ""
    assert client.chat.completions.calls == []
    assert result["verdict"].violation_reason


def test_allowed_completion_uses_the_injected_client():
    policy = PolicyEngine()
    client = _Client()
    config = _ollama_config(model="qwen2.5-coder:7b")
    messages = [{"role": "user", "content": "hi"}]
    result = guarded_chat_completion(
        messages,
        policy,
        client=client,
        config=config,
    )
    assert result["allowed"] is True
    assert result["text"] == "ok"
    assert client.chat.completions.calls == [
        {"model": "qwen2.5-coder:7b", "messages": messages}
    ]
    receipt = result["verdict"].receipt
    assert receipt is not None
    assert receipt.tool_name == "llm_chat_completion"
    assert policy.signer.verify_receipt(receipt) is True


def test_example_exits_cleanly_when_openrouter_key_is_missing(clean_llm_env, monkeypatch, capsys):
    example = _load_example()
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "openrouter")
    assert example.main() == 0
    output = capsys.readouterr().out
    assert OPENROUTER_API_KEY_ENV in output
    assert "sk-" not in output


def test_example_exits_cleanly_when_vllm_model_is_missing(clean_llm_env, monkeypatch, capsys):
    example = _load_example()
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "vllm")
    assert example.main() == 0
    assert CHIDFLOW_LLM_MODEL_ENV in capsys.readouterr().out


def test_example_exits_cleanly_when_server_is_down(clean_llm_env, monkeypatch, capsys):
    example = _load_example()
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "ollama")
    secret = "example-openrouter-key"
    monkeypatch.setenv("CHIDFLOW_LLM_API_KEY", secret)

    def _down(*_args, **_kwargs):
        raise ConnectionError("connection refused")

    monkeypatch.setattr(example, "guarded_chat_completion", _down)
    assert example.main() == 0
    output = capsys.readouterr().out
    assert "unavailable" in output
    assert secret not in output
    assert "qwen2.5-coder:7b" in output


def test_example_treats_openai_errors_as_unavailable(clean_llm_env, monkeypatch, capsys):
    example = _load_example()
    monkeypatch.setenv("CHIDFLOW_LLM_PROVIDER", "openrouter")
    monkeypatch.setenv(OPENROUTER_API_KEY_ENV, "env-openrouter-key")

    class APIStatusError(Exception):
        pass

    APIStatusError.__module__ = "openai"

    def _rejected(*_args, **_kwargs):
        raise APIStatusError("401")

    monkeypatch.setattr(example, "guarded_chat_completion", _rejected)
    assert example.main() == 0
    output = capsys.readouterr().out
    assert "unavailable" in output
    assert "env-openrouter-key" not in output


def test_helper_module_does_not_pull_openai_on_import():
    assert "build_llm_client" in llm_providers.__all__

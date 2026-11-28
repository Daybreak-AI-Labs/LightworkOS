"""Tests for the OpenAI provider."""
from __future__ import annotations

import pytest


class TestReasoningContentPreserved:
    def test_openai_response_reasoning_content_to_thinking(self):
        from maverick.providers.openai_provider import OpenAIClient

        class _Msg:
            content = "the answer"
            reasoning_content = "step-by-step CoT"
            tool_calls = None

        class _Choice:
            message = _Msg()
            finish_reason = "stop"

        class _Resp:
            choices = [_Choice()]
            usage = None

        out = OpenAIClient._from_response(_Resp(), None, model="deepseek-reasoner")
        assert out.thinking == "step-by-step CoT"
        assert out.text == "the answer"


def test_usage_is_metered_under_the_admitted_model_not_the_wire_id(monkeypatch):
    # Ollama's promoted adapter rewrites the wire model in _build_kwargs; the
    # facade admits the base id, so metering under the wire id was refused
    # after the paid call ran.
    from types import SimpleNamespace

    from maverick.budget import Budget
    from maverick.providers.ollama_provider import OllamaClient

    monkeypatch.setattr("maverick.adapter_rung.effective_wire_model",
                        lambda provider, model: "llama3-lw-abc123")
    client = OllamaClient()
    sent = {}

    def create(**kwargs):
        sent.update(kwargs)
        msg = SimpleNamespace(content="ok", tool_calls=None, reasoning_content=None)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=msg, finish_reason="stop")],
            usage=SimpleNamespace(prompt_tokens=3, completion_tokens=2),
        )

    client._sync = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    metered = []
    monkeypatch.setattr(Budget, "record_tokens",
                        lambda self, i, o, **kw: metered.append(kw["model"]))
    client.complete("sys", [{"role": "user", "content": "hi"}],
                    budget=Budget(max_dollars=1.0), model="some-base")
    assert sent["model"] == "llama3-lw-abc123"
    assert metered == ["ollama:some-base"]


def test_openai_org_and_project_ids_are_not_sent_to_other_vendors(monkeypatch):
    from maverick.providers.deepseek_provider import DeepSeekClient

    ids = {"OPENAI_ORG_ID": "org-secret-123", "OPENAI_PROJECT_ID": "proj-9"}
    for name, value in ids.items():
        monkeypatch.setenv(name, value)
    for client in (DeepSeekClient(api_key="dk-test", environment=dict(ids)),
                   DeepSeekClient(api_key="dk-test")):  # pragma: allowlist secret
        for sdk in (client._sync, client._async):
            assert sdk.organization is None and sdk.project is None
            assert not isinstance(sdk.default_headers["OpenAI-Organization"], str)
            assert not isinstance(sdk.default_headers["OpenAI-Project"], str)


def test_openai_gpt6_cache_reasoning_and_temperature(monkeypatch):
    from maverick.providers.openai_provider import _MODELS_WITH_AUTO_PROMPT_CACHE, OpenAIClient

    assert OpenAIClient._is_reasoning_model("gpt-6-astra")
    assert any("gpt-6-astra".startswith(p) for p in _MODELS_WITH_AUTO_PROMPT_CACHE)
    monkeypatch.setenv("MAVERICK_TEMPERATURE", "0.25")
    client = OpenAIClient.__new__(OpenAIClient)
    non_reasoning = client._build_kwargs("sys", [], None, 200, "gpt-4o")
    assert non_reasoning["temperature"] == 0.25
    reasoning_active = client._build_kwargs("sys", [], None, 200, "gpt-6-astra", thinking_budget=2000)
    assert reasoning_active["reasoning_effort"] == "low"
    assert "temperature" not in reasoning_active


def test_openai_from_response_exposes_cache_read_tokens():
    from types import SimpleNamespace

    from maverick.budget import Budget
    from maverick.providers.openai_provider import OpenAIClient

    resp = SimpleNamespace(
        choices=[SimpleNamespace(
            message=SimpleNamespace(content="done", reasoning_content=None, tool_calls=None),
            finish_reason="stop",
        )],
        usage=SimpleNamespace(
            prompt_tokens=1000,
            completion_tokens=50,
            prompt_tokens_details=SimpleNamespace(cached_tokens=600),
        ),
    )
    budget = Budget(max_dollars=5.0)
    out = OpenAIClient._from_response(resp, budget, model="gpt-5.6-terra")
    assert out.cache_read_tokens == 600
    assert budget.input_tokens == 400
    assert budget.output_tokens == 50


def test_openai_complete_streams_on_delta_and_reassembles_tool_calls():
    from types import SimpleNamespace

    from maverick.budget import Budget
    from maverick.providers.openai_provider import OpenAIClient

    chunks = [
        SimpleNamespace(
            choices=[SimpleNamespace(delta=SimpleNamespace(content="Hel", reasoning_content=None, tool_calls=None), finish_reason=None)],
            usage=None,
        ),
        SimpleNamespace(
            choices=[SimpleNamespace(delta=SimpleNamespace(
                content="lo",
                reasoning_content=None,
                tool_calls=[SimpleNamespace(index=0, id="tc_1", function=SimpleNamespace(name="read_file", arguments='{"path":'))],
            ), finish_reason=None)],
            usage=None,
        ),
        SimpleNamespace(
            choices=[SimpleNamespace(delta=SimpleNamespace(
                content=None,
                reasoning_content=None,
                tool_calls=[SimpleNamespace(index=0, id=None, function=SimpleNamespace(name=None, arguments='"a.txt"}'))],
            ), finish_reason="tool_calls")],
            usage=None,
        ),
        SimpleNamespace(
            choices=[],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=4),
        ),
    ]
    seen_kwargs = {}

    def create(**kwargs):
        seen_kwargs.update(kwargs)
        return iter(chunks)

    client = OpenAIClient.__new__(OpenAIClient)
    client._sync = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    deltas = []
    out = client.complete(
        "sys", [{"role": "user", "content": "hi"}],
        budget=Budget(max_dollars=5.0), model="gpt-5.6-terra",
        on_delta=deltas.append,
    )
    assert seen_kwargs.get("stream") is True
    assert seen_kwargs.get("stream_options") == {"include_usage": True}
    assert deltas == ["Hel", "lo"]
    assert out.text == "Hello"
    assert len(out.tool_calls) == 1
    assert out.tool_calls[0].name == "read_file"
    assert out.tool_calls[0].input == {"path": "a.txt"}


@pytest.mark.asyncio
async def test_openai_complete_async_streams_on_delta():
    from types import SimpleNamespace

    from maverick.budget import Budget
    from maverick.providers.openai_provider import OpenAIClient

    async def _aiter():
        yield SimpleNamespace(
            choices=[SimpleNamespace(delta=SimpleNamespace(content="Hi ", reasoning_content=None, tool_calls=None), finish_reason=None)],
            usage=None,
        )
        yield SimpleNamespace(
            choices=[SimpleNamespace(delta=SimpleNamespace(content="there", reasoning_content=None, tool_calls=None), finish_reason="stop")],
            usage=SimpleNamespace(prompt_tokens=8, completion_tokens=3),
        )

    async def create_async(**_kwargs):
        return _aiter()

    client = OpenAIClient.__new__(OpenAIClient)
    client._async = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create_async)))
    deltas = []
    budget = Budget(max_dollars=5.0)
    out = await client.complete_async(
        "sys", [{"role": "user", "content": "hi"}],
        budget=budget, model="gpt-5.6-terra",
        on_delta=deltas.append,
    )
    assert deltas == ["Hi ", "there"]
    assert out.text == "Hi there"
    assert budget.input_tokens == 8 and budget.output_tokens == 3


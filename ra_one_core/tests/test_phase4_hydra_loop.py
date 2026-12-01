import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

# Provide lightweight pure-stdlib shims ONLY when optional runtime packages are absent in this test container
if importlib.util.find_spec("httpx") is None and "httpx" not in sys.modules:
    httpx_stub = types.ModuleType("httpx")

    class _Headers(dict):
        def items(self):
            return super().items()

    class _Timeout:
        def __init__(self, timeout=None, connect=None):
            self.timeout = timeout
            self.connect = connect

    class _ReadError(Exception):
        pass

    class _Response:
        def __init__(self, status_code=200, json_data=None, text="", headers=None):
            self.status_code = status_code
            self._json_data = json_data
            self.text = text if text else (json.dumps(json_data) if json_data is not None else "")
            self.headers = _Headers(headers or {})
            self.encoding = "utf-8"

        def json(self):
            if self._json_data is not None:
                return self._json_data
            return json.loads(self.text)

    class _AsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, *args, **kwargs):
            raise NotImplementedError

        async def post(self, *args, **kwargs):
            raise NotImplementedError

    httpx_stub.Headers = _Headers
    httpx_stub.Timeout = _Timeout
    httpx_stub.ReadError = _ReadError
    httpx_stub.Response = _Response
    httpx_stub.AsyncClient = _AsyncClient
    sys.modules["httpx"] = httpx_stub

if importlib.util.find_spec("pydantic") is None and "pydantic" not in sys.modules:
    pydantic_stub = types.ModuleType("pydantic")

    class _ValidationError(ValueError):
        pass

    class _FieldInfo:
        def __init__(self, default=..., **kwargs):
            self.default = default
            self.default_factory = kwargs.get("default_factory")

    def _Field(default=..., **kwargs):
        return _FieldInfo(default=default, **kwargs)

    def _model_validator(mode="after"):
        def _deco(fn):
            fn._is_model_validator = True
            return fn
        return _deco

    class _BaseModel:
        def __init__(self, **kwargs):
            annotations = getattr(self.__class__, "__annotations__", {})
            for name in annotations:
                if name in kwargs:
                    val = kwargs[name]
                else:
                    attr = getattr(self.__class__, name, ...)
                    if isinstance(attr, _FieldInfo):
                        if attr.default_factory is not None:
                            val = attr.default_factory()
                        elif attr.default is not ...:
                            val = attr.default
                        else:
                            raise _ValidationError(f"Missing required field: {name}")
                    elif attr is not ...:
                        val = attr
                    else:
                        raise _ValidationError(f"Missing required field: {name}")
                setattr(self, name, val)
            for name, attr in self.__class__.__dict__.items():
                if callable(attr) and getattr(attr, "_is_model_validator", False):
                    attr(self)

        @classmethod
        def model_validate(cls, data):
            if not isinstance(data, dict):
                raise _ValidationError("Expected dict")
            return cls(**data)

        @classmethod
        def model_validate_json(cls, raw):
            return cls.model_validate(json.loads(raw))

    pydantic_stub.BaseModel = _BaseModel
    pydantic_stub.Field = _Field
    pydantic_stub.ValidationError = _ValidationError
    pydantic_stub.model_validator = _model_validator
    sys.modules["pydantic"] = pydantic_stub

if importlib.util.find_spec("langgraph") is None and "langgraph" not in sys.modules:
    lg_stub = types.ModuleType("langgraph")
    lg_graph_stub = types.ModuleType("langgraph.graph")

    class _CompiledGraph:
        async def ainvoke(self, state):
            return state

    class _StateGraph:
        def __init__(self, _state_cls):
            pass

        def add_node(self, *_args, **_kwargs):
            pass

        def set_entry_point(self, *_args):
            pass

        def add_edge(self, *_args):
            pass

        def add_conditional_edges(self, *_args, **_kwargs):
            pass

        def compile(self):
            return _CompiledGraph()

    lg_graph_stub.END = "__END__"
    lg_graph_stub.StateGraph = _StateGraph
    sys.modules["langgraph"] = lg_stub
    sys.modules["langgraph.graph"] = lg_graph_stub

import httpx  # noqa: E402
from agent_graph import (  # noqa: E402
    _append_newest_web_context,
    _extract_json_object,
    _parse_actor_output,
    normalize_error_signature,
)
from hydra_router import (  # noqa: E402
    HydraRouter,
    OfflineTaskQueue,
    normalize_freellmapi_base_url,
    strip_reasoning_think_tags,
)
from memory_store import EpisodicMemoryStore  # noqa: E402


class Phase4HydraLoopAndMemoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for key in (
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "API_KEY",
            "GROQ_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENROUTER_API_KEY",
            "LOCAL_LLM_URL",
            "FREELLMAPI_ENABLED",
            "FREELLMAPI_BASE_URL",
            "FREELLMAPI_API_KEY",
            "FREELLMAPI_PRIORITY",
        ):
            os.environ.pop(key, None)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_429_cooldown_skips_cooled_provider_and_401_disables_provider(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"

        now_clock = [100.0]
        router = HydraRouter(clock_fn=lambda: now_clock[0])

        calls: list[str] = []

        async def _fake_gemini(*args, **kwargs):
            calls.append("gemini")
            err = RuntimeError("HTTP 429 rate limited")
            setattr(err, "status_code", 429)
            setattr(err, "retry_after", 30.0)
            raise err

        async def _fake_groq(*args, **kwargs):
            calls.append("groq")
            return '{"ok": true}', 25, "llama-3.3-70b-versatile", 10

        with patch.object(router, "_call_gemini", side_effect=_fake_gemini), patch.object(
            router, "_call_openai_compat", side_effect=_fake_groq
        ):
            res1 = asyncio.run(router.complete([{"role": "user", "content": "hi"}], role="actor"))
            self.assertEqual(res1.provider, "groq")
            self.assertEqual(calls, ["gemini", "groq"])
            self.assertGreaterEqual(router.states["gemini"].cooldown_until, 130.0)

            # Second call within cooldown skips gemini directly
            calls.clear()
            res2 = asyncio.run(router.complete([{"role": "user", "content": "hi2"}], role="actor"))
            self.assertEqual(res2.provider, "groq")
            self.assertEqual(calls, ["groq"])

            # 401 on groq disables groq permanently
            async def _fake_groq_401(*args, **kwargs):
                err = RuntimeError("HTTP 401 unauthorized")
                setattr(err, "status_code", 401)
                raise err

            now_clock[0] = 200.0  # gemini cooldown elapsed
            with patch.object(router, "_call_openai_compat", side_effect=_fake_groq_401), patch.object(
                router, "_call_gemini", return_value=("ok", 10, "gemini-2.5-flash", 9)
            ):
                # Force preferred groq to trigger 401
                res3 = asyncio.run(
                    router.complete([{"role": "user", "content": "hi3"}], preferred_provider="groq", role="actor")
                )
                self.assertEqual(res3.provider, "gemini")
                self.assertIsNotNone(router.states["groq"].disabled_reason)
                self.assertNotIn("groq", [c.name for c in router.candidates(role="actor")])

    def test_gemini_safety_block_max_tokens_and_read_error_failover(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"
        router = HydraRouter()

        class _FakeClient:
            def __init__(self, responses):
                self._responses = responses

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

            async def get(self, *_args, **_kwargs):
                return httpx.Response(200, {"models": [{"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]}]})

            async def post(self, *_args, **_kwargs):
                item = self._responses.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        # Safety block on Gemini fails over to Groq
        responses_safety = [
            httpx.Response(200, {"candidates": [{"finishReason": "SAFETY", "content": {"parts": []}}]}),
        ]
        with patch("hydra_router.httpx.AsyncClient", return_value=_FakeClient(responses_safety)), patch.object(
            router, "_call_openai_compat", return_value=('{"approved":true,"faults":[],"corrective_directive":""}', 20, "llama-3.3-70b-versatile", 5)
        ):
            res = asyncio.run(router.complete([{"role": "user", "content": "test"}], role="critic"))
            self.assertEqual(res.provider, "groq")

        # MAX_TOKENS on Gemini fails over cleanly too
        router2 = HydraRouter()
        responses_trunc = [
            httpx.Response(200, {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "partial"}]}}]}),
        ]
        with patch("hydra_router.httpx.AsyncClient", return_value=_FakeClient(responses_trunc)), patch.object(
            router2, "_call_openai_compat", return_value=('{"done":true}', 15, "llama-3.3-70b-versatile", 5)
        ):
            res2 = asyncio.run(router2.complete([{"role": "user", "content": "test"}], role="actor"))
            self.assertEqual(res2.provider, "groq")

        # ReadError + finish_reason=length on OpenAI compat fails over
        router3 = HydraRouter()
        os.environ["DEEPSEEK_API_KEY"] = "ds-key"
        with patch.object(
            router3, "_call_gemini", side_effect=httpx.ReadError("connection reset")
        ), patch.object(
            router3, "_call_openai_compat", return_value=('{"ok":true}', 10, "deepseek-chat", 10)
        ):
            res3 = asyncio.run(router3.complete([{"role": "user", "content": "test"}], role="actor"))
            self.assertIn(res3.provider, ("groq", "deepseek"))

    def test_distinct_critic_provider_and_freellmapi_opt_in_secret_exclusion(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["DEEPSEEK_API_KEY"] = "ds-key"
        os.environ["FREELLMAPI_BASE_URL"] = "https://relay.example.com"
        os.environ["FREELLMAPI_API_KEY"] = "freellmapi-test"
        os.environ["FREELLMAPI_ENABLED"] = "false"

        router = HydraRouter()
        # Disabled by default when FREELLMAPI_ENABLED=false
        names_off = [c.name for c in router.candidates(role="actor")]
        self.assertNotIn("freellmapi", names_off)

        # Enabled when FREELLMAPI_ENABLED=true, but excluded on sensitivity="secret"
        os.environ["FREELLMAPI_ENABLED"] = "true"
        names_std = [c.name for c in router.candidates(role="actor", allow_freellmapi=True)]
        names_secret = [c.name for c in router.candidates(role="actor", allow_freellmapi=False)]
        self.assertIn("freellmapi", names_std)
        self.assertNotIn("freellmapi", names_secret)

        # Exclude actor provider for critic selection
        critic_cands = [c.name for c in router.candidates(role="critic", exclude=("gemini",))]
        self.assertNotIn("gemini", critic_cands)
        self.assertIn("deepseek", critic_cands)

        self.assertEqual(normalize_freellmapi_base_url("https://relay.example.com/"), "https://relay.example.com/v1")
        self.assertEqual(strip_reasoning_think_tags("<think>secret chain</think>\n{\"ok\":true}"), '{"ok":true}')

    def test_models_cache_ttl_and_global_deadline(self) -> None:
        os.environ["GROQ_API_KEY"] = "groq-key"
        os.environ["GEMINI_API_KEY"] = "gem-key"
        now_clock = [1000.0]
        router = HydraRouter(clock_fn=lambda: now_clock[0])

        get_calls = 0

        class _FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

            async def get(self, *_args, **_kwargs):
                nonlocal get_calls
                get_calls += 1
                return httpx.Response(200, {"data": [{"id": "llama-3.3-70b-versatile"}]})

        with patch("hydra_router.httpx.AsyncClient", return_value=_FakeClient()):
            m1 = asyncio.run(router._discover_groq_models({}, "llama-3.3-70b-versatile", 5.0))
            m2 = asyncio.run(router._discover_groq_models({}, "llama-3.3-70b-versatile", 5.0))
            self.assertEqual(get_calls, 1)
            self.assertEqual(m1, m2)
            now_clock[0] = 1400.0  # past 300s TTL
            asyncio.run(router._discover_groq_models({}, "llama-3.3-70b-versatile", 5.0))
            self.assertEqual(get_calls, 2)

        # Global deadline halts failover when expired
        router_dl = HydraRouter(clock_fn=lambda: now_clock[0])

        async def _slow_fail(*_args, **_kwargs):
            now_clock[0] += 10.0
            raise RuntimeError("slow provider failure")

        with patch.object(router_dl, "_call_gemini", side_effect=_slow_fail), patch.object(
            router_dl, "_call_openai_compat", side_effect=_slow_fail
        ):
            with self.assertRaises(RuntimeError) as ctx:
                asyncio.run(router_dl.complete([{"role": "user", "content": "hi"}], deadline_seconds=5.0))
            self.assertIn("HYDRA_EXHAUSTED", str(ctx.exception))

    def test_offline_queue_dead_letter_memory_recall_and_graph_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            q = OfflineTaskQueue(db_path=os.path.join(tdir, "q.db"))
            tid = q.enqueue("solve math", "offline")
            self.assertEqual(q.pending_count(), 1)
            self.assertEqual(q.record_attempt(tid, "err1", max_attempts=2), "queued")
            self.assertEqual(q.record_attempt(tid, "err2", max_attempts=2), "dead_letter")
            self.assertEqual(q.pending_count(), 0)

            mem = EpisodicMemoryStore(sqlite_path=os.path.join(tdir, "mem.db"))
            asyncio.run(mem.record_episode("python", "sort binary search tree", "verified_run", "use inorder traversal"))
            # Unrelated query must NOT return padded irrelevant episode
            self.assertEqual(mem.recall("quantum cryptography lattice", top_k=3), [])
            hit = mem.recall("binary search tree inorder", top_k=3)
            self.assertEqual(len(hit), 1)

        # Web context retains newest window
        ctx = _append_newest_web_context("OLD_BLOCK_" * 50, "NEWEST_SIGNAL", max_chars=40)
        self.assertIn("NEWEST_SIGNAL", ctx)

        # Error signature normalizes line numbers and tmp paths
        sig1 = normalize_error_signature('File "/tmp/raone_sb_123/a.py", line 12\nZeroDivisionError: division by zero')
        sig2 = normalize_error_signature('File "/tmp/raone_sb_999/a.py", line 88\nZeroDivisionError: division by zero')
        self.assertEqual(sig1, sig2)

        # Actor output parsing strips markdown fences cleanly
        raw = '```json\n{"thought":"ok","plan":["p1"],"action":"run_python"}\n```\n```python\nassert 1 + 1 == 2\n```'
        parsed = _parse_actor_output(raw)
        self.assertEqual(parsed.action, "run_python")
        self.assertEqual(parsed.code, "assert 1 + 1 == 2")
        self.assertEqual(json.loads(_extract_json_object('```json\n{"approved": true, "faults": [], "corrective_directive": ""}\n```'))["approved"], True)


if __name__ == "__main__":
    unittest.main()

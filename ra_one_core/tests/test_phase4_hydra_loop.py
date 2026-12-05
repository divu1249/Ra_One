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
if "httpx" not in sys.modules and importlib.util.find_spec("httpx") is None:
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
        def __init__(self, status_code=200, *, json_data=None, json=None, text="", headers=None):
            self.status_code = status_code
            payload = json if json is not None else json_data
            self._json_data = payload
            self.text = text if text else (json_mod_dumps(payload) if payload is not None else "")
            self.headers = _Headers(headers or {})
            self.encoding = "utf-8"

        def json(self):
            if self._json_data is not None:
                return self._json_data
            return json.loads(self.text)

    def json_mod_dumps(obj):
        return json.dumps(obj)

    class _AsyncClient:
        def __init__(self, *args, **kwargs):
            self._timeout = kwargs.get("timeout", 10.0)

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def _urllib_req(self, method: str, url: str, headers=None, json=None):
            import urllib.error
            import urllib.request

            t_val = getattr(self._timeout, "timeout", self._timeout)
            timeout_s = float(t_val) if isinstance(t_val, (int, float)) else 10.0
            req_headers = dict(headers or {})
            data_bytes = None
            if json is not None:
                data_bytes = json_mod_dumps(json).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")

            def _do():
                if not str(url).lower().startswith(("http://127.0.0.1", "http://localhost")):
                    raise ValueError(f"Stub only permits localhost URLs: {url}")
                req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
                        body = resp.read().decode("utf-8", errors="replace")
                        return _Response(resp.status, text=body, headers=dict(resp.headers.items()))
                except urllib.error.HTTPError as err:
                    body = err.read().decode("utf-8", errors="replace")
                    return _Response(err.code, text=body, headers=dict(err.headers.items()))

            return await asyncio.to_thread(_do)

        async def get(self, url, *args, **kwargs):
            if str(url).startswith(("http://127.0.0.1", "http://localhost")):
                return await self._urllib_req("GET", str(url), headers=kwargs.get("headers"))
            raise NotImplementedError

        async def post(self, url, *args, **kwargs):
            if str(url).startswith(("http://127.0.0.1", "http://localhost")):
                return await self._urllib_req("POST", str(url), headers=kwargs.get("headers"), json=kwargs.get("json"))
            raise NotImplementedError

    httpx_stub.Headers = _Headers
    httpx_stub.Timeout = _Timeout
    httpx_stub.ReadError = _ReadError
    httpx_stub.Response = _Response
    httpx_stub.AsyncClient = _AsyncClient
    sys.modules["httpx"] = httpx_stub

if "pydantic" not in sys.modules and importlib.util.find_spec("pydantic") is None:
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

    import sys as _sys_mod
    import typing as _typing

    def _coerce_field_value(annotation, val):
        if val is None or annotation is None:
            return val
        origin = _typing.get_origin(annotation)
        args = _typing.get_args(annotation)
        if origin is _typing.Union:
            non_none = [a for a in args if a is not type(None)]
            if len(non_none) == 1:
                return _coerce_field_value(non_none[0], val)
        if origin is list and args and isinstance(val, list):
            return [_coerce_field_value(args[0], item) for item in val]
        if isinstance(annotation, type) and issubclass(annotation, _BaseModel) and isinstance(val, dict):
            return annotation.model_validate(val)
        return val

    def _dump_value(val):
        if isinstance(val, _BaseModel):
            return val.model_dump()
        if isinstance(val, list):
            return [_dump_value(v) for v in val]
        if isinstance(val, dict):
            return {k: _dump_value(v) for k, v in val.items()}
        return val

    class _BaseModel:
        def __init__(self, **kwargs):
            cls_mod = _sys_mod.modules.get(self.__class__.__module__)
            globalns = vars(cls_mod) if cls_mod is not None else {}
            try:
                resolved_hints = _typing.get_type_hints(self.__class__, globalns=globalns)
            except Exception:
                resolved_hints = getattr(self.__class__, "__annotations__", {})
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
                val = _coerce_field_value(resolved_hints.get(name, annotations.get(name)), val)
                setattr(self, name, val)
            for name, attr in self.__class__.__dict__.items():
                if callable(attr) and getattr(attr, "_is_model_validator", False):
                    attr(self)

        def model_dump(self):
            return {name: _dump_value(getattr(self, name)) for name in getattr(self.__class__, "__annotations__", {})}

        @classmethod
        def model_validate(cls, data):
            if isinstance(data, cls):
                return data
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

if "langgraph" not in sys.modules and importlib.util.find_spec("langgraph") is None:
    lg_stub = types.ModuleType("langgraph")
    lg_graph_stub = types.ModuleType("langgraph.graph")

    class _FakeCompiledGraph:
        def __init__(self, nodes, entry, edges, cond_edges):
            self._nodes = nodes
            self._entry = entry
            self._edges = edges
            self._cond_edges = cond_edges

        async def ainvoke(self, initial_state):
            state = dict(initial_state)
            cur = self._entry
            steps = 0
            while cur and cur != "__END__":
                steps += 1
                if steps > 100:
                    raise RuntimeError("FakeCompiledGraph exceeded 100 transitions")
                update = await self._nodes[cur](state)
                if isinstance(update, dict):
                    state.update(update)
                if cur in self._cond_edges:
                    router_fn, mapping = self._cond_edges[cur]
                    branch = router_fn(state)
                    cur = mapping.get(branch, "__END__")
                else:
                    cur = self._edges.get(cur, "__END__")
            return state

    class _StateGraph:
        def __init__(self, _state_cls):
            self._nodes = {}
            self._entry = None
            self._edges = {}
            self._cond_edges = {}

        def add_node(self, name, fn):
            self._nodes[name] = fn

        def set_entry_point(self, name):
            self._entry = name

        def add_edge(self, src, dst):
            self._edges[src] = dst

        def add_conditional_edges(self, src, router_fn, mapping):
            self._cond_edges[src] = (router_fn, mapping)

        def compile(self):
            return _FakeCompiledGraph(self._nodes, self._entry, self._edges, self._cond_edges)

    lg_graph_stub.END = "__END__"
    lg_graph_stub.StateGraph = _StateGraph
    sys.modules["langgraph"] = lg_stub
    sys.modules["langgraph.graph"] = lg_graph_stub

import httpx  # noqa: E402
from agent_graph import (  # noqa: E402
    _append_newest_web_context,
    _extract_json_object,
    _infer_sensitivity,
    _parse_actor_output,
    build_agent_graph,
    normalize_error_signature,
)
from hydra_router import (  # noqa: E402
    EmptyCompletionError,
    HydraRouter,
    OfflineTaskQueue,
    ProviderHTTPStatusError,
    RequestLevelError,
    TruncatedOutputError,
    normalize_freellmapi_base_url,
    strip_reasoning_think_tags,
)
from memory_store import EpisodicMemoryStore  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from tools_policy import PolicyContext  # noqa: E402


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
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_429_cooldown_skips_cooled_provider_and_401_disables_with_reprobe(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"

        now_clock = [100.0]
        router = HydraRouter(clock_fn=lambda: now_clock[0])
        router.auth_reprobe_seconds = 300.0

        calls: list[str] = []

        async def _fake_gemini(*args, **kwargs):
            calls.append("gemini")
            raise ProviderHTTPStatusError("HTTP 429 rate limited", status_code=429, retry_after=30.0)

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

            calls.clear()
            res2 = asyncio.run(router.complete([{"role": "user", "content": "hi2"}], role="actor"))
            self.assertEqual(res2.provider, "groq")
            self.assertEqual(calls, ["groq"])

            async def _fake_groq_401(*args, **kwargs):
                raise ProviderHTTPStatusError("HTTP 401 unauthorized", status_code=401)

            now_clock[0] = 200.0
            with patch.object(router, "_call_openai_compat", side_effect=_fake_groq_401), patch.object(
                router, "_call_gemini", return_value=("ok", 10, "gemini-2.5-flash", 9)
            ):
                res3 = asyncio.run(
                    router.complete([{"role": "user", "content": "hi3"}], preferred_provider="groq", role="actor")
                )
                self.assertEqual(res3.provider, "gemini")
                self.assertIsNotNone(router.states["groq"].disabled_reason)
                self.assertNotIn("groq", [c.name for c in router.candidates(role="actor")])

                # After auth_reprobe_seconds elapses, groq becomes eligible for re-probe
                now_clock[0] = 550.0
                self.assertIn("groq", [c.name for c in router.candidates(role="actor")])

    def test_request_errors_do_not_penalize_and_truncation_retries_higher_cap_and_402_billing(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"
        router = HydraRouter()

        # TruncatedOutputError, EmptyCompletionError, RequestLevelError return distinct categories with zero health penalty
        for exc, expected_cls in (
            (TruncatedOutputError("len"), "truncated_response"),
            (EmptyCompletionError("empty"), "empty_response"),
            (RequestLevelError("HTTP 400 bad"), "request_validation"),
        ):
            cls = router._record_failure("gemini", exc)
            self.assertEqual(cls, expected_cls)
            self.assertEqual(router.states["gemini"].fail_streak, 0)
            self.assertEqual(router.states["gemini"].cooldown_until, 0.0)

        # Port number containing "429" must NOT trigger rate-limit classification
        port_cls = router._record_failure("gemini", RuntimeError("Connection refused on port 4290"))
        self.assertTrue(port_cls.startswith("transient"))

        # HTTP 402 triggers long billing cooldown
        bill_cls = router._record_failure("gemini", RuntimeError("insufficient credits"), status_code=402)
        self.assertIn("billing_exhausted", bill_cls)
        router.states["gemini"].cooldown_until = 0.0
        router.states["gemini"].fail_streak = 0

        # Gemini 2.5 thinkingConfig + retry on MAX_TOKENS with bumped token cap
        posted_payloads: list[dict] = []

        class _FakeClient:
            def __init__(self, responses):
                self._responses = responses

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

            async def get(self, *_args, **_kwargs):
                return httpx.Response(
                    200,
                    json={"models": [{"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]}]},
                )

            async def post(self, *_args, **kwargs):
                if "json" in kwargs:
                    posted_payloads.append(kwargs["json"])
                item = self._responses.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        responses_retry = [
            httpx.Response(200, json={"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "part"}]}}]}),
            httpx.Response(200, json={"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"ok":true}'}]}}]}),
        ]
        with patch("hydra_router.httpx.AsyncClient", return_value=_FakeClient(responses_retry)):
            res = asyncio.run(router.complete([{"role": "user", "content": "test"}], max_tokens=2048, role="actor"))
            self.assertEqual(res.provider, "gemini")
            self.assertEqual(res.content, '{"ok":true}')
            self.assertEqual(len(posted_payloads), 2)
            self.assertIn("thinkingConfig", posted_payloads[0]["generationConfig"])
            self.assertGreater(posted_payloads[1]["generationConfig"]["maxOutputTokens"], 2048)

        # Safety block on Gemini fails over without cooling Gemini down
        router2 = HydraRouter()
        responses_safety = [
            httpx.Response(200, json={"candidates": [{"finishReason": "SAFETY", "content": {"parts": []}}]}),
        ]
        with patch("hydra_router.httpx.AsyncClient", return_value=_FakeClient(responses_safety)), patch.object(
            router2, "_call_openai_compat", return_value=('{"approved":true,"faults":[],"corrective_directive":""}', 20, "llama-3.3-70b-versatile", 5)
        ):
            res2 = asyncio.run(router2.complete([{"role": "user", "content": "test"}], role="critic"))
            self.assertEqual(res2.provider, "groq")
            self.assertEqual(router2.states["gemini"].fail_streak, 0)

    def test_wait_for_earliest_cooldown_and_hard_hop_timeout(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        now_clock = [100.0]
        router = HydraRouter(clock_fn=lambda: now_clock[0])
        router.states["gemini"].cooldown_until = 100.15

        async def _advance_and_sleep(sec: float) -> None:
            now_clock[0] += sec

        with patch("hydra_router.asyncio.sleep", side_effect=_advance_and_sleep), patch.object(
            router, "_call_gemini", return_value=('{"recovered":true}', 10, "gemini-2.5-flash", 5)
        ):
            res = asyncio.run(router.complete([{"role": "user", "content": "wait"}], deadline_seconds=10.0))
            self.assertEqual(res.provider, "gemini")
            self.assertEqual(res.content, '{"recovered":true}')

        # Hard asyncio.timeout enforces deadline even if provider hangs
        router_hang = HydraRouter()
        router_hang.timeout_seconds = 0.08

        async def _hang(*_args, **_kwargs):
            await asyncio.sleep(2.0)
            return ("never", 1, "m", None)

        with patch.object(router_hang, "_call_gemini", side_effect=_hang):
            with self.assertRaises(RuntimeError) as ctx:
                asyncio.run(router_hang.complete([{"role": "user", "content": "hang"}], deadline_seconds=0.35))
            self.assertIn("HYDRA_EXHAUSTED", str(ctx.exception))

    def test_distinct_critic_provider_and_freellmapi_opt_in_secret_exclusion(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["DEEPSEEK_API_KEY"] = "ds-key"
        os.environ["FREELLMAPI_BASE_URL"] = "https://relay.example.com"
        os.environ["FREELLMAPI_API_KEY"] = "freellmapi-test"
        os.environ["FREELLMAPI_ENABLED"] = "false"

        router = HydraRouter()
        self.assertNotIn("freellmapi", [c.name for c in router.candidates(role="actor")])

        os.environ["FREELLMAPI_ENABLED"] = "true"
        self.assertIn("freellmapi", [c.name for c in router.candidates(role="actor", allow_freellmapi=True)])
        self.assertNotIn("freellmapi", [c.name for c in router.candidates(role="actor", allow_freellmapi=False)])

        critic_cands = [c.name for c in router.candidates(role="critic", exclude=("gemini",))]
        self.assertNotIn("gemini", critic_cands)
        self.assertIn("deepseek", critic_cands)

        self.assertEqual(_infer_sensitivity("inspect token config", action="audit_code"), "secret")
        self.assertEqual(_infer_sensitivity("sort numbers", action="run_python"), "standard")
        self.assertEqual(normalize_freellmapi_base_url("https://relay.example.com/"), "https://relay.example.com/v1")
        self.assertEqual(strip_reasoning_think_tags("<think>secret chain</think>\n{\"ok\":true}"), '{"ok":true}')

    def test_models_cache_ttl_and_global_deadline(self) -> None:
        os.environ["GROQ_API_KEY"] = "groq-key"
        os.environ["GEMINI_API_KEY"] = "gem-key"
        now_clock = [1000.0]
        router = HydraRouter(clock_fn=lambda: now_clock[0])

        get_counter = {"count": 0}

        class _FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

            async def get(self, *_args, **_kwargs):
                get_counter["count"] += 1
                return httpx.Response(200, json={"data": [{"id": "llama-3.3-70b-versatile"}]})

        with patch("hydra_router.httpx.AsyncClient", return_value=_FakeClient()):
            m1 = asyncio.run(router._discover_groq_models({}, "llama-3.3-70b-versatile", 5.0))
            m2 = asyncio.run(router._discover_groq_models({}, "llama-3.3-70b-versatile", 5.0))
            self.assertEqual(get_counter["count"], 1)
            self.assertEqual(m1, m2)
            now_clock[0] = 1400.0
            asyncio.run(router._discover_groq_models({}, "llama-3.3-70b-versatile", 5.0))
            self.assertEqual(get_counter["count"], 2)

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

    def test_offline_queue_dead_letter_memory_recall_audit_denylist_and_graph_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            q = OfflineTaskQueue(db_path=os.path.join(tdir, "q.db"))
            tid = q.enqueue("solve math", "offline")
            self.assertEqual(q.pending_count(), 1)
            self.assertEqual(q.record_attempt(tid, "err1", max_attempts=2), "queued")
            self.assertEqual(q.record_attempt(tid, "err2", max_attempts=2), "dead_letter")
            self.assertEqual(q.pending_count(), 0)

            mem = EpisodicMemoryStore(sqlite_path=os.path.join(tdir, "mem.db"))
            asyncio.run(mem.record_episode("python", "sort binary search tree", "verified_run", "use inorder traversal"))
            self.assertEqual(mem.recall("quantum cryptography lattice", top_k=3), [])
            hit = asyncio.run(mem.recall_async("binary search tree inorder", top_k=3))
            self.assertEqual(len(hit), 1)

            # Verify sandbox_node audit_code blocks denylisted files & rejects binary files cleanly via graph.ainvoke
            mut = MutationEngine(base_dir=tdir)
            with open(os.path.join(tdir, ".env"), "w", encoding="utf-8") as f:
                f.write("SECRET=1\n")
            os.makedirs(os.path.join(tdir, "strategies"), exist_ok=True)
            with open(os.path.join(tdir, "strategies", "blob.bin"), "wb") as f:
                f.write(b"\x00\xff\xfe\x00binary")

            async def _noop_emit(_t, _c):
                return None

            router_audit = HydraRouter()
            prev_gem = os.environ.get("GEMINI_API_KEY")
            os.environ["GEMINI_API_KEY"] = "test-audit-gem-key"
            try:
                pol_ctx = PolicyContext(workdir=tdir)
                graph = build_agent_graph(router=router_audit, memory=mem, emit=_noop_emit, mutation_engine=mut, policy_context=pol_ctx)

                env_reply = '```json\n{"thought":"audit env","plan":["audit"],"action":"audit_code","target_file":".env"}\n```'
                with patch.object(router_audit, "_call_gemini", return_value=(env_reply, 10, "gemini-2.5-flash", 5)):
                    res_env = asyncio.run(graph.ainvoke({"task": "audit .env", "max_iterations": 1, "status": "init"}))
                self.assertEqual(res_env["exit_code"], 1)
                self.assertIn("AUDIT ACCESS DENIED", res_env["traceback"])

                bin_reply = '```json\n{"thought":"audit bin","plan":["audit"],"action":"audit_code","target_file":"strategies/blob.bin"}\n```'
                critic_reply = '```json\n{"approved": false, "faults": ["binary"], "corrective_directive": "stop"}\n```'
                with patch.object(
                    router_audit,
                    "_call_gemini",
                    side_effect=[
                        (bin_reply, 10, "gemini-2.5-flash", 5),
                        (critic_reply, 10, "gemini-2.5-flash", 5),
                    ],
                ):
                    res_bin = asyncio.run(graph.ainvoke({"task": "audit blob", "max_iterations": 1, "status": "init"}))
                self.assertEqual(res_bin["exit_code"], 1)
                self.assertIn("BinaryFileError", res_bin["traceback"])
            finally:
                if prev_gem is None:
                    os.environ.pop("GEMINI_API_KEY", None)
                else:
                    os.environ["GEMINI_API_KEY"] = prev_gem

        ctx = _append_newest_web_context("OLD_BLOCK_" * 50, "NEWEST_SIGNAL", max_chars=40)
        self.assertIn("NEWEST_SIGNAL", ctx)

        sig1 = normalize_error_signature('File "/tmp/raone_sb_123/a.py", line 12\nZeroDivisionError: division by zero')
        sig2 = normalize_error_signature('File "/tmp/raone_sb_999/a.py", line 88\nZeroDivisionError: division by zero')
        self.assertEqual(sig1, sig2)

        raw = '```json\n{"thought":"ok","plan":["p1"],"action":"run_python"}\n```\n```python\nassert 1 + 1 == 2\n```'
        parsed = _parse_actor_output(raw)
        self.assertEqual(parsed.action, "run_python")
        self.assertEqual(parsed.code, "assert 1 + 1 == 2")
        self.assertEqual(json.loads(_extract_json_object('```json\n{"approved": true, "faults": [], "corrective_directive": ""}\n```'))["approved"], True)


if __name__ == "__main__":
    unittest.main()

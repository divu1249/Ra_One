import asyncio
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

import test_phase4_hydra_loop  # noqa: F401,E402

from hydra_router import HydraRouter, OfflineTaskQueue, RequestLevelError  # noqa: E402
from providers import (  # noqa: E402
    FreeLLMAPIAdapter,
    GeminiAdapter,
    OfflineQueueWorker,
    OpenAICompatAdapter,
    ProviderMetricsCollector,
)


class Stage3ProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "LOCAL_LLM_URL", "FREELLMAPI_ENABLED"):
            os.environ.pop(k, None)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_provider_adapters_normalize_outputs(self) -> None:
        async def _fake_gem(secret, cfg, messages, json_mode, *, max_tokens, timeout_s):
            return ("hello gem", 42, "gemini-2.5-flash", 9)

        async def _fake_oai(secret, cfg, messages, json_mode, *, max_tokens, timeout_s):
            return ("hello oai", 30, "deepseek-chat", 5)

        async def _fake_free(secret, cfg, messages, *, role, max_tokens, timeout_s, on_telemetry):
            return ("hello free", 25, "auto:coding", "groq/llama3", "1", 12)

        g = GeminiAdapter(_fake_gem)
        o = OpenAICompatAdapter(_fake_oai)
        f = FreeLLMAPIAdapter(_fake_free)

        r1 = asyncio.run(g.generate(secret="k", cfg=None, messages=[], json_mode=False, max_tokens=100, timeout_s=5.0))
        r2 = asyncio.run(o.generate(secret="k", cfg=None, messages=[], json_mode=False, max_tokens=100, timeout_s=5.0))
        r3 = asyncio.run(f.generate(secret="k", cfg=None, messages=[], json_mode=False, max_tokens=100, timeout_s=5.0, role="actor"))

        self.assertEqual((r1.content, r1.tokens, r1.remaining_requests), ("hello gem", 42, 9))
        self.assertEqual((r2.content, r2.tokens, r2.model), ("hello oai", 30, "deepseek-chat"))
        self.assertEqual((r3.content, r3.routed_via, r3.fallback_attempts), ("hello free", "groq/llama3", "1"))

    def test_hydra_metrics_summary_tracks_successes_failures_and_cost(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"
        with tempfile.TemporaryDirectory() as tdir:
            q = OfflineTaskQueue(db_path=os.path.join(tdir, "q.db"))
            router = HydraRouter(queue=q)

            async def _gem_429(*_args, **_kwargs):
                err = RuntimeError("HTTP 429 rate limited")
                setattr(err, "status_code", 429)
                raise err

            async def _groq_ok(*_args, **_kwargs):
                return ("ok response", 500, "llama-3.3-70b-versatile", 18)

            with patch.object(router, "_call_gemini", side_effect=_gem_429), patch.object(
                router, "_call_openai_compat", side_effect=_groq_ok
            ):
                comp = asyncio.run(router.complete([{"role": "user", "content": "hi"}], role="actor"))

            self.assertEqual(comp.provider, "groq")
            summary = router.get_metrics_summary()
            self.assertEqual(summary["active_provider"], "groq")
            self.assertEqual(summary["totals"]["requests"], 2)
            self.assertEqual(summary["totals"]["successes"], 1)
            self.assertEqual(summary["totals"]["failures"], 1)
            self.assertEqual(summary["totals"]["total_tokens"], 500)
            self.assertGreater(summary["totals"]["total_cost_usd"], 0.0)
            self.assertEqual(summary["providers"]["gemini"]["failure_breakdown"].get("rate_limit"), 1)
            self.assertEqual(summary["providers"]["groq"]["successes"], 1)

    def test_offline_queue_worker_flushes_and_dead_letters(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            q = OfflineTaskQueue(db_path=os.path.join(tdir, "worker_q.db"))
            id_ok = q.enqueue("task ok", "initial error")
            id_req_err = q.enqueue("task bad req", "initial error")
            id_retry = q.enqueue("task retry", "initial error")

            async def _runner(task_text: str):
                if task_text == "task ok":
                    return {"status": "verified", "outcome": "done"}
                if task_text == "task bad req":
                    raise RequestLevelError("bad payload 400")
                return {"status": "blocked", "critique": "temporary fault"}

            worker = OfflineQueueWorker(queue=q, runner_fn=_runner, max_attempts=3)
            res = asyncio.run(worker.process_once(limit=10))
            self.assertEqual(res["flushed"], 1)
            self.assertEqual(res["processed"], 3)

            pending = q.list_pending(limit=10)
            # Only id_retry remains pending; id_ok is flushed, id_req_err is dead_letter after 1 attempt
            self.assertEqual([p["id"] for p in pending], [id_retry])


if __name__ == "__main__":
    unittest.main()

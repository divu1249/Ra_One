import asyncio
import json
import os
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS_DIR = os.path.dirname(__file__)
CORE_DIR = os.path.abspath(os.path.join(TESTS_DIR, ".."))
for _p in (CORE_DIR, TESTS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import test_phase4_hydra_loop  # noqa: F401, E402
from agent_graph import build_agent_graph  # noqa: E402
from audit_log import AuditLogger  # noqa: E402
from checkpoint_store import CheckpointStore  # noqa: E402
from hydra_router import HydraRouter  # noqa: E402
from providers.adapters import ProviderAdapterResult  # noqa: E402
from learning_engine import LearningEngine  # noqa: E402
from memory_store import EpisodicMemoryStore  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from schemas import AcceptanceSpec  # noqa: E402
from security_pack import SecurityDefensivePack  # noqa: E402
from supervisor import Supervisor, SupervisorConfig, SupervisorIPCClient, SupervisorIPCServer  # noqa: E402
from tools_policy import PolicyContext  # noqa: E402


class _BudgetAdapter:
    def __init__(self, tokens: int = 1000) -> None:
        self.tokens = tokens

    async def generate(self, **kwargs):
        cfg = kwargs["cfg"]
        return ProviderAdapterResult(
            content='{"thought":"respond","action":"respond","response":"done","citations":[]}',
            tokens=self.tokens,
            model=cfg.model,
        )


class _PolicyScriptAdapter:
    def __init__(self) -> None:
        self.calls = 0

    async def generate(self, **kwargs):
        self.calls += 1
        role = kwargs.get("role", "actor")
        if role == "critic":
            return ProviderAdapterResult(
                content='{"approved": false, "faults": ["denied"], "corrective_directive": "stop"}',
                tokens=40,
                model="mock-critic",
            )
        return ProviderAdapterResult(
            content=(
                '{"thought":"attempt blocked fs_write outside policy",'
                '"action":"fs_write_workdir",'
                '"target_file":"../outside.py",'
                '"tool_args":{"target_file":"../outside.py","content":"x=1"}}'
            ),
            tokens=60,
            model="mock-actor",
        )


class V54IPCBudgetAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_i1_ipc_server_resists_slowloris_trickle_and_connection_flood(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            sock_path = os.path.join(tdir, "sup.sock")
            srv = SupervisorIPCServer(
                socket_path=sock_path,
                handler=lambda req: {"ok": True, "op": req.get("op"), "ts": time.time()},
                max_connections=4,
                read_timeout_seconds=0.25,
                max_request_bytes=2048,
            )
            srv.start()
            slow_sockets: list[socket.socket] = []
            try:
                # 1. Hold 3 slowloris connections open (< max_connections=4); client requests must not stall
                for _ in range(3):
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.connect(sock_path)
                    s.sendall(b'{"op":')
                    slow_sockets.append(s)

                client = SupervisorIPCClient(socket_path=sock_path, timeout_seconds=1.0)
                t0 = time.monotonic()
                resp = client.call({"op": "status"})
                elapsed = time.monotonic() - t0
                self.assertTrue(resp.get("ok"), resp)
                self.assertEqual(resp.get("op"), "status")
                self.assertLess(elapsed, 0.2, f"Legitimate IPC blocked behind slowloris: {elapsed:.3f}s")

                # 2. Trickle bytes faster than per-recv slice must still fail at monotonic read_timeout_seconds
                trickle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                trickle.settimeout(1.0)
                trickle.connect(sock_path)
                trickle_resp = b""
                started = time.monotonic()
                try:
                    trickle.sendall(b'{"op": "status"')
                    while (time.monotonic() - started) < 1.2:
                        time.sleep(0.05)
                        try:
                            trickle.sendall(b" ")
                        except OSError:
                            break
                        trickle.settimeout(0.02)
                        try:
                            chunk = trickle.recv(4096)
                            if chunk:
                                trickle_resp += chunk
                                break
                            break
                        except TimeoutError:
                            continue
                    if not trickle_resp:
                        trickle.settimeout(0.5)
                        try:
                            trickle_resp = trickle.recv(4096)
                        except OSError:
                            trickle_resp = b""
                finally:
                    trickle.close()
                total_trickle_s = time.monotonic() - started
                self.assertLess(total_trickle_s, 0.8)
                self.assertIn("timeout", trickle_resp.decode("utf-8", errors="replace").lower())

                # 3. Exceeding max_connections returns limit error immediately
                held: list[socket.socket] = []
                try:
                    for _ in range(4):
                        hs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        hs.connect(sock_path)
                        hs.sendall(b'{"op":')
                        held.append(hs)
                    time.sleep(0.02)
                    overflow = SupervisorIPCClient(socket_path=sock_path, timeout_seconds=0.5).call({"op": "status"})
                    self.assertFalse(overflow.get("ok"))
                    self.assertIn("connection limit", str(overflow.get("error", "")).lower())
                finally:
                    for hs in held:
                        hs.close()

                # Wait briefly for held sockets to finish draining before size test
                time.sleep(0.32)

                # 4. Oversized payload rejected before filling memory
                big_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    big_sock.settimeout(1.0)
                    big_sock.connect(sock_path)
                    big_sock.sendall(b'{"op":"status","pad":"' + (b"A" * 4096) + b'"}\n')
                    big_raw = big_sock.recv(4096).decode("utf-8", errors="replace")
                    self.assertIn("exceeds max size", big_raw.lower())
                finally:
                    big_sock.close()
            finally:
                for s in slow_sockets:
                    s.close()
                srv.stop()

    def test_i2_gateway_usage_crosschecks_heartbeat_and_enforces_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            state_dir = os.path.join(tdir, "sup")
            sock_path = os.path.join(state_dir, "sup.sock")
            secret = b"v54-budget-crosscheck-secret-key"
            cfg = SupervisorConfig(
                state_dir=state_dir,
                lease_seconds=10.0,
                max_budget_usd=0.05,
                supervisor_secret=secret,
            )
            sup = Supervisor(config=cfg)
            srv = SupervisorIPCServer(socket_path=sock_path, handler=sup.handle_ipc_request)
            srv.start()
            try:
                client = SupervisorIPCClient(socket_path=sock_path, timeout_seconds=2.0)
                os.environ["GEMINI_API_KEY"] = "fake-gemini-key-for-routing"
                router = HydraRouter()
                for prov in router.provider_configs:
                    prov.capabilities.cost_per_1k_tokens_usd = 0.03
                router.adapters["gemini"] = _BudgetAdapter(tokens=1000)

                run_id = "run_v54_budget_1"
                router.register_budget_scope(run_id, max_tokens=5000, max_usd=0.50)
                router.set_scope_usage_reporter(
                    run_id,
                    lambda rid, payload: client.report_gateway_usage(
                        run_id=rid,
                        cost_usd=float(payload.get("cost_usd", 0.0)),
                        tokens_used=int(payload.get("tokens_used", 0)),
                        provider=str(payload.get("provider", "")),
                        model=str(payload.get("model", "")),
                    ),
                )

                async def _two_hops() -> None:
                    await router.complete(
                        messages=[{"role": "user", "content": "hop1"}],
                        preferred_provider="gemini",
                        budget_scope_id=run_id,
                    )
                    await router.complete(
                        messages=[{"role": "user", "content": "hop2"}],
                        preferred_provider="gemini",
                        budget_scope_id=run_id,
                    )

                asyncio.run(_two_hops())
                gw_usage = router.get_scope_usage(run_id)
                self.assertAlmostEqual(float(gw_usage["cost_usd"]), 0.06, places=4)
                self.assertEqual(int(gw_usage["tokens_used"]), 2000)

                # Compromised worker sends falsified 0.0 cost and 0 tokens
                spoof_resp = client.send_heartbeat(
                    run_id=run_id,
                    seq=2,
                    step="actor_spoof",
                    cost_usd=0.0,
                    tokens_used=0,
                )
                self.assertTrue(spoof_resp.get("ok"), spoof_resp)
                self.assertFalse(spoof_resp.get("usage_verified"))
                self.assertGreaterEqual(float(spoof_resp.get("effective_cost_usd", 0.0)), 0.06)
                self.assertEqual(int(spoof_resp.get("effective_tokens_used", 0)), 2000)
                self.assertTrue(spoof_resp.get("killed"))
                self.assertIn("usd_budget_exceeded", str(spoof_resp.get("trigger", "")))

                hb_on_disk = json.loads(Path(cfg.heartbeat_path()).read_text(encoding="utf-8"))
                self.assertAlmostEqual(float(hb_on_disk["cost_usd"]), 0.06, places=4)
                self.assertEqual(int(hb_on_disk["tokens_used"]), 2000)
                self.assertFalse(bool(hb_on_disk.get("usage_verified", True)))

                entries = sup.audit_logger.read_entries()
                mismatch_entries = [e for e in entries if e.get("action") == "heartbeat_usage_mismatch"]
                self.assertTrue(mismatch_entries, f"Expected mismatch audit entry in {entries}")
                self.assertEqual(mismatch_entries[0]["outcome"], "tamper_detected")
                self.assertEqual(mismatch_entries[0]["event_type"], "security")
                self.assertTrue(sup.audit_logger.verify_chain()["ok"])
            finally:
                srv.stop()

    def test_i3_security_events_forwarded_to_supervisor_hmac_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            state_dir = os.path.join(tdir, "sup")
            sock_path = os.path.join(state_dir, "sup.sock")
            work_dir = os.path.join(tdir, "work")
            os.makedirs(work_dir, exist_ok=True)

            cfg = SupervisorConfig(
                state_dir=state_dir,
                lease_seconds=15.0,
                supervisor_secret=b"v54-security-audit-chain-secret!",
            )
            sup = Supervisor(config=cfg)
            srv = SupervisorIPCServer(socket_path=sock_path, handler=sup.handle_ipc_request)
            srv.start()
            try:
                os.environ["RA_ONE_SUPERVISOR_SOCKET"] = sock_path
                os.environ["GEMINI_API_KEY"] = "fake-gemini-key"
                agent_log_path = os.path.join(tdir, "agent_audit.jsonl")
                agent_auditor = AuditLogger(log_path=agent_log_path, require_anchor=True)

                # 1. Direct auth/mutation core security events through AuditLogger
                agent_auditor.append(
                    event_type="auth",
                    actor="api_auth",
                    action="/mutations",
                    details={"method": "GET"},
                    outcome="denied",
                )
                agent_auditor.append(
                    event_type="mutation",
                    actor="api_mutations",
                    action="apply:mut_123",
                    details={"reason": "ALLOW_LIVE_MUTATIONS=false"},
                    outcome="denied",
                )

                # 2. Standalone SecurityDefensivePack denial auto-forwards over supervisor IPC
                pack = SecurityDefensivePack()
                sec_res = pack.run_defensive_audit("/etc", workspace_root=work_dir)
                self.assertFalse(sec_res["ok"])

                # 3. Real agent_graph policy denial forwards "policy" event
                rtr = HydraRouter()
                rtr.adapters["gemini"] = _PolicyScriptAdapter()
                ckpt = CheckpointStore(db_path=os.path.join(tdir, "ckpt.db"))
                mut = MutationEngine(base_dir=work_dir)
                learn = LearningEngine(mutation_engine=mut)
                mem = EpisodicMemoryStore(
                    sqlite_path=os.path.join(tdir, "mem.db"),
                    chroma_dir=os.path.join(tdir, "chroma"),
                )

                async def _noop_emit(_ev: str, _msg: str) -> None:
                    return None

                compiled = build_agent_graph(
                    router=rtr,
                    memory=mem,
                    emit=_noop_emit,
                    mutation_engine=mut,
                    learning_engine=learn,
                    acceptance=AcceptanceSpec(mode="auto"),
                    policy_context=PolicyContext(workdir=work_dir, writable_workdir=True),
                    checkpoint_store=ckpt,
                    audit_logger=agent_auditor,
                    run_id="run_v54_audit_policy",
                )
                asyncio.run(
                    compiled.ainvoke(
                        {
                            "task": "Attempt write outside workdir",
                            "max_iterations": 1,
                            "run_id": "run_v54_audit_policy",
                        }
                    )
                )

                chain_entries = sup.audit_logger.read_entries()
                event_types = {e.get("event_type") for e in chain_entries}
                self.assertIn("auth", event_types)
                self.assertIn("mutation", event_types)
                self.assertIn("security_pack", event_types)
                self.assertIn("policy", event_types)
                self.assertTrue(all(e.get("hmac_sig") for e in chain_entries))
                self.assertTrue(sup.audit_logger.verify_chain()["ok"])
                self.assertTrue(agent_auditor.verify_chain(require_anchor=True)["ok"])
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()

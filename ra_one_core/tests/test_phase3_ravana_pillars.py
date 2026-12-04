import io
import json
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import wave
from unittest.mock import patch

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.abspath(os.path.join(TESTS_DIR, ".."))
REPO_ROOT = os.path.abspath(os.path.join(CORE_DIR, ".."))
for p in (CORE_DIR, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

# Ensure pure-stdlib pydantic/httpx/langgraph shims are installed before importing hydra_router.
import test_phase4_hydra_loop  # noqa: F401,E402

import cli  # noqa: E402
from audit_log import AuditLogger  # noqa: E402
from hydra_router import HydraRouter  # noqa: E402
from media import MediaEngine  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from operator_service import OperatorService  # noqa: E402
from profiles import (  # noqa: E402
    COMPUTE_PROFILES,
    HardwareInventory,
    get_active_profile,
    probe_hardware,
    recommend_profile,
)
from self_healing import SelfHealingEngine  # noqa: E402
from skills_registry import FilesOrganizerEngine, SkillsRegistry  # noqa: E402
from workspace_manager import WorkspaceManager  # noqa: E402


class TestPhase3RavanaPillars(unittest.TestCase):
    def test_pillar8_profiles_and_doctor(self) -> None:
        self.assertEqual(set(COMPUTE_PROFILES.keys()), {"lite", "standard", "performance", "offline", "headless"})
        hw_low = HardwareInventory(2, 1024, 512, 5.0, False, "none", False, [], [], False, True)
        self.assertEqual(recommend_profile(hw_low).name, "lite")
        hw_gpu = HardwareInventory(16, 32768, 24000, 100.0, True, "nvidia-gpu", True, ["llama3"], ["ollama"], False, True)
        self.assertEqual(recommend_profile(hw_gpu).name, "performance")
        self.assertEqual(recommend_profile(hw_gpu, force_offline=True).name, "offline")

        with patch.dict(os.environ, {"RA_ONE_COMPUTE_PROFILE": "headless"}, clear=False):
            self.assertEqual(get_active_profile(hw_low).name, "headless")

        hw_real = probe_hardware(workdir=REPO_ROOT, probe_local_ollama=False)
        self.assertGreaterEqual(hw_real.cpu_cores, 1)

        with tempfile.TemporaryDirectory() as tmp:
            doc = cli.run_doctor(
                db_path=os.path.join(tmp, "ckpt.db"),
                supervisor_dir=os.path.join(tmp, "sup"),
                workdir=tmp,
            )
            self.assertIn("hardware", doc)
            self.assertIn("recommended_profile", doc)
            self.assertIn("active_profile", doc)

    def test_pillar8_media_engine_multimodal_and_containment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
            try:
                outside.write("secret-outside")
                outside.close()
                eng = MediaEngine(workdir=tmp)
                with self.assertRaises(PermissionError):
                    eng.inspect_file(outside.name)
                with self.assertRaises(PermissionError):
                    eng.inspect_file("../outside.txt")
            finally:
                if os.path.exists(outside.name):
                    os.remove(outside.name)

            # CSV
            csv_path = os.path.join(tmp, "sample.csv")
            with open(csv_path, "w", encoding="utf-8") as fh:
                fh.write("city,lat,lon\nSF,37.7749,-122.4194\nLA,34.0522,-118.2437\n")
            res_csv = eng.inspect_file("sample.csv")
            self.assertTrue(res_csv["ok"])
            self.assertEqual(res_csv["kind"], "csv_table")
            self.assertEqual(res_csv["row_count"], 2)
            self.assertEqual(res_csv["columns"], ["city", "lat", "lon"])

            # GeoJSON + Haversine
            geo_path = os.path.join(tmp, "points.geojson")
            with open(geo_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "type": "FeatureCollection",
                        "features": [
                            {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-122.4194, 37.7749]}},
                            {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-118.2437, 34.0522]}},
                        ],
                    },
                    fh,
                )
            res_geo = eng.inspect_file("points.geojson")
            self.assertEqual(res_geo["kind"], "geojson")
            self.assertEqual(res_geo["feature_count"], 2)
            self.assertEqual(res_geo["bbox"], [-122.4194, 34.0522, -118.2437, 37.7749])
            dist = eng.haversine_km(37.7749, -122.4194, 34.0522, -118.2437)
            self.assertGreater(dist, 550.0)
            self.assertLess(dist, 570.0)

            # SQLite
            sql_path = os.path.join(tmp, "data.sqlite")
            conn = sqlite3.connect(sql_path)
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)")
            conn.execute("INSERT INTO items (label) VALUES ('alpha'), ('beta')")
            conn.commit()
            conn.close()
            res_sql = eng.inspect_file("data.sqlite")
            self.assertEqual(res_sql["kind"], "sqlite")
            self.assertEqual(res_sql["schema"]["items"]["rows"], 2)

            # WAV
            wav_path = os.path.join(tmp, "tone.wav")
            with wave.open(wav_path, "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(8000)
                wf.writeframes(b"\x00\x00" * 800)
            res_wav = eng.inspect_file("tone.wav")
            self.assertEqual(res_wav["kind"], "audio_wav")
            self.assertEqual(res_wav["frame_rate_hz"], 8000)
            self.assertAlmostEqual(res_wav["duration_seconds"], 0.1, places=3)

            # PNG IHDR
            png_path = os.path.join(tmp, "img.png")
            ihdr = struct.pack(">IIBBBBB", 320, 240, 8, 2, 0, 0, 0)
            with open(png_path, "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr)
            res_png = eng.inspect_file("img.png")
            self.assertEqual(res_png["kind"], "image")
            self.assertEqual(res_png["width"], 320)
            self.assertEqual(res_png["height"], 240)

            # PDF graceful fallback
            pdf_path = os.path.join(tmp, "doc.pdf")
            with open(pdf_path, "wb") as fh:
                fh.write(b"%PDF-1.7\n%EOF\n")
            res_pdf = eng.inspect_file("doc.pdf")
            self.assertEqual(res_pdf["kind"], "pdf")
            self.assertTrue(res_pdf["ok"])

    def test_pillar10_skills_registry_10_packs_and_cli(self) -> None:
        reg = SkillsRegistry()
        val = reg.validate_all(min_evals_per_pack=3)
        self.assertTrue(val["ok"], f"Validation issues: {val.get('issues')}")
        self.assertEqual(val["pack_count"], 10)

        ev = reg.evaluate_packs()
        self.assertTrue(ev["ok"])
        self.assertGreaterEqual(ev["total"], 30)
        self.assertEqual(ev["passed"], ev["total"])

        routed_gis = reg.route_task("Calculate haversine distance from GeoJSON coordinates")
        self.assertIsNotNone(routed_gis)
        self.assertEqual(routed_gis.name, "geography_gis")  # type: ignore[union-attr]

        routed_org = reg.route_task("Organize messy folder files by extension with undo")
        self.assertIsNotNone(routed_org)
        self.assertEqual(routed_org.name, "files_organizer")  # type: ignore[union-attr]

        proc = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "raone.py"), "skills", "list", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["pack_count"], 10)

    def test_pillar10_files_organizer_dry_run_confirm_and_undo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "inbox")
            os.makedirs(target, exist_ok=True)
            f_txt = os.path.join(target, "notes.txt")
            f_csv = os.path.join(target, "metrics.csv")
            with open(f_txt, "w", encoding="utf-8") as fh:
                fh.write("hello notes")
            with open(f_csv, "w", encoding="utf-8") as fh:
                fh.write("a,b\n1,2\n")

            wm = WorkspaceManager(
                config_path=os.path.join(tmp, "data", "workspaces.json"),
                journal_path=os.path.join(tmp, "data", "undo_journal.jsonl"),
                trash_dir=os.path.join(tmp, "data", "undo_snapshots"),
            )
            audit = AuditLogger(os.path.join(tmp, "data", "audit_log.jsonl"))
            org = FilesOrganizerEngine(workspace_manager=wm, audit_logger=audit)

            # Protected HUD directory is refused
            hud_plan = org.preview_plan(os.path.join(REPO_ROOT, "ra_one_terminal"))
            self.assertFalse(hud_plan["ok"])

            # Dry-run plan leaves files untouched
            plan = org.preview_plan(target)
            self.assertTrue(plan["ok"])
            self.assertTrue(plan["dry_run"])
            self.assertEqual(plan["planned_count"], 2)
            self.assertTrue(os.path.isfile(f_txt))

            # Unconfirmed apply blocks
            blocked_confirm = org.apply_plan(plan, confirmed=False)
            self.assertFalse(blocked_confirm["ok"])
            self.assertTrue(blocked_confirm.get("blocked"))

            # Unauthorized workspace blocks even if confirmed
            blocked_ws = org.apply_plan(plan, confirmed=True)
            self.assertFalse(blocked_ws["ok"])
            self.assertTrue(blocked_ws.get("blocked"))

            # Authorize workspace & apply
            wm.add_workspace(target, label="test_inbox")
            applied = org.apply_plan(plan, confirmed=True)
            self.assertTrue(applied["ok"])
            self.assertEqual(applied["moved_count"], 2)
            self.assertFalse(os.path.exists(f_txt))
            self.assertTrue(os.path.isfile(os.path.join(target, "documents", "notes.txt")))
            self.assertTrue(os.path.isfile(os.path.join(target, "data", "metrics.csv")))

            # Undo restores original paths
            undone = wm.undo(count=2)
            self.assertTrue(undone["ok"])
            self.assertTrue(os.path.isfile(f_txt))
            self.assertTrue(os.path.isfile(f_csv))
            self.assertTrue(audit.verify_chain()["ok"])

    def test_pillar10_operator_repl_and_unix_socket(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = OperatorService(
                workdir=tmp,
                db_path=os.path.join(tmp, "data", "ckpt.db"),
                supervisor_dir=os.path.join(tmp, "data", "sup"),
            )
            help_res = svc.handle_command("help")
            self.assertTrue(help_res["ok"])
            self.assertIn("skills list", help_res["commands"])

            skills_res = svc.handle_command("skills list")
            self.assertTrue(skills_res["ok"])
            self.assertEqual(skills_res["pack_count"], 10)

            out_buf = io.StringIO()
            rc = svc.run_repl(stdin=io.StringIO("doctor\nquit\n"), stdout=out_buf)
            self.assertEqual(rc, 0)
            lines = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertIn("active_profile", lines[0])
            self.assertTrue(lines[1]["quit"])

            sock_path = os.path.join(tmp, "op.sock")
            stop_ev = threading.Event()
            t = threading.Thread(target=svc.serve_unix_socket, args=(sock_path, stop_ev), daemon=True)
            t.start()
            for _ in range(40):
                if os.path.exists(sock_path):
                    break
                time.sleep(0.05)
            self.assertTrue(os.path.exists(sock_path))
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli_sock:
                    cli_sock.connect(sock_path)
                    cli_sock.sendall(b"skills route audit security headers\n")
                    raw = cli_sock.recv(65536).decode("utf-8")
                parsed = json.loads(raw)
                self.assertTrue(parsed["ok"])
                self.assertEqual(parsed["skill"], "security_defensive")
            finally:
                stop_ev.set()
                t.join(timeout=2.0)

    def test_pillar5_self_healing_tier_boundaries_and_cooldowns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mut = MutationEngine(base_dir=tmp)
            audit = AuditLogger(os.path.join(tmp, "data", "audit_log.jsonl"))
            router = HydraRouter()
            eng = SelfHealingEngine(router=router, mutation_engine=mut, audit_logger=audit)

            # Inject cooldown and inspect signal
            first_cfg = router.provider_configs[0].name
            router.states[first_cfg].cooldown_until = router._now_fn() + 120.0
            sig = eng.inspect_health()
            self.assertIn(first_cfg, sig.cooling_providers)

            # Force clear cooldowns logs remediation cleanly
            healed = eng.heal_transient_providers(force_clear_cooldowns=True)
            self.assertIn(first_cfg, healed["cleared_cooldowns"])

            # Tier C repair strictly blocked
            blocked = eng.propose_tier_repair("ra_one_core/sandbox.py", "print('hacked')")
            self.assertFalse(blocked["ok"])
            self.assertTrue(blocked["blocked"])
            self.assertEqual(blocked["tier"], "C")

            # Tier A repair stages cleanly
            with patch.dict(
                os.environ,
                {"RA_ONE_SANDBOX_BACKEND": "subprocess", "RA_ONE_ALLOW_INSECURE_SUBPROCESS": "true"},
                clear=False,
            ):
                staged = eng.propose_tier_repair(
                    "tools/learned/helper_ok.py",
                    "def add(a, b):\n    return a + b\n",
                    test_code="assert add(2, 3) == 5\n",
                )
            self.assertTrue(staged["ok"], staged)
            self.assertEqual(staged["tier"], "A")
            self.assertTrue(audit.verify_chain()["ok"])


if __name__ == "__main__":
    unittest.main()

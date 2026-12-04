import asyncio
import json
import os
import sys
import tempfile
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from adapters import (  # noqa: E402
    AdapterRegistry,
    GPIOAdapter,
    SafeHTTPAdapter,
    SerialUARTAdapter,
    WorkdirFilesystemAdapter,
)
from hardware_watchdog import ActuatorController, HardwareWatchdog, MockESP32Watchdog  # noqa: E402
from tools_policy import DeclaredToolExecutor, PolicyContext, PolicyEngine  # noqa: E402


class Stage6AdapterTests(unittest.TestCase):
    def test_adapter_registry_emergency_stop_and_hardware_bounds(self) -> None:
        secret = b"stage6-watchdog-secret-32-bytes!"
        mcu = MockESP32Watchdog(secret=secret, max_missed=3)
        wd = HardwareWatchdog(transport=mcu, secret=secret)
        ctrl = ActuatorController(watchdog=wd)

        gpio = GPIOAdapter(controller=ctrl, min_pin=0, max_pin=27)
        uart = SerialUARTAdapter(controller=ctrl, max_payload_bytes=32)

        # Out-of-bounds GPIO rejected
        self.assertFalse(gpio.write_pin(99, 1)["ok"])
        # Valid GPIO write succeeds
        ok_gpio = gpio.write_pin(17, 1)
        self.assertTrue(ok_gpio["ok"])
        self.assertEqual(gpio.read_pin(17)["value"], 1)

        # Empty serial port or oversized payload rejected
        self.assertFalse(uart.send("", "PING")["ok"])
        self.assertFalse(uart.send("/dev/ttyUSB0", "X" * 64)["ok"])
        # Valid serial send succeeds
        ok_uart = uart.send("/dev/ttyUSB0", "PING")
        self.assertTrue(ok_uart["ok"])

        reg = AdapterRegistry()
        reg.register(gpio)
        reg.register(uart)
        fs = WorkdirFilesystemAdapter()
        http = SafeHTTPAdapter()
        reg.register(fs)
        reg.register(http)

        stop_res = reg.emergency_stop_all()
        self.assertEqual(set(stop_res["stopped"]), {"gpio", "serial", "filesystem", "http"})
        self.assertTrue(ctrl.cutoff_active)
        self.assertFalse(wd.armed)
        self.assertFalse(mcu.relays_energized)
        self.assertEqual(ctrl.gpio_states[17], 0)

        # Subsequent writes fail closed after emergency stop
        self.assertFalse(gpio.write_pin(17, 1)["ok"])
        self.assertFalse(uart.send("/dev/ttyUSB0", "PING")["ok"])
        self.assertFalse(fs.write_text("notes.txt", "blocked")[0])
        ok_http, _, err_http = asyncio.run(http.get("https://example.com"))
        self.assertFalse(ok_http)
        self.assertIn("emergency stop", err_http.lower())

    def test_workdir_filesystem_adapter_containment_and_immutable_blocks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="raone_s6_fs_") as tdir:
            outside_dir = tempfile.mkdtemp(prefix="raone_s6_outside_")
            try:
                os.symlink(outside_dir, os.path.join(tdir, "escape_link"))
                fs = WorkdirFilesystemAdapter(workdir=tdir)

                # Traversal & immutable kernel/packages blocked
                for bad_path in (
                    "../secret.txt",
                    "/etc/passwd",
                    ".env",
                    "runtime/engine.py",
                    "adapters/base.py",
                    "escape_link/pwn.txt",
                    "server/app.ts",
                ):
                    w_ok, _, w_err = fs.write_text(bad_path, "nope")
                    self.assertFalse(w_ok, f"Expected write to '{bad_path}' to be blocked")
                    self.assertTrue(w_err)

                # Contained write & read succeed
                ok_w, _, _ = fs.write_text("workspace/output.txt", "hello-stage6")
                self.assertTrue(ok_w)
                ok_r, content, _ = fs.read_text("workspace/output.txt")
                self.assertTrue(ok_r)
                self.assertEqual(content, "hello-stage6")
            finally:
                os.rmdir(outside_dir)

    def test_safe_http_adapter_ssrf_and_domain_allowlist(self) -> None:
        http = SafeHTTPAdapter()
        for bad_url in (
            "http://127.0.0.1:8080/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost:3000/health",
        ):
            ok, _, err = asyncio.run(http.get(bad_url))
            self.assertFalse(ok, f"Expected SSRF block on {bad_url}")
            self.assertTrue(err)

        ok_dom, _, err_dom = asyncio.run(
            http.get("https://evil.example.org/data", allowed_domains=("docs.python.org",))
        )
        self.assertFalse(ok_dom)
        self.assertIn("allowlist", err_dom.lower())

    def test_declared_tool_executor_end_to_end_with_policy_engine(self) -> None:
        with tempfile.TemporaryDirectory(prefix="raone_s6_exec_") as tdir:
            policy = PolicyEngine()
            executor = DeclaredToolExecutor()

            ctx_fs = PolicyContext(workdir=tdir, allow_workdir_write=True)
            dec_w = policy.authorize("fs_write_workdir", {"target_file": "notes/log.txt", "content": "ok"}, ctx_fs)
            self.assertTrue(dec_w.allowed)
            ok_w, _, err_w = asyncio.run(
                executor.execute("fs_write_workdir", {"target_file": "notes/log.txt", "content": "stage6-data"}, ctx_fs)
            )
            self.assertTrue(ok_w, err_w)

            dec_r = policy.authorize("fs_read", {"target_file": "notes/log.txt"}, ctx_fs)
            self.assertTrue(dec_r.allowed)
            ok_r, out_r, err_r = asyncio.run(executor.execute("fs_read", {"target_file": "notes/log.txt"}, ctx_fs))
            self.assertTrue(ok_r, err_r)
            self.assertEqual(out_r, "stage6-data")

            # Hardware policy deny -> allow -> emergency_stop_all
            ctx_hw_denied = PolicyContext(workdir=tdir, allow_hardware=True, allowed_pins=(18,))
            self.assertFalse(policy.authorize("gpio_write", {"pin": 18, "value": 1}, ctx_hw_denied).allowed)

            ctx_hw_ok = PolicyContext(
                workdir=tdir,
                allow_hardware=True,
                allowed_pins=(18,),
                allowed_serial_ports=("/dev/ttyS0",),
            )
            ctx_hw_ok.confirm_call("gpio_write", {"pin": 18, "value": 1})
            ctx_hw_ok.confirm_call("serial_send", {"port": "/dev/ttyS0", "payload": "ARM"})
            self.assertTrue(policy.authorize("gpio_write", {"pin": 18, "value": 1}, ctx_hw_ok).allowed)
            ok_g, out_g, err_g = asyncio.run(executor.execute("gpio_write", {"pin": 18, "value": 1}, ctx_hw_ok))
            self.assertTrue(ok_g, err_g)
            self.assertEqual(json.loads(out_g)["value"], 1)

            self.assertTrue(policy.authorize("serial_send", {"port": "/dev/ttyS0", "payload": "ARM"}, ctx_hw_ok).allowed)
            ok_s, out_s, err_s = asyncio.run(
                executor.execute("serial_send", {"port": "/dev/ttyS0", "payload": "ARM"}, ctx_hw_ok)
            )
            self.assertTrue(ok_s, err_s)
            self.assertEqual(json.loads(out_s)["bytes_sent"], 3)

            executor.emergency_stop_all()
            ctx_hw_ok.confirm_call("gpio_write", {"pin": 18, "value": 1})
            ok_after_stop, _, _ = asyncio.run(executor.execute("gpio_write", {"pin": 18, "value": 1}, ctx_hw_ok))
            self.assertFalse(ok_after_stop)


if __name__ == "__main__":
    unittest.main()

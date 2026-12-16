import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def base_config() -> dict:
    return {
        "schema": "xbits.zeek.logwriter.config.v1",
        "probe_id": "probe-review-01",
        "iface": "eth0",
        "instance_id": "01",
        "capture_point_id": "cp-review-01",
        "socket_dir": "/run/xbits/sockets",
        "stream_map": {"weird": "weird", "xbits_http_raw": "raw", "*": "meta"},
        "queue": {"max_bytes": 16777216, "max_items": 8192},
        "status_socket_path": "/run/xbits/status/zeek-01.sock",
        "gateway_uid": 0,
    }


class ZeekPluginConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("g++") is None:
            raise unittest.SkipTest("g++ is required to build Config.cc test harness")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.tmp_path = Path(cls.tmp.name)
        cls.binary = cls.tmp_path / "config_loader_test"
        src = ROOT / "poc" / "zeek-plugin-xbits-logwriter" / "src" / "Config.cc"
        harness = ROOT / "poc" / "zeek-plugin-xbits-logwriter" / "tests" / "config_loader_test.cc"
        include = ROOT / "poc" / "zeek-plugin-xbits-logwriter" / "src"
        subprocess.run(
            ["g++", "-std=c++17", "-O2", f"-I{include}", str(harness), str(src), "-o", str(cls.binary)],
            check=True,
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_config(self, cfg: dict):
        path = self.tmp_path / "config.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        return subprocess.run([str(self.binary), str(path)], capture_output=True, text=True)

    def assert_rejected(self, cfg: dict, needle: str):
        result = self.run_config(cfg)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(needle, result.stderr)

    def test_valid_fixed_config_accepted(self):
        result = self.run_config(base_config())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK instance_id=01", result.stdout)

    def test_deployment_renderer_output_is_accepted_by_plugin_parser(self):
        renderer = (
            ROOT
            / "poc"
            / "capture-gateway"
            / "deploy"
            / "render-zeek-config.py"
        )
        rendered = self.tmp_path / "rendered-zeek-plugin.conf"
        generated = subprocess.run(
            [
                sys.executable,
                str(renderer),
                "--probe-id",
                "probe-review-01",
                "--iface",
                "eth0",
                "--instance-id",
                "01",
                "--capture-point-id",
                "cp-review-01",
                "--output",
                str(rendered),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, generated.returncode, generated.stderr)
        result = subprocess.run([str(self.binary), str(rendered)], capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("OK instance_id=01", result.stdout)

    def test_instance_id_prefix_rejected(self):
        cfg = base_config()
        cfg["instance_id"] = "zeek-01"
        cfg["status_socket_path"] = "/run/xbits/status/zeek-zeek-01.sock"
        self.assert_rejected(cfg, "engine prefix")

    def test_instance_id_charset_rejected(self):
        cfg = base_config()
        cfg["instance_id"] = "01/bad"
        cfg["status_socket_path"] = "/run/xbits/status/zeek-01/bad.sock"
        self.assert_rejected(cfg, "invalid character")

    def test_instance_id_traversal_rejected(self):
        cfg = base_config()
        cfg["instance_id"] = "a..b"
        cfg["status_socket_path"] = "/run/xbits/status/zeek-a..b.sock"
        self.assert_rejected(cfg, "..")

    def test_socket_dir_fixed_rejected(self):
        cfg = base_config()
        cfg["socket_dir"] = "/tmp/sockets"
        self.assert_rejected(cfg, "socket_dir must be exactly /run/xbits/sockets")

    def test_status_path_fixed_rejected(self):
        cfg = base_config()
        cfg["status_socket_path"] = "/run/xbits/status/zeek-99.sock"
        self.assert_rejected(cfg, "status_socket_path must be exactly")
        cfg["status_socket_path"] = "/tmp/status.sock"
        self.assert_rejected(cfg, "status_socket_path must be exactly")

    def test_stream_map_fixed_rejected(self):
        cfg = base_config()
        cfg["stream_map"] = {"weird": "weird", "*": "meta"}
        self.assert_rejected(cfg, "stream_map must be exactly")
        cfg = base_config()
        cfg["stream_map"] = {"weird": "meta", "xbits_http_raw": "raw", "*": "meta"}
        self.assert_rejected(cfg, "stream_map must be exactly")
        cfg = base_config()
        cfg["stream_map"] = {"weird": "weird", "xbits_http_raw": "raw", "*": "meta", "extra": "raw"}
        self.assert_rejected(cfg, "stream_map must be exactly")

    def test_gateway_uid_invalid_rejected(self):
        cfg = base_config()
        cfg["gateway_uid"] = -1
        self.assert_rejected(cfg, "gateway_uid")

    def test_queue_and_parser_negatives(self):
        cfg = base_config()
        cfg["queue"]["max_items"] = 0
        self.assert_rejected(cfg, "positive integer")
        raw_path = self.tmp_path / "raw.json"
        raw_path.write_text('{"schema":', encoding="utf-8")
        result = subprocess.run([str(self.binary), str(raw_path)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()

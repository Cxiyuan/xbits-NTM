"""Static contract for the nDPI exporter SIGTERM/live-capture fix (item 97).

The live capture loop used to sit in a blocking pcap_next_ex() on an idle link,
so SIGTERM only set a flag that was never observed until a packet arrived;
Docker then hit its 10 s grace period and killed the container with exit 137
and a leftover status socket. These tests pin the source-level invariants that
make the live read interruptible without changing the offline --pcap path.
"""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "poc" / "xbits-ndpi-exporter" / "xbits_ndpi_exporter.c"


def handler_body(text: str) -> str:
    start = text.index("static void xbits_signal_handler")
    end = text.index("\n}", start)
    return text[start:end]


def live_loop_body(text: str) -> str:
    start = text.index("g_signal_pcap = pcap;")
    end = text.index("g_signal_pcap = NULL;", start)
    return text[start:end]


class NdpiExporterSignalContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SOURCE.read_text(encoding="utf-8")

    def test_handler_sets_flag_and_breaks_blocking_read(self) -> None:
        body = handler_body(self.text)
        # Only async-signal-safe work: flag store + pcap_breakloop() on a global
        # handle snapshot. No malloc, no logging, no socket calls.
        self.assertIn("g_stop_requested = 1;", body)
        self.assertIn("pcap_t *handle = g_signal_pcap;", body)
        self.assertIn("if (handle != NULL)", body)
        self.assertIn("pcap_breakloop(handle);", body)
        for forbidden in ("printf", "fprintf", "malloc", "free(", "close(", "unlink("):
            self.assertNotIn(forbidden, body)

    def test_live_handle_published_and_cleared_before_close(self) -> None:
        published = self.text.index("g_signal_pcap = pcap;")
        cleared = self.text.index("g_signal_pcap = NULL;", published)
        closed = self.text.rindex("pcap_close(pcap);")
        self.assertLess(published, cleared)
        self.assertLess(cleared, closed)

    def test_live_loop_honours_break_and_stop_flag(self) -> None:
        loop = live_loop_body(self.text)
        self.assertIn("PCAP_ERROR_BREAK", loop)
        self.assertEqual(1, loop.count("while (!g_stop_requested)"))
        self.assertIn("if (g_stop_requested)", loop)

    def test_offline_pcap_path_is_unchanged(self) -> None:
        offline = self.text.rindex("if (cfg->have_pcap) {")
        live = self.text.index("g_signal_pcap = pcap;")
        branch = self.text[offline:live]
        self.assertIn("pcap_next_ex(pcap, &header, &packet)", branch)
        self.assertNotIn("g_signal_pcap", branch)
        self.assertNotIn("pcap_breakloop(", branch)

    def test_graceful_cleanup_order_preserved(self) -> None:
        # Normal exit path order: close pcap, flush flows, bounded drain, close
        # data socket, close/unlink status socket, remove receipt, exit module.
        ordered = (
            "pcap_close(pcap);",
            "xbits_emit_and_clear_flows(&exporter);",
            "xbits_close_data_socket(&exporter);",
            "unlink(cfg->status_socket_path);",
            "xbits_remove_normalization_receipt(cfg)",
            "ndpi_exit_detection_module(exporter.ndpi_str);",
        )
        # The last pcap_close is the normal shutdown path.
        tail = self.text[self.text.rindex("pcap_close(pcap);"):]
        positions = [tail.index(token) for token in ordered]
        self.assertEqual(sorted(positions), positions, positions)
        drain = tail.index("for (int attempt = 0; attempt < 200 && exporter.queue_head != NULL; attempt++)")
        self.assertLess(positions[1], drain)
        self.assertLess(drain, positions[2])

    def test_no_flows_csv_regression(self) -> None:
        # Zero-log policy: the exporter never gains a flows.csv/file output path.
        self.assertNotIn("flows.csv", self.text)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for capture engine, error mapping, CLI entrypoint, and GUI state."""

from __future__ import annotations

import errno
import io
import tkinter as tk
import unittest
from contextlib import redirect_stdout
from unittest import mock

import sniffer_gui
from packet_sniffer.capture import (
    ALL_INTERFACES_LABEL,
    CapturePermissionError,
    InterfaceError,
    PacketSnifferEngine,
    UnsupportedPlatformError,
    open_raw_socket,
    parse_interface_selection,
)
from packet_sniffer.filters import PacketFilter
from packet_sniffer.gui import PacketSnifferApp
from packet_sniffer.models import ParsedPacket
from tests.test_parser import (
    build_ethernet_frame,
    build_ipv4_packet,
    build_tcp_segment,
    build_udp_datagram,
)


class FakeRawSocket:
    """In-memory stand-in for a Linux AF_PACKET raw socket."""

    def __init__(self, frames: list[bytes | Exception]) -> None:
        self._frames = list(frames)
        self.timeout: float | None = None
        self.bound_to: tuple[str, int] | None = None
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def bind(self, address: tuple[str, int]) -> None:
        self.bound_to = address

    def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
        if not self._frames:
            raise TimeoutError("no more frames")
        item = self._frames.pop(0)
        if isinstance(item, Exception):
            raise item
        return item, ("eth0", 0)

    def close(self) -> None:
        self.closed = True


class TestCaptureEngine(unittest.TestCase):
    SRC_MAC = bytes.fromhex("aabbccddeeff")
    DST_MAC = bytes.fromhex("112233445566")

    def _sample_tcp_frame(self) -> bytes:
        return build_ethernet_frame(
            self.DST_MAC,
            self.SRC_MAC,
            0x0800,
            build_ipv4_packet("192.168.1.5", "192.168.1.1", 6, build_tcp_segment(50000, 22)),
        )

    def _sample_udp_frame(self) -> bytes:
        return build_ethernet_frame(
            self.DST_MAC,
            self.SRC_MAC,
            0x0800,
            build_ipv4_packet("192.168.1.5", "8.8.8.8", 17, build_udp_datagram(51000, 53, b"\x00\x01")),
        )

    def test_parse_interface_selection(self) -> None:
        self.assertEqual(parse_interface_selection("wlan0 (up)"), "wlan0")
        self.assertEqual(parse_interface_selection("eth0"), "eth0")
        self.assertIsNone(parse_interface_selection(ALL_INTERFACES_LABEL))
        self.assertIsNone(parse_interface_selection("ALL"))
        self.assertIsNone(parse_interface_selection("  "))

    def test_engine_captures_filters_and_closes_socket(self) -> None:
        fake_sock = FakeRawSocket(
            [
                TimeoutError(),
                b"\x00\x01\x02",  # truncated L2 frame -> counted as parse error without crash
                self._sample_udp_frame(),
                self._sample_tcp_frame(),
            ]
        )
        captured: list[ParsedPacket] = []

        engine = PacketSnifferEngine(
            interface="eth0",
            packet_filter=PacketFilter.from_strings(protocol="TCP"),
            on_packet=captured.append,
            socket_factory=lambda: fake_sock,
            poll_timeout=0.01,
            max_packets=1,
            apply_filter_in_engine=True,
        )
        engine.run_blocking()

        self.assertTrue(fake_sock.closed)
        self.assertEqual(fake_sock.bound_to, ("eth0", 0))
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].protocol_label, "TCP")
        self.assertEqual(captured[0].number, 1)

        stats = engine.get_stats()
        self.assertEqual(stats.total_received, 3)
        self.assertEqual(stats.total_matched, 1)
        self.assertEqual(stats.parse_errors, 1)

    def test_engine_start_and_graceful_stop(self) -> None:
        fake_sock = FakeRawSocket([self._sample_tcp_frame()])
        captured: list[ParsedPacket] = []
        stopped = []

        engine = PacketSnifferEngine(
            interface=None,
            on_packet=captured.append,
            on_stopped=lambda: stopped.append(True),
            socket_factory=lambda: fake_sock,
            poll_timeout=0.02,
        )
        engine.start()
        self.assertTrue(engine.is_running)
        engine.stop(wait=True, timeout=2.0)

        self.assertFalse(engine.is_running)
        self.assertTrue(fake_sock.closed)
        self.assertEqual(len(stopped), 1)

    def test_permission_and_interface_errors(self) -> None:
        def deny_socket() -> FakeRawSocket:
            raise PermissionError("operation not permitted")

        with self.assertRaises(CapturePermissionError):
            open_raw_socket(interface="eth0", socket_factory=deny_socket)

        class FailingBindSocket(FakeRawSocket):
            def bind(self, _addr: tuple[str, int]) -> None:
                raise OSError(errno.ENODEV, "No such device")

        failing_sock = FailingBindSocket([])
        with self.assertRaises(InterfaceError):
            open_raw_socket(interface="missing0", socket_factory=lambda: failing_sock)
        self.assertTrue(failing_sock.closed)

    def test_unsupported_platform_error_when_af_packet_missing(self) -> None:
        with mock.patch("packet_sniffer.capture.is_af_packet_supported", return_value=False):
            with self.assertRaises(UnsupportedPlatformError):
                open_raw_socket(interface="eth0")

    def test_cli_list_interfaces(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = sniffer_gui.main(["--list-interfaces"])
        self.assertEqual(code, 0)
        self.assertTrue(len(buf.getvalue().strip()) > 0)

    def test_cli_invalid_filter_returns_exit_code_2(self) -> None:
        code = sniffer_gui.main(["--cli", "--ip", "not-an-ip"])
        self.assertEqual(code, 2)

    def test_cli_capture_with_mocked_socket(self) -> None:
        fake_sock = FakeRawSocket([self._sample_udp_frame(), self._sample_tcp_frame()])
        buf = io.StringIO()
        with mock.patch("packet_sniffer.capture.is_af_packet_supported", return_value=True), mock.patch(
            "packet_sniffer.capture.socket.socket", return_value=fake_sock
        ), mock.patch("packet_sniffer.capture.socket.AF_PACKET", 17, create=True), mock.patch(
            "packet_sniffer.capture.socket.SOCK_RAW", 3, create=True
        ):
            with redirect_stdout(buf):
                code = sniffer_gui.main(["--cli", "-i", "eth0", "-p", "TCP", "-c", "1"])

        self.assertEqual(code, 0)
        output = buf.getvalue()
        self.assertIn("Capturing on eth0", output)
        self.assertIn("192.168.1.5:50000", output)
        self.assertIn("Matched filter: 1", output)
        self.assertTrue(fake_sock.closed)

    def test_gui_processes_packets_filters_and_closes_cleanly(self) -> None:
        try:
            root = tk.Tk()
            root.withdraw()
        except tk.TclError as exc:
            self.skipTest(f"Tkinter display unavailable in this environment: {exc}")

        app = PacketSnifferApp(root)
        try:
            from packet_sniffer.parser import parse_packet

            tcp_pkt = parse_packet(self._sample_tcp_frame(), interface="eth0", packet_number=1)
            udp_pkt = parse_packet(self._sample_udp_frame(), interface="eth0", packet_number=2)

            app._enqueue_packet(tcp_pkt)
            app._enqueue_packet(udp_pkt)
            app._process_events()

            self.assertEqual(len(app.tree.get_children()), 2)

            # Select first row and verify OSI inspector text
            first_item = app.tree.get_children()[0]
            app.tree.selection_set(first_item)
            app._on_packet_selected(None)
            detail_content = app.detail_text.get("1.0", tk.END)
            self.assertIn("Layer 2: Ethernet II", detail_content)
            self.assertIn("Layer 4: TCP", detail_content)

            # Filter down to UDP
            app.protocol_var.set("UDP")
            app._apply_filters()
            self.assertEqual(len(app.tree.get_children()), 1)

            # Reset filter restores both
            app._reset_filters()
            self.assertEqual(len(app.tree.get_children()), 2)

            # Clear empties table and inspector
            app._clear_packets()
            self.assertEqual(len(app.tree.get_children()), 0)
        finally:
            app._on_close()


if __name__ == "__main__":
    unittest.main()

"""Raw socket packet capture engine and network interface discovery."""

from __future__ import annotations

import errno
import logging
import socket
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from packet_sniffer.filters import PacketFilter
from packet_sniffer.models import ParsedPacket
from packet_sniffer.parser import PacketParseError, parse_packet

logger = logging.getLogger(__name__)

ETH_P_ALL = 0x0003
ALL_INTERFACES_LABEL = "All Interfaces"
_SYS_NET_PATH = Path("/sys/class/net")


class CaptureError(Exception):
    """Base exception for packet capture failures."""


class UnsupportedPlatformError(CaptureError):
    """Raised when Linux AF_PACKET raw sockets are unavailable on this OS."""


class CapturePermissionError(CaptureError):
    """Raised when the process lacks root or CAP_NET_RAW privileges."""


class InterfaceError(CaptureError):
    """Raised when the requested network interface is invalid or cannot be bound."""


@dataclass(frozen=True)
class InterfaceInfo:
    """Metadata describing a host network interface."""

    name: str
    index: int
    mac_address: Optional[str] = None
    state: Optional[str] = None

    @property
    def display_label(self) -> str:
        """Format a user-friendly label for GUI selection lists."""
        if self.state:
            return f"{self.name} ({self.state})"
        return self.name


@dataclass(frozen=True)
class CaptureStats:
    """Thread-safe snapshot of packet capture counters."""

    total_received: int = 0
    total_matched: int = 0
    parse_errors: int = 0
    protocol_counts: Dict[str, int] = field(default_factory=dict)


def is_af_packet_supported() -> bool:
    """Return True if the host Python runtime provides Linux ``socket.AF_PACKET``."""
    return hasattr(socket, "AF_PACKET")


def _read_sysfs_text(path: Path) -> Optional[str]:
    """Read a single-line Linux sysfs attribute safely."""
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return None


def list_network_interfaces() -> List[InterfaceInfo]:
    """Enumerate available host network interfaces using standard-library APIs."""
    interfaces: List[InterfaceInfo] = []

    if hasattr(socket, "if_nameindex"):
        try:
            raw_entries = socket.if_nameindex()
        except OSError as exc:
            logger.warning("Failed to enumerate interfaces via socket.if_nameindex: %s", exc)
            raw_entries = []

        for idx, name in raw_entries:
            mac = _read_sysfs_text(_SYS_NET_PATH / name / "address")
            state = _read_sysfs_text(_SYS_NET_PATH / name / "operstate")
            interfaces.append(
                InterfaceInfo(name=name, index=idx, mac_address=mac, state=state)
            )
    elif _SYS_NET_PATH.is_dir():
        for idx, entry in enumerate(sorted(_SYS_NET_PATH.iterdir()), start=1):
            name = entry.name
            mac = _read_sysfs_text(entry / "address")
            state = _read_sysfs_text(entry / "operstate")
            interfaces.append(
                InterfaceInfo(name=name, index=idx, mac_address=mac, state=state)
            )

    def _sort_key(info: InterfaceInfo) -> tuple:
        is_loopback = info.name == "lo" or info.name.startswith("loopback")
        is_up = info.state == "up"
        return (is_loopback, not is_up, info.name.lower())

    interfaces.sort(key=_sort_key)
    return interfaces


def parse_interface_selection(selection: str) -> Optional[str]:
    """Extract an interface name from a GUI/CLI selection, or None for all interfaces."""
    cleaned = (selection or "").strip()
    if not cleaned or cleaned.upper() == "ALL" or cleaned == ALL_INTERFACES_LABEL:
        return None
    # Strip trailing status label such as "wlan0 (up)" -> "wlan0"
    if " (" in cleaned and cleaned.endswith(")"):
        return cleaned.split(" (", 1)[0].strip()
    return cleaned


def open_raw_socket(
    interface: Optional[str] = None,
    poll_timeout: float = 0.3,
    socket_factory: Optional[Callable[[], Any]] = None,
) -> Any:
    """Open and optionally bind a Linux AF_PACKET raw socket with clear error mapping."""
    if socket_factory is None and not is_af_packet_supported():
        raise UnsupportedPlatformError(
            "Live Layer 2 packet capture uses Linux AF_PACKET raw sockets, which are "
            "not supported on this operating system. Run on Linux (e.g., Ubuntu, Kali, "
            "Parrot OS, or a Linux VM) with root privileges or CAP_NET_RAW."
        )

    sock: Any = None
    try:
        if socket_factory is not None:
            sock = socket_factory()
        else:
            sock = socket.socket(
                socket.AF_PACKET,
                socket.SOCK_RAW,
                socket.ntohs(ETH_P_ALL),
            )
    except PermissionError as exc:
        raise CapturePermissionError(
            "Permission denied opening raw socket. Run with 'sudo python3 sniffer_gui.py' "
            "or grant CAP_NET_RAW capability to your Python binary."
        ) from exc
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EACCES):
            raise CapturePermissionError(
                "Permission denied opening raw socket. Run with 'sudo python3 sniffer_gui.py' "
                "or grant CAP_NET_RAW capability to your Python binary."
            ) from exc
        raise CaptureError(f"Failed to create raw packet socket: {exc}") from exc

    try:
        sock.settimeout(poll_timeout)
        if interface:
            sock.bind((interface, 0))
    except PermissionError as exc:
        _safe_close(sock)
        raise CapturePermissionError(
            f"Permission denied binding to interface '{interface}'. "
            "Run with sudo or grant CAP_NET_RAW."
        ) from exc
    except OSError as exc:
        _safe_close(sock)
        if exc.errno in (errno.EPERM, errno.EACCES):
            raise CapturePermissionError(
                f"Permission denied binding to interface '{interface}'. "
                "Run with sudo or grant CAP_NET_RAW."
            ) from exc
        available = ", ".join(info.name for info in list_network_interfaces())
        hint = f" Available interfaces: {available}" if available else ""
        raise InterfaceError(
            f"Could not bind raw socket to network interface '{interface}': {exc}.{hint}"
        ) from exc

    return sock


def _safe_close(sock: Any) -> None:
    """Close a socket quietly without masking prior exceptions."""
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


class PacketSnifferEngine:
    """Thread-safe raw packet capture engine supporting live filtering and graceful stop."""

    def __init__(
        self,
        interface: Optional[str] = None,
        packet_filter: Optional[PacketFilter] = None,
        on_packet: Optional[Callable[[ParsedPacket], None]] = None,
        on_error: Optional[Callable[[Exception], None]] = None,
        on_stopped: Optional[Callable[[], None]] = None,
        socket_factory: Optional[Callable[[], Any]] = None,
        poll_timeout: float = 0.3,
        max_packets: Optional[int] = None,
        apply_filter_in_engine: bool = True,
    ) -> None:
        self.interface = interface or None
        self._filter = packet_filter or PacketFilter()
        self._on_packet = on_packet
        self._on_error = on_error
        self._on_stopped = on_stopped
        self._socket_factory = socket_factory
        self._poll_timeout = poll_timeout
        self._max_packets = max_packets
        self._apply_filter_in_engine = apply_filter_in_engine

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._done_event = threading.Event()
        self._done_event.set()
        self._thread: Optional[threading.Thread] = None
        self._running = False

        self._total_received = 0
        self._total_matched = 0
        self._parse_errors = 0
        self._protocol_counts: Dict[str, int] = {}

    @property
    def is_running(self) -> bool:
        """Return True while the capture loop is active."""
        with self._lock:
            return self._running

    def update_filter(self, packet_filter: PacketFilter) -> None:
        """Update the active filter safely while capture is running."""
        with self._lock:
            self._filter = packet_filter

    def reset_stats(self) -> None:
        """Reset capture counters safely."""
        with self._lock:
            self._reset_counters_locked()

    def get_stats(self) -> CaptureStats:
        """Return an immutable snapshot of current capture counters."""
        with self._lock:
            return CaptureStats(
                total_received=self._total_received,
                total_matched=self._total_matched,
                parse_errors=self._parse_errors,
                protocol_counts=dict(self._protocol_counts),
            )

    def start(self) -> None:
        """Open the raw socket and start background packet capture."""
        with self._lock:
            if self._running:
                return
            self._reset_counters_locked()
            self._stop_event.clear()

        # Open and bind the socket on the caller thread so permission/interface errors
        # raise immediately and deterministically.
        sock = open_raw_socket(
            interface=self.interface,
            poll_timeout=self._poll_timeout,
            socket_factory=self._socket_factory,
        )

        with self._lock:
            self._running = True
            self._done_event.clear()
            self._thread = threading.Thread(
                target=self._capture_loop,
                args=(sock,),
                name="PacketCaptureThread",
                daemon=True,
            )
            self._thread.start()

        logger.info(
            "Started packet capture on interface=%s",
            self.interface or ALL_INTERFACES_LABEL,
        )

    def run_blocking(self) -> None:
        """Open the raw socket and capture packets synchronously in the current thread."""
        with self._lock:
            if self._running:
                return
            self._reset_counters_locked()
            self._stop_event.clear()
            self._done_event.clear()
            self._running = True

        try:
            sock = open_raw_socket(
                interface=self.interface,
                poll_timeout=self._poll_timeout,
                socket_factory=self._socket_factory,
            )
        except Exception:
            with self._lock:
                self._running = False
                self._done_event.set()
            raise

        logger.info(
            "Running blocking packet capture on interface=%s",
            self.interface or ALL_INTERFACES_LABEL,
        )
        self._capture_loop(sock)

    def wait(self, timeout: Optional[float] = None) -> bool:
        """Wait until capture completes, returning True if stopped before timeout."""
        return self._done_event.wait(timeout=timeout)

    def stop(self, wait: bool = True, timeout: float = 2.0) -> None:
        """Signal the capture loop to stop cleanly and optionally wait for thread exit."""
        self._stop_event.set()
        thread: Optional[threading.Thread]
        with self._lock:
            thread = self._thread

        if wait and thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
            if thread.is_alive():
                logger.warning("Capture thread did not exit within %.1fs timeout", timeout)

    def _reset_counters_locked(self) -> None:
        self._total_received = 0
        self._total_matched = 0
        self._parse_errors = 0
        self._protocol_counts = {}

    def _capture_loop(self, sock: Any) -> None:
        try:
            while not self._stop_event.is_set():
                try:
                    raw_data, addr = sock.recvfrom(65535)
                except (TimeoutError, socket.timeout):
                    continue
                except InterruptedError:
                    continue
                except OSError as exc:
                    if self._stop_event.is_set():
                        break
                    logger.error("Socket error during packet capture: %s", exc)
                    self._emit_error(CaptureError(f"Capture stopped due to socket error: {exc}"))
                    break

                if not raw_data:
                    continue

                pkt_interface = self._resolve_packet_interface(addr)

                try:
                    parsed = parse_packet(raw_data, interface=pkt_interface)
                except PacketParseError as exc:
                    logger.warning("Failed to parse captured Ethernet frame: %s", exc)
                    with self._lock:
                        self._total_received += 1
                        self._parse_errors += 1
                    continue

                emit_packet: Optional[ParsedPacket] = None
                should_stop = False

                with self._lock:
                    self._total_received += 1
                    if parsed.parse_error:
                        self._parse_errors += 1

                    proto_key = parsed.protocol_label or "OTHER"
                    self._protocol_counts[proto_key] = (
                        self._protocol_counts.get(proto_key, 0) + 1
                    )

                    active_filter = self._filter
                    if self._apply_filter_in_engine:
                        if active_filter.matches(parsed):
                            self._total_matched += 1
                            emit_packet = parsed.with_number(self._total_matched)
                    else:
                        self._total_matched += 1
                        emit_packet = parsed.with_number(self._total_received)

                    if (
                        self._max_packets is not None
                        and self._total_matched >= self._max_packets
                    ):
                        should_stop = True

                if emit_packet is not None and self._on_packet is not None:
                    try:
                        self._on_packet(emit_packet)
                    except Exception as exc:  # pragma: no cover - defensive callback guard
                        logger.exception("Packet callback raised an unexpected error: %s", exc)

                if should_stop:
                    self._stop_event.set()
                    break
        finally:
            _safe_close(sock)
            with self._lock:
                self._running = False
            self._done_event.set()
            logger.info("Packet capture stopped")
            if self._on_stopped is not None:
                try:
                    self._on_stopped()
                except Exception as exc:  # pragma: no cover - defensive callback guard
                    logger.exception("Stop callback raised an unexpected error: %s", exc)

    def _resolve_packet_interface(self, addr: Any) -> str:
        if self.interface:
            return self.interface
        if isinstance(addr, tuple) and len(addr) > 0 and isinstance(addr[0], str) and addr[0]:
            return addr[0]
        return "unknown"

    def _emit_error(self, exc: Exception) -> None:
        if self._on_error is not None:
            try:
                self._on_error(exc)
            except Exception as cb_exc:  # pragma: no cover - defensive callback guard
                logger.exception("Error callback failed: %s", cb_exc)

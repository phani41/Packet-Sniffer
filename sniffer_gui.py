#!/usr/bin/env python3
"""Entry point for the Packet Sniffer GUI and optional headless CLI mode.

Security notice: Only capture traffic on networks you own or have explicit
authorization to monitor.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from typing import List, Optional

from packet_sniffer.capture import (
    ALL_INTERFACES_LABEL,
    CaptureError,
    PacketSnifferEngine,
    list_network_interfaces,
    parse_interface_selection,
)
from packet_sniffer.filters import SUPPORTED_PROTOCOLS, PacketFilter, validate_protocol_filter
from packet_sniffer.models import ParsedPacket


def _parse_protocol_arg(value: str) -> str:
    try:
        return validate_protocol_filter(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="sniffer_gui.py",
        description=(
            "Linux Raw Socket Packet Sniffer (Ethernet II, ARP, IPv4, TCP, UDP, ICMP). "
            "Authorized network monitoring only."
        ),
    )
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help="Network interface to bind (e.g., wlan0, eth0, lo, or ALL).",
    )
    parser.add_argument(
        "-p",
        "--protocol",
        default="ALL",
        choices=SUPPORTED_PROTOCOLS,
        type=_parse_protocol_arg,
        help="Filter packets by protocol (default: ALL).",
    )
    parser.add_argument(
        "--ip",
        default="",
        help="Filter by IPv4 address or CIDR subnet (e.g., 192.168.1.10 or 10.0.0.0/24).",
    )
    parser.add_argument(
        "--port",
        default=None,
        type=int,
        help="Filter TCP/UDP packets by source or destination port (1-65535).",
    )
    parser.add_argument(
        "-c",
        "--count",
        default=None,
        type=int,
        help="Stop CLI capture after N matching packets.",
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Run in headless terminal mode instead of launching the Tkinter GUI.",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List detected network interfaces and exit.",
    )
    parser.add_argument(
        "--log-level",
        default="WARNING",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        type=str.upper,
        help="Configure logging verbosity (default: WARNING).",
    )
    return parser


def _print_interfaces() -> int:
    interfaces = list_network_interfaces()
    if not interfaces:
        print("No network interfaces detected.")
        return 0

    print("Detected network interfaces:")
    for info in interfaces:
        details = []
        if info.state:
            details.append(f"state={info.state}")
        if info.mac_address:
            details.append(f"mac={info.mac_address}")
        suffix = f" ({', '.join(details)})" if details else ""
        print(f"  - {info.name}{suffix}")
    return 0


def _print_cli_packet(packet: ParsedPacket) -> None:
    print(
        f"[{packet.number:>5}] {packet.formatted_time} "
        f"{packet.interface:<8} {packet.protocol_label:<5} "
        f"{packet.src_endpoint:<21} -> {packet.dst_endpoint:<21} "
        f"Len={packet.frame_length:<4} | {packet.summary}"
    )


def _run_cli(
    interface: Optional[str],
    packet_filter: PacketFilter,
    count: Optional[int],
) -> int:
    if count is not None and count <= 0:
        print("Error: --count must be a positive integer.", file=sys.stderr)
        return 2

    target_iface = parse_interface_selection(interface or "")
    print(
        "Authorized Use Only: Capture traffic only on networks you own or have "
        "explicit permission to monitor.",
        flush=True,
    )

    errors: List[Exception] = []
    engine = PacketSnifferEngine(
        interface=target_iface,
        packet_filter=packet_filter,
        on_packet=_print_cli_packet,
        on_error=errors.append,
        max_packets=count,
        apply_filter_in_engine=True,
    )

    previous_sigint = signal.getsignal(signal.SIGINT)

    def _handle_sigint(_signum: int, _frame: object) -> None:
        engine.stop(wait=False)

    try:
        engine.start()
    except CaptureError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        f"[+] Capturing on {target_iface or ALL_INTERFACES_LABEL} "
        f"(Filter: {packet_filter.describe()}). Press Ctrl+C to stop.",
        flush=True,
    )

    signal.signal(signal.SIGINT, _handle_sigint)
    try:
        while not engine.wait(timeout=0.2):
            pass
    except KeyboardInterrupt:
        engine.stop(wait=True)
    finally:
        engine.stop(wait=True)
        signal.signal(signal.SIGINT, previous_sigint)

    stats = engine.get_stats()
    print(
        f"\n[+] Capture complete. Total received: {stats.total_received}, "
        f"Matched filter: {stats.total_matched}, Parse errors: {stats.parse_errors}"
    )
    if errors:
        print(f"Capture ended with error: {errors[-1]}", file=sys.stderr)
        return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Parse arguments and run either CLI or GUI mode."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.list_interfaces:
        return _print_interfaces()

    try:
        packet_filter = PacketFilter.from_strings(
            protocol=args.protocol,
            ip_text=args.ip,
            port_text=args.port,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.cli:
        return _run_cli(
            interface=args.interface,
            packet_filter=packet_filter,
            count=args.count,
        )

    from packet_sniffer.gui import launch_gui

    selected_iface = parse_interface_selection(args.interface or "")
    return launch_gui(interface=selected_iface, packet_filter=packet_filter)


if __name__ == "__main__":
    raise SystemExit(main())

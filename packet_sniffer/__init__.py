"""Packet Sniffer package for Layer 2-4 network frame capture and analysis."""

from __future__ import annotations

from packet_sniffer.capture import (
    CaptureError,
    CapturePermissionError,
    CaptureStats,
    InterfaceError,
    InterfaceInfo,
    PacketSnifferEngine,
    UnsupportedPlatformError,
    list_network_interfaces,
)
from packet_sniffer.filters import (
    SUPPORTED_PROTOCOLS,
    PacketFilter,
    validate_ip_filter,
    validate_port_filter,
    validate_protocol_filter,
)
from packet_sniffer.models import (
    ArpPacket,
    EthernetFrame,
    IcmpPacket,
    IPv4Packet,
    ParsedPacket,
    TcpSegment,
    UdpDatagram,
)
from packet_sniffer.parser import (
    PacketParseError,
    format_mac,
    parse_arp_packet,
    parse_ethernet_header,
    parse_icmp_header,
    parse_ipv4_header,
    parse_packet,
    parse_tcp_header,
    parse_udp_header,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "ArpPacket",
    "CaptureError",
    "CapturePermissionError",
    "CaptureStats",
    "EthernetFrame",
    "IcmpPacket",
    "InterfaceError",
    "InterfaceInfo",
    "IPv4Packet",
    "PacketFilter",
    "PacketParseError",
    "PacketSnifferEngine",
    "ParsedPacket",
    "SUPPORTED_PROTOCOLS",
    "TcpSegment",
    "UdpDatagram",
    "UnsupportedPlatformError",
    "format_mac",
    "list_network_interfaces",
    "parse_arp_packet",
    "parse_ethernet_header",
    "parse_icmp_header",
    "parse_ipv4_header",
    "parse_packet",
    "parse_tcp_header",
    "parse_udp_header",
    "validate_ip_filter",
    "validate_port_filter",
    "validate_protocol_filter",
]

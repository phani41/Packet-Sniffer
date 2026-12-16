"""Packet filtering logic for protocol, IPv4/CIDR address, and port matching."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Optional, Tuple, Union

from packet_sniffer.models import ParsedPacket

SUPPORTED_PROTOCOLS: Tuple[str, ...] = (
    "ALL",
    "TCP",
    "UDP",
    "ICMP",
    "ARP",
    "IPv4",
    "OTHER",
)

_PROTOCOL_CANONICAL = {name.upper(): name for name in SUPPORTED_PROTOCOLS}


def validate_protocol_filter(value: str) -> str:
    """Normalize and validate a protocol filter selection."""
    cleaned = (value or "ALL").strip().upper()
    if cleaned not in _PROTOCOL_CANONICAL:
        allowed = ", ".join(SUPPORTED_PROTOCOLS)
        raise ValueError(f"Unsupported protocol filter '{value}'. Choose from: {allowed}")
    return _PROTOCOL_CANONICAL[cleaned]


def validate_ip_filter(value: str) -> Optional[ipaddress.IPv4Network]:
    """Parse an IPv4 address or CIDR block (e.g. ``192.168.1.10`` or ``10.0.0.0/24``)."""
    cleaned = (value or "").strip()
    if not cleaned:
        return None
    try:
        network = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(
            f"Invalid IP/CIDR filter '{cleaned}'. Use an IPv4 address or CIDR "
            "(e.g., 192.168.1.10 or 10.0.0.0/24)."
        ) from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError(
            "Only IPv4 addresses or CIDR subnets are supported for IP filtering."
        )
    return network


def validate_port_filter(value: Union[str, int, None]) -> Optional[int]:
    """Validate an optional TCP/UDP port number between 1 and 65535."""
    if value is None:
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        try:
            port = int(cleaned)
        except ValueError as exc:
            raise ValueError(
                f"Invalid port filter '{cleaned}'. Enter an integer from 1 to 65535."
            ) from exc
    elif isinstance(value, int) and not isinstance(value, bool):
        port = value
    else:
        raise ValueError("Port must be an integer from 1 to 65535.")

    if port < 1 or port > 65535:
        raise ValueError(f"Port {port} is out of range. Enter a port from 1 to 65535.")
    return port


@dataclass(frozen=True)
class PacketFilter:
    """Filter criteria evaluated against decoded ``ParsedPacket`` instances."""

    protocol: str = "ALL"
    ip_network: Optional[ipaddress.IPv4Network] = None
    port: Optional[int] = None

    def __post_init__(self) -> None:
        normalized_proto = validate_protocol_filter(self.protocol)
        object.__setattr__(self, "protocol", normalized_proto)

    @classmethod
    def from_strings(
        cls,
        protocol: str = "ALL",
        ip_text: str = "",
        port_text: Union[str, int, None] = "",
    ) -> "PacketFilter":
        """Construct a validated ``PacketFilter`` from user-supplied text/CLI inputs."""
        return cls(
            protocol=validate_protocol_filter(protocol),
            ip_network=validate_ip_filter(ip_text),
            port=validate_port_filter(port_text),
        )

    @property
    def is_active(self) -> bool:
        """Return True if any filtering restriction is active."""
        return (
            self.protocol != "ALL"
            or self.ip_network is not None
            or self.port is not None
        )

    def matches(self, packet: ParsedPacket) -> bool:
        """Return True if ``packet`` satisfies all active filter criteria."""
        if not self._matches_protocol(packet):
            return False
        if not self._matches_ip(packet):
            return False
        if not self._matches_port(packet):
            return False
        return True

    def _matches_protocol(self, packet: ParsedPacket) -> bool:
        proto = self.protocol
        if proto == "ALL":
            return True
        if proto == "TCP":
            return packet.tcp is not None
        if proto == "UDP":
            return packet.udp is not None
        if proto == "ICMP":
            return packet.icmp is not None
        if proto == "ARP":
            return packet.arp is not None
        if proto == "IPv4":
            return packet.ipv4 is not None
        if proto == "OTHER":
            return (
                packet.tcp is None
                and packet.udp is None
                and packet.icmp is None
                and packet.arp is None
            )
        return True

    def _matches_ip(self, packet: ParsedPacket) -> bool:
        if self.ip_network is None:
            return True

        candidates = [ip for ip in (packet.src_ip, packet.dst_ip) if ip is not None]
        if not candidates:
            return False

        for ip_str in candidates:
            try:
                addr = ipaddress.IPv4Address(ip_str)
            except ValueError:
                continue
            if addr in self.ip_network:
                return True
        return False

    def _matches_port(self, packet: ParsedPacket) -> bool:
        if self.port is None:
            return True
        return packet.src_port == self.port or packet.dst_port == self.port

    def describe(self) -> str:
        """Return a human-readable summary of active filters."""
        parts = []
        if self.protocol != "ALL":
            parts.append(f"Protocol={self.protocol}")
        if self.ip_network is not None:
            if self.ip_network.prefixlen == 32:
                parts.append(f"IP={self.ip_network.network_address}")
            else:
                parts.append(f"CIDR={self.ip_network}")
        if self.port is not None:
            parts.append(f"Port={self.port}")
        return ", ".join(parts) if parts else "None"

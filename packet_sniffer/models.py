"""Structured data models representing decoded network packet headers.

For privacy and security, these models store only decoded header metadata and
byte counts — raw application-layer payload bytes are intentionally discarded.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Tuple


@dataclass(frozen=True)
class EthernetFrame:
    """Decoded IEEE 802.3 / Ethernet II Layer 2 frame header."""

    src_mac: str
    dst_mac: str
    ethertype: int
    ethertype_name: str
    frame_length: int
    payload_length: int


@dataclass(frozen=True)
class ArpPacket:
    """Decoded Address Resolution Protocol (ARP) payload for Ethernet/IPv4."""

    hardware_type: int
    protocol_type: int
    opcode: int
    operation_name: str
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


@dataclass(frozen=True)
class IPv4Packet:
    """Decoded Layer 3 IPv4 packet header."""

    version: int
    ihl: int
    dscp: int
    ecn: int
    total_length: int
    identification: int
    flags: str
    fragment_offset: int
    ttl: int
    protocol: int
    protocol_name: str
    checksum: int
    src_ip: str
    dst_ip: str
    payload_length: int


@dataclass(frozen=True)
class TcpSegment:
    """Decoded Layer 4 TCP segment header."""

    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    header_length: int
    flags: Tuple[str, ...]
    flags_str: str
    window_size: int
    checksum: int
    urgent_ptr: int
    payload_length: int
    service_hint: Optional[str] = None


@dataclass(frozen=True)
class UdpDatagram:
    """Decoded Layer 4 UDP datagram header."""

    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload_length: int
    service_hint: Optional[str] = None


@dataclass(frozen=True)
class IcmpPacket:
    """Decoded Layer 4 ICMP header."""

    icmp_type: int
    code: int
    checksum: int
    type_name: str
    identifier: Optional[int]
    sequence: Optional[int]
    payload_length: int


@dataclass(frozen=True)
class ParsedPacket:
    """Complete decoded metadata for a single captured network frame."""

    number: int
    timestamp: float
    interface: str
    frame_length: int
    ethernet: EthernetFrame
    arp: Optional[ArpPacket] = None
    ipv4: Optional[IPv4Packet] = None
    tcp: Optional[TcpSegment] = None
    udp: Optional[UdpDatagram] = None
    icmp: Optional[IcmpPacket] = None
    protocol_label: str = ""
    summary: str = ""
    parse_error: Optional[str] = None

    @property
    def formatted_time(self) -> str:
        """Return capture timestamp formatted as HH:MM:SS.mmm."""
        dt = datetime.fromtimestamp(self.timestamp)
        return dt.strftime("%H:%M:%S.") + f"{dt.microsecond // 1000:03d}"

    @property
    def formatted_datetime(self) -> str:
        """Return capture timestamp formatted as YYYY-MM-DD HH:MM:SS.mmm."""
        dt = datetime.fromtimestamp(self.timestamp)
        return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"

    @property
    def src_ip(self) -> Optional[str]:
        """Return Layer 3 source IP address if available (IPv4 or ARP sender IP)."""
        if self.ipv4 is not None:
            return self.ipv4.src_ip
        if self.arp is not None:
            return self.arp.sender_ip
        return None

    @property
    def dst_ip(self) -> Optional[str]:
        """Return Layer 3 destination IP address if available (IPv4 or ARP target IP)."""
        if self.ipv4 is not None:
            return self.ipv4.dst_ip
        if self.arp is not None:
            return self.arp.target_ip
        return None

    @property
    def src_port(self) -> Optional[int]:
        """Return Layer 4 source port if packet is TCP or UDP."""
        if self.tcp is not None:
            return self.tcp.src_port
        if self.udp is not None:
            return self.udp.src_port
        return None

    @property
    def dst_port(self) -> Optional[int]:
        """Return Layer 4 destination port if packet is TCP or UDP."""
        if self.tcp is not None:
            return self.tcp.dst_port
        if self.udp is not None:
            return self.udp.dst_port
        return None

    @property
    def src_endpoint(self) -> str:
        """Return best-available source endpoint string (IP:port, IP, or MAC)."""
        if self.src_ip is not None:
            if self.src_port is not None:
                return f"{self.src_ip}:{self.src_port}"
            return self.src_ip
        return self.ethernet.src_mac

    @property
    def dst_endpoint(self) -> str:
        """Return best-available destination endpoint string (IP:port, IP, or MAC)."""
        if self.dst_ip is not None:
            if self.dst_port is not None:
                return f"{self.dst_ip}:{self.dst_port}"
            return self.dst_ip
        return self.ethernet.dst_mac

    def with_number(self, number: int) -> "ParsedPacket":
        """Return a copy of this packet assigned a sequential display number."""
        return ParsedPacket(
            number=number,
            timestamp=self.timestamp,
            interface=self.interface,
            frame_length=self.frame_length,
            ethernet=self.ethernet,
            arp=self.arp,
            ipv4=self.ipv4,
            tcp=self.tcp,
            udp=self.udp,
            icmp=self.icmp,
            protocol_label=self.protocol_label,
            summary=self.summary,
            parse_error=self.parse_error,
        )

    def format_detail(self) -> str:
        """Format a multi-layer OSI breakdown of all decoded packet headers."""
        lines = [
            "=== Frame Summary ===",
            f"  Packet #        : {self.number}",
            f"  Timestamp       : {self.formatted_datetime}",
            f"  Interface       : {self.interface or 'unknown'}",
            f"  Frame Length    : {self.frame_length} bytes",
            f"  Protocol        : {self.protocol_label}",
            "",
            "=== Layer 2: Ethernet II ===",
            f"  Source MAC      : {self.ethernet.src_mac}",
            f"  Destination MAC : {self.ethernet.dst_mac}",
            f"  EtherType       : 0x{self.ethernet.ethertype:04x} ({self.ethernet.ethertype_name})",
            f"  L2 Payload Len  : {self.ethernet.payload_length} bytes",
        ]

        if self.arp is not None:
            lines.extend([
                "",
                "=== Layer 2/3: ARP ===",
                f"  Operation       : {self.arp.operation_name} (opcode={self.arp.opcode})",
                f"  Hardware Type   : {self.arp.hardware_type}",
                f"  Protocol Type   : 0x{self.arp.protocol_type:04x}",
                f"  Sender MAC      : {self.arp.sender_mac}",
                f"  Sender IP       : {self.arp.sender_ip}",
                f"  Target MAC      : {self.arp.target_mac}",
                f"  Target IP       : {self.arp.target_ip}",
            ])

        if self.ipv4 is not None:
            lines.extend([
                "",
                "=== Layer 3: IPv4 ===",
                f"  Version / IHL   : {self.ipv4.version} / {self.ipv4.ihl} bytes",
                f"  DSCP / ECN      : {self.ipv4.dscp} / {self.ipv4.ecn}",
                f"  Total Length    : {self.ipv4.total_length} bytes",
                f"  Identification  : 0x{self.ipv4.identification:04x} ({self.ipv4.identification})",
                f"  Flags / Offset  : {self.ipv4.flags} / {self.ipv4.fragment_offset}",
                f"  TTL             : {self.ipv4.ttl}",
                f"  Protocol        : {self.ipv4.protocol} ({self.ipv4.protocol_name})",
                f"  Header Checksum : 0x{self.ipv4.checksum:04x}",
                f"  Source IP       : {self.ipv4.src_ip}",
                f"  Destination IP  : {self.ipv4.dst_ip}",
                f"  L3 Payload Len  : {self.ipv4.payload_length} bytes",
            ])

        if self.tcp is not None:
            hint = f" (Port Hint: {self.tcp.service_hint})" if self.tcp.service_hint else ""
            lines.extend([
                "",
                "=== Layer 4: TCP ===",
                f"  Source Port     : {self.tcp.src_port}",
                f"  Destination Port: {self.tcp.dst_port}{hint}",
                f"  Sequence Number : {self.tcp.seq_num}",
                f"  Ack Number      : {self.tcp.ack_num}",
                f"  Header Length   : {self.tcp.header_length} bytes",
                f"  Flags           : {self.tcp.flags_str}",
                f"  Window Size     : {self.tcp.window_size}",
                f"  Checksum        : 0x{self.tcp.checksum:04x}",
                f"  Urgent Pointer  : {self.tcp.urgent_ptr}",
                f"  Payload Length  : {self.tcp.payload_length} bytes (payload bytes omitted)",
            ])

        if self.udp is not None:
            hint = f" (Port Hint: {self.udp.service_hint})" if self.udp.service_hint else ""
            lines.extend([
                "",
                "=== Layer 4: UDP ===",
                f"  Source Port     : {self.udp.src_port}",
                f"  Destination Port: {self.udp.dst_port}{hint}",
                f"  Length          : {self.udp.length} bytes",
                f"  Checksum        : 0x{self.udp.checksum:04x}",
                f"  Payload Length  : {self.udp.payload_length} bytes (payload bytes omitted)",
            ])

        if self.icmp is not None:
            lines.extend([
                "",
                "=== Layer 4: ICMP ===",
                f"  Type            : {self.icmp.icmp_type} ({self.icmp.type_name})",
                f"  Code            : {self.icmp.code}",
                f"  Checksum        : 0x{self.icmp.checksum:04x}",
            ])
            if self.icmp.identifier is not None and self.icmp.sequence is not None:
                lines.append(f"  Identifier/Seq  : {self.icmp.identifier} / {self.icmp.sequence}")
            lines.append(
                f"  Payload Length  : {self.icmp.payload_length} bytes (payload bytes omitted)"
            )

        if self.parse_error:
            lines.extend([
                "",
                "=== Parse Note ===",
                f"  {self.parse_error}",
            ])

        return "\n".join(lines)

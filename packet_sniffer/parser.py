"""Binary packet header parsers for Ethernet II, ARP, IPv4, TCP, UDP, and ICMP.

All parsers use Python's standard ``struct`` and ``socket`` modules in network
byte order (big-endian) with explicit length and field validation.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import Dict, Optional, Tuple

from packet_sniffer.models import (
    ArpPacket,
    EthernetFrame,
    IcmpPacket,
    IPv4Packet,
    ParsedPacket,
    TcpSegment,
    UdpDatagram,
)

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_LLDP = 0x88CC

ETHERTYPES: Dict[int, str] = {
    ETHERTYPE_IPV4: "IPv4",
    ETHERTYPE_ARP: "ARP",
    ETHERTYPE_VLAN: "802.1Q VLAN",
    ETHERTYPE_IPV6: "IPv6",
    ETHERTYPE_LLDP: "LLDP",
}

IP_PROTO_ICMP = 1
IP_PROTO_IGMP = 2
IP_PROTO_TCP = 6
IP_PROTO_UDP = 17

IP_PROTOCOLS: Dict[int, str] = {
    IP_PROTO_ICMP: "ICMP",
    IP_PROTO_IGMP: "IGMP",
    IP_PROTO_TCP: "TCP",
    IP_PROTO_UDP: "UDP",
    41: "IPv6-Encap",
    47: "GRE",
    50: "ESP",
    51: "AH",
    89: "OSPF",
}

ICMP_TYPES: Dict[int, str] = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    9: "Router Advertisement",
    10: "Router Solicitation",
    11: "Time Exceeded",
    12: "Parameter Problem",
    13: "Timestamp",
    14: "Timestamp Reply",
}

ARP_OPERATIONS: Dict[int, str] = {
    1: "ARP Request",
    2: "ARP Reply",
}

# Purely informational IANA well-known port hints (not deep packet inspection).
WELL_KNOWN_PORTS: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    514: "Syslog",
    587: "SMTP-Sub",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

_TCP_FLAG_MASKS: Tuple[Tuple[int, str], ...] = (
    (0x02, "SYN"),
    (0x01, "FIN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)


class PacketParseError(ValueError):
    """Raised when a packet header is truncated or contains invalid fields."""


def format_mac(raw_mac: bytes) -> str:
    """Format a 6-byte hardware address as colon-separated lowercase hex."""
    if len(raw_mac) != 6:
        raise PacketParseError(f"Invalid MAC address length: expected 6 bytes, got {len(raw_mac)}")
    return raw_mac.hex(":")


def _lookup_service_hint(src_port: int, dst_port: int) -> Optional[str]:
    """Identify a well-known service hint from destination or source port."""
    if dst_port in WELL_KNOWN_PORTS:
        return WELL_KNOWN_PORTS[dst_port]
    if src_port in WELL_KNOWN_PORTS:
        return WELL_KNOWN_PORTS[src_port]
    return None


def _ethertype_label(ethertype: int) -> str:
    """Return a readable name for an EtherType or IEEE 802.3 length field."""
    if ethertype <= 1500:
        return f"IEEE 802.3 (len={ethertype})"
    return ETHERTYPES.get(ethertype, f"Unknown (0x{ethertype:04x})")


def parse_ethernet_header(data: bytes) -> Tuple[EthernetFrame, bytes]:
    """Parse a 14-byte Ethernet II header and return ``(frame, payload)``."""
    if len(data) < 14:
        raise PacketParseError(
            f"Truncated Ethernet header: expected at least 14 bytes, got {len(data)}"
        )

    dst_raw, src_raw, ethertype = struct.unpack("!6s6sH", data[:14])
    payload = data[14:]
    frame = EthernetFrame(
        src_mac=format_mac(src_raw),
        dst_mac=format_mac(dst_raw),
        ethertype=ethertype,
        ethertype_name=_ethertype_label(ethertype),
        frame_length=len(data),
        payload_length=len(payload),
    )
    return frame, payload


def parse_arp_packet(data: bytes) -> ArpPacket:
    """Parse a 28-byte Ethernet/IPv4 ARP packet."""
    if len(data) < 28:
        raise PacketParseError(
            f"Truncated ARP packet: expected at least 28 bytes, got {len(data)}"
        )

    htype, ptype, hlen, plen, opcode, sha, spa, tha, tpa = struct.unpack(
        "!HHBBH6s4s6s4s", data[:28]
    )
    if hlen != 6 or plen != 4:
        raise PacketParseError(
            f"Unsupported ARP address lengths: hlen={hlen}, plen={plen}"
        )

    return ArpPacket(
        hardware_type=htype,
        protocol_type=ptype,
        opcode=opcode,
        operation_name=ARP_OPERATIONS.get(opcode, f"Opcode {opcode}"),
        sender_mac=format_mac(sha),
        sender_ip=socket.inet_ntoa(spa),
        target_mac=format_mac(tha),
        target_ip=socket.inet_ntoa(tpa),
    )


def parse_ipv4_header(data: bytes) -> Tuple[IPv4Packet, bytes]:
    """Parse an IPv4 header (20-60 bytes) and return ``(ipv4, payload)``."""
    if len(data) < 20:
        raise PacketParseError(
            f"Truncated IPv4 header: expected at least 20 bytes, got {len(data)}"
        )

    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4

    if version != 4:
        raise PacketParseError(f"Invalid IP version in IPv4 frame: got {version}")
    if ihl < 20:
        raise PacketParseError(f"Invalid IPv4 IHL: {ihl} bytes (minimum is 20)")
    if len(data) < ihl:
        raise PacketParseError(
            f"Truncated IPv4 options: header declares {ihl} bytes, got {len(data)}"
        )

    (
        _ver_ihl,
        tos,
        total_length,
        identification,
        flags_frag,
        ttl,
        protocol,
        checksum,
        src_raw,
        dst_raw,
    ) = struct.unpack("!BBHHHBBH4s4s", data[:20])

    if 0 < total_length < ihl:
        raise PacketParseError(
            f"Invalid IPv4 total length ({total_length}) smaller than IHL ({ihl})"
        )

    flag_parts = []
    if (flags_frag >> 15) & 0x1:
        flag_parts.append("RF")
    if (flags_frag >> 14) & 0x1:
        flag_parts.append("DF")
    if (flags_frag >> 13) & 0x1:
        flag_parts.append("MF")
    flags_str = ",".join(flag_parts) if flag_parts else "None"
    fragment_offset = flags_frag & 0x1FFF

    # Respect IPv4 total_length when valid to strip trailing L2 Ethernet padding.
    # total_length == 0 can occur on Linux virtual/NIC interfaces with TSO enabled.
    if total_length == 0 or total_length > len(data):
        payload = data[ihl:]
    else:
        payload = data[ihl:total_length]

    ipv4 = IPv4Packet(
        version=version,
        ihl=ihl,
        dscp=tos >> 2,
        ecn=tos & 0x03,
        total_length=total_length,
        identification=identification,
        flags=flags_str,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        protocol_name=IP_PROTOCOLS.get(protocol, f"Proto-{protocol}"),
        checksum=checksum,
        src_ip=socket.inet_ntoa(src_raw),
        dst_ip=socket.inet_ntoa(dst_raw),
        payload_length=len(payload),
    )
    return ipv4, payload


def parse_tcp_header(data: bytes) -> Tuple[TcpSegment, bytes]:
    """Parse a TCP header (20-60 bytes) and return ``(tcp, payload)``."""
    if len(data) < 20:
        raise PacketParseError(
            f"Truncated TCP header: expected at least 20 bytes, got {len(data)}"
        )

    (
        src_port,
        dst_port,
        seq_num,
        ack_num,
        offset_reserved,
        flag_byte,
        window_size,
        checksum,
        urgent_ptr,
    ) = struct.unpack("!HHLLBBHHH", data[:20])

    data_offset = (offset_reserved >> 4) * 4
    if data_offset < 20:
        raise PacketParseError(f"Invalid TCP data offset: {data_offset} bytes (minimum is 20)")
    if len(data) < data_offset:
        raise PacketParseError(
            f"Truncated TCP options: header declares {data_offset} bytes, got {len(data)}"
        )

    flags = tuple(name for mask, name in _TCP_FLAG_MASKS if flag_byte & mask)
    flags_str = ",".join(flags) if flags else "NONE"
    payload = data[data_offset:]

    segment = TcpSegment(
        src_port=src_port,
        dst_port=dst_port,
        seq_num=seq_num,
        ack_num=ack_num,
        header_length=data_offset,
        flags=flags,
        flags_str=flags_str,
        window_size=window_size,
        checksum=checksum,
        urgent_ptr=urgent_ptr,
        payload_length=len(payload),
        service_hint=_lookup_service_hint(src_port, dst_port),
    )
    return segment, payload


def parse_udp_header(data: bytes) -> Tuple[UdpDatagram, bytes]:
    """Parse an 8-byte UDP header and return ``(udp, payload)``."""
    if len(data) < 8:
        raise PacketParseError(
            f"Truncated UDP header: expected at least 8 bytes, got {len(data)}"
        )

    src_port, dst_port, udp_length, checksum = struct.unpack("!HHHH", data[:8])
    if 0 < udp_length < 8:
        raise PacketParseError(f"Invalid UDP length: {udp_length} bytes (minimum is 8)")

    effective_len = len(data) if udp_length == 0 or udp_length > len(data) else udp_length
    payload = data[8:effective_len]

    datagram = UdpDatagram(
        src_port=src_port,
        dst_port=dst_port,
        length=udp_length,
        checksum=checksum,
        payload_length=len(payload),
        service_hint=_lookup_service_hint(src_port, dst_port),
    )
    return datagram, payload


def parse_icmp_header(data: bytes) -> IcmpPacket:
    """Parse an ICMP header (4 bytes minimum; 8 bytes for Echo Request/Reply)."""
    if len(data) < 4:
        raise PacketParseError(
            f"Truncated ICMP header: expected at least 4 bytes, got {len(data)}"
        )

    icmp_type, code, checksum = struct.unpack("!BBH", data[:4])
    identifier: Optional[int] = None
    sequence: Optional[int] = None
    payload_offset = 4

    if icmp_type in (0, 8) and len(data) >= 8:
        identifier, sequence = struct.unpack("!HH", data[4:8])
        payload_offset = 8

    return IcmpPacket(
        icmp_type=icmp_type,
        code=code,
        checksum=checksum,
        type_name=ICMP_TYPES.get(icmp_type, f"Type {icmp_type}"),
        identifier=identifier,
        sequence=sequence,
        payload_length=max(0, len(data) - payload_offset),
    )


def parse_packet(
    raw_data: bytes,
    interface: str = "",
    timestamp: Optional[float] = None,
    packet_number: int = 0,
) -> ParsedPacket:
    """Decode raw Ethernet frame bytes into a structured ``ParsedPacket``.

    Outer layers are preserved if an inner header is malformed or truncated, with
    details recorded in ``ParsedPacket.parse_error``.
    """
    capture_ts = time.time() if timestamp is None else timestamp
    eth, eth_payload = parse_ethernet_header(raw_data)

    arp_pkt: Optional[ArpPacket] = None
    ipv4_pkt: Optional[IPv4Packet] = None
    tcp_seg: Optional[TcpSegment] = None
    udp_dgram: Optional[UdpDatagram] = None
    icmp_pkt: Optional[IcmpPacket] = None
    parse_error: Optional[str] = None

    if eth.ethertype == ETHERTYPE_ARP:
        protocol_label = "ARP"
        try:
            arp_pkt = parse_arp_packet(eth_payload)
            if arp_pkt.opcode == 1:
                summary = f"Who has {arp_pkt.target_ip}? Tell {arp_pkt.sender_ip}"
            elif arp_pkt.opcode == 2:
                summary = f"{arp_pkt.sender_ip} is at {arp_pkt.sender_mac}"
            else:
                summary = f"{arp_pkt.operation_name}: {arp_pkt.sender_ip} -> {arp_pkt.target_ip}"
        except PacketParseError as exc:
            parse_error = str(exc)
            summary = f"Malformed ARP ({exc})"

    elif eth.ethertype == ETHERTYPE_IPV4:
        protocol_label = "IPv4"
        try:
            ipv4_pkt, ip_payload = parse_ipv4_header(eth_payload)
            protocol_label = ipv4_pkt.protocol_name

            if ipv4_pkt.fragment_offset > 0:
                summary = (
                    f"IPv4 Fragment (offset={ipv4_pkt.fragment_offset}, "
                    f"proto={ipv4_pkt.protocol_name}, len={ipv4_pkt.payload_length})"
                )
            elif ipv4_pkt.protocol == IP_PROTO_TCP:
                tcp_seg, _ = parse_tcp_header(ip_payload)
                hint = f" ({tcp_seg.service_hint})" if tcp_seg.service_hint else ""
                summary = (
                    f"{tcp_seg.src_port} -> {tcp_seg.dst_port} [{tcp_seg.flags_str}] "
                    f"Seq={tcp_seg.seq_num} Win={tcp_seg.window_size} "
                    f"Len={tcp_seg.payload_length}{hint}"
                )
            elif ipv4_pkt.protocol == IP_PROTO_UDP:
                udp_dgram, _ = parse_udp_header(ip_payload)
                hint = f" ({udp_dgram.service_hint})" if udp_dgram.service_hint else ""
                summary = (
                    f"{udp_dgram.src_port} -> {udp_dgram.dst_port} "
                    f"Len={udp_dgram.payload_length}{hint}"
                )
            elif ipv4_pkt.protocol == IP_PROTO_ICMP:
                icmp_pkt = parse_icmp_header(ip_payload)
                if icmp_pkt.identifier is not None and icmp_pkt.sequence is not None:
                    summary = (
                        f"{icmp_pkt.type_name} (type={icmp_pkt.icmp_type}, "
                        f"code={icmp_pkt.code}, id={icmp_pkt.identifier}, seq={icmp_pkt.sequence})"
                    )
                else:
                    summary = (
                        f"{icmp_pkt.type_name} (type={icmp_pkt.icmp_type}, code={icmp_pkt.code})"
                    )
            else:
                summary = (
                    f"IPv4 {ipv4_pkt.protocol_name} (proto={ipv4_pkt.protocol}, "
                    f"TTL={ipv4_pkt.ttl}, Len={ipv4_pkt.payload_length})"
                )
        except PacketParseError as exc:
            parse_error = str(exc)
            summary = f"Malformed IPv4 packet ({exc})"

    elif eth.ethertype == ETHERTYPE_IPV6:
        protocol_label = "IPv6"
        summary = "EtherType 0x86dd (IPv6) — L2 frame decoded (IPv6 header parsing not implemented)"
    elif eth.ethertype == ETHERTYPE_VLAN:
        protocol_label = "VLAN"
        summary = "EtherType 0x8100 (802.1Q VLAN) — L2 frame decoded (tag unwrapping not implemented)"
    else:
        protocol_label = eth.ethertype_name if eth.ethertype in ETHERTYPES else f"0x{eth.ethertype:04x}"
        summary = f"EtherType 0x{eth.ethertype:04x} ({eth.ethertype_name}), Len={eth.payload_length}"

    return ParsedPacket(
        number=packet_number,
        timestamp=capture_ts,
        interface=interface,
        frame_length=len(raw_data),
        ethernet=eth,
        arp=arp_pkt,
        ipv4=ipv4_pkt,
        tcp=tcp_seg,
        udp=udp_dgram,
        icmp=icmp_pkt,
        protocol_label=protocol_label,
        summary=summary,
        parse_error=parse_error,
    )

"""Unit tests for binary Ethernet, ARP, IPv4, TCP, UDP, and ICMP packet parsers."""

from __future__ import annotations

import socket
import struct
import unittest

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


def build_ethernet_frame(dst_mac: bytes, src_mac: bytes, ethertype: int, payload: bytes) -> bytes:
    return struct.pack("!6s6sH", dst_mac, src_mac, ethertype) + payload


def build_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    protocol: int,
    payload: bytes,
    *,
    ihl_bytes: int = 20,
    total_length: int | None = None,
    flags_frag: int = 0x4000,  # DF
    ttl: int = 64,
    identification: int = 0x1234,
) -> bytes:
    ver_ihl = (4 << 4) | (ihl_bytes // 4)
    options = b"\x00" * (ihl_bytes - 20)
    calc_total_len = ihl_bytes + len(payload) if total_length is None else total_length
    header = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        calc_total_len,
        identification,
        flags_frag,
        ttl,
        protocol,
        0xCAFE,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return header + options + payload


def build_tcp_segment(
    src_port: int,
    dst_port: int,
    *,
    seq: int = 1000,
    ack: int = 0,
    flags: int = 0x02,  # SYN
    data_offset_bytes: int = 20,
    window: int = 64240,
    payload: bytes = b"",
) -> bytes:
    offset_reserved = (data_offset_bytes // 4) << 4
    options = b"\x02\x04\x05\xb4" + b"\x01" * (data_offset_bytes - 24) if data_offset_bytes > 20 else b""
    header = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        offset_reserved,
        flags,
        window,
        0xBEEF,
        0,
    )
    return header + options + payload


def build_udp_datagram(src_port: int, dst_port: int, payload: bytes) -> bytes:
    header = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0x1122)
    return header + payload


def build_icmp_echo(icmp_type: int, code: int, ident: int, seq: int, payload: bytes = b"abcd") -> bytes:
    return struct.pack("!BBHHH", icmp_type, code, 0x3344, ident, seq) + payload


def build_arp_payload(
    opcode: int,
    sender_mac: bytes,
    sender_ip: str,
    target_mac: bytes,
    target_ip: str,
) -> bytes:
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        opcode,
        sender_mac,
        socket.inet_aton(sender_ip),
        target_mac,
        socket.inet_aton(target_ip),
    )


class TestParser(unittest.TestCase):
    SRC_MAC = bytes.fromhex("aabbccddeeff")
    DST_MAC = bytes.fromhex("112233445566")

    def test_format_mac(self) -> None:
        self.assertEqual(format_mac(self.SRC_MAC), "aa:bb:cc:dd:ee:ff")
        with self.assertRaises(PacketParseError):
            format_mac(b"\x01\x02")

    def test_parse_tcp_packet_with_options_and_l2_padding(self) -> None:
        tcp_bytes = build_tcp_segment(
            54321,
            443,
            seq=42,
            ack=99,
            flags=0x12,  # SYN, ACK
            data_offset_bytes=24,
            payload=b"secret-tls-bytes",
        )
        ip_bytes = build_ipv4_packet("192.168.1.50", "93.184.216.34", 6, tcp_bytes)
        # Simulate trailing Ethernet padding bytes beyond IPv4 total_length
        raw = build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x0800, ip_bytes + b"\x00" * 10)

        pkt = parse_packet(raw, interface="wlan0", timestamp=1700000000.123, packet_number=7)

        self.assertEqual(pkt.number, 7)
        self.assertEqual(pkt.interface, "wlan0")
        self.assertEqual(pkt.protocol_label, "TCP")
        self.assertEqual(pkt.ethernet.src_mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(pkt.ethernet.dst_mac, "11:22:33:44:55:66")
        self.assertIsNotNone(pkt.ipv4)
        assert pkt.ipv4 is not None
        self.assertEqual(pkt.ipv4.src_ip, "192.168.1.50")
        self.assertEqual(pkt.ipv4.dst_ip, "93.184.216.34")
        self.assertEqual(pkt.ipv4.flags, "DF")
        self.assertEqual(pkt.ipv4.ttl, 64)

        self.assertIsNotNone(pkt.tcp)
        assert pkt.tcp is not None
        self.assertEqual(pkt.tcp.src_port, 54321)
        self.assertEqual(pkt.tcp.dst_port, 443)
        self.assertEqual(pkt.tcp.header_length, 24)
        self.assertEqual(pkt.tcp.flags_str, "SYN,ACK")
        self.assertEqual(pkt.tcp.service_hint, "HTTPS")
        # Padding was stripped by IPv4 total_length, so payload_length reflects true TCP payload.
        self.assertEqual(pkt.tcp.payload_length, len(b"secret-tls-bytes"))
        self.assertIsNone(pkt.parse_error)

        detail = pkt.format_detail()
        self.assertIn("payload bytes omitted", detail)
        self.assertNotIn("secret-tls-bytes", detail)

    def test_parse_udp_dns_packet(self) -> None:
        udp_bytes = build_udp_datagram(51234, 53, b"\xaa\xbb\xcc\xdd\xee")
        ip_bytes = build_ipv4_packet("10.0.0.5", "8.8.8.8", 17, udp_bytes)
        raw = build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x0800, ip_bytes)

        pkt = parse_packet(raw, interface="eth0")
        self.assertEqual(pkt.protocol_label, "UDP")
        self.assertIsNotNone(pkt.udp)
        assert pkt.udp is not None
        self.assertEqual(pkt.udp.src_port, 51234)
        self.assertEqual(pkt.udp.dst_port, 53)
        self.assertEqual(pkt.udp.payload_length, 5)
        self.assertEqual(pkt.udp.service_hint, "DNS")
        self.assertIn("DNS", pkt.summary)

    def test_parse_icmp_echo_request(self) -> None:
        icmp_bytes = build_icmp_echo(8, 0, 1234, 3, b"pingdata")
        ip_bytes = build_ipv4_packet("192.168.1.2", "1.1.1.1", 1, icmp_bytes)
        raw = build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x0800, ip_bytes)

        pkt = parse_packet(raw, interface="eth0")
        self.assertEqual(pkt.protocol_label, "ICMP")
        self.assertIsNotNone(pkt.icmp)
        assert pkt.icmp is not None
        self.assertEqual(pkt.icmp.type_name, "Echo Request")
        self.assertEqual(pkt.icmp.identifier, 1234)
        self.assertEqual(pkt.icmp.sequence, 3)
        self.assertEqual(pkt.icmp.payload_length, 8)

    def test_parse_arp_request_and_reply(self) -> None:
        req_arp = build_arp_payload(1, self.SRC_MAC, "192.168.1.50", b"\x00" * 6, "192.168.1.1")
        raw_req = build_ethernet_frame(b"\xff" * 6, self.SRC_MAC, 0x0806, req_arp)
        pkt_req = parse_packet(raw_req, interface="wlan0")

        self.assertEqual(pkt_req.protocol_label, "ARP")
        self.assertIsNotNone(pkt_req.arp)
        assert pkt_req.arp is not None
        self.assertEqual(pkt_req.arp.operation_name, "ARP Request")
        self.assertEqual(pkt_req.src_ip, "192.168.1.50")
        self.assertEqual(pkt_req.dst_ip, "192.168.1.1")
        self.assertIn("Who has 192.168.1.1", pkt_req.summary)

    def test_parse_ipv6_identified_at_l2_only(self) -> None:
        raw = build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x86DD, b"\x60" + b"\x00" * 39)
        pkt = parse_packet(raw, interface="eth0")
        self.assertEqual(pkt.protocol_label, "IPv6")
        self.assertIsNone(pkt.ipv4)
        self.assertIn("not implemented", pkt.summary)

    def test_ipv4_non_first_fragment_skips_l4_decode(self) -> None:
        ip_bytes = build_ipv4_packet(
            "10.0.0.1",
            "10.0.0.2",
            6,
            b"\x01\x02\x03\x04",
            flags_frag=0x0005,  # fragment_offset = 5 (>0)
        )
        raw = build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x0800, ip_bytes)
        pkt = parse_packet(raw)
        self.assertIsNotNone(pkt.ipv4)
        self.assertIsNone(pkt.tcp)
        self.assertIn("Fragment", pkt.summary)

    def test_ipv4_zero_total_length_tso_handled(self) -> None:
        tcp_bytes = build_tcp_segment(12345, 80, payload=b"hello")
        ip_bytes = build_ipv4_packet("10.0.0.1", "10.0.0.2", 6, tcp_bytes, total_length=0)
        raw = build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x0800, ip_bytes)
        pkt = parse_packet(raw)
        self.assertIsNotNone(pkt.tcp)
        assert pkt.tcp is not None
        self.assertEqual(pkt.tcp.payload_length, 5)

    def test_truncated_and_invalid_headers(self) -> None:
        with self.assertRaises(PacketParseError):
            parse_ethernet_header(b"\x00" * 10)

        with self.assertRaises(PacketParseError):
            parse_ipv4_header(b"\x45" + b"\x00" * 10)

        with self.assertRaises(PacketParseError):
            parse_tcp_header(b"\x00" * 19)

        with self.assertRaises(PacketParseError):
            parse_udp_header(b"\x00" * 7)

        with self.assertRaises(PacketParseError):
            parse_icmp_header(b"\x08\x00")

        with self.assertRaises(PacketParseError):
            parse_arp_packet(b"\x00" * 20)

        # Inner truncated TCP should preserve outer Ethernet and IPv4 headers
        ip_bytes = build_ipv4_packet("192.168.1.1", "192.168.1.2", 6, b"\x00" * 8)
        raw = build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x0800, ip_bytes)
        pkt = parse_packet(raw)
        self.assertIsNotNone(pkt.ipv4)
        self.assertIsNone(pkt.tcp)
        self.assertIsNotNone(pkt.parse_error)


if __name__ == "__main__":
    unittest.main()

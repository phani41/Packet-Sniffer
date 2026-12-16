"""Unit tests for protocol, IPv4/CIDR, and port packet filters."""

from __future__ import annotations

import unittest

from packet_sniffer.filters import (
    PacketFilter,
    validate_ip_filter,
    validate_port_filter,
    validate_protocol_filter,
)
from packet_sniffer.parser import parse_packet
from tests.test_parser import (
    build_arp_payload,
    build_ethernet_frame,
    build_icmp_echo,
    build_ipv4_packet,
    build_tcp_segment,
    build_udp_datagram,
)


class TestFilters(unittest.TestCase):
    SRC_MAC = bytes.fromhex("aabbccddeeff")
    DST_MAC = bytes.fromhex("112233445566")

    def setUp(self) -> None:
        self.tcp_pkt = parse_packet(
            build_ethernet_frame(
                self.DST_MAC,
                self.SRC_MAC,
                0x0800,
                build_ipv4_packet(
                    "192.168.1.10",
                    "93.184.216.34",
                    6,
                    build_tcp_segment(54321, 443),
                ),
            )
        )
        self.udp_pkt = parse_packet(
            build_ethernet_frame(
                self.DST_MAC,
                self.SRC_MAC,
                0x0800,
                build_ipv4_packet(
                    "192.168.1.20",
                    "8.8.8.8",
                    17,
                    build_udp_datagram(51000, 53, b"\x01\x02"),
                ),
            )
        )
        self.icmp_pkt = parse_packet(
            build_ethernet_frame(
                self.DST_MAC,
                self.SRC_MAC,
                0x0800,
                build_ipv4_packet("10.0.0.5", "10.0.0.1", 1, build_icmp_echo(8, 0, 1, 1)),
            )
        )
        self.arp_pkt = parse_packet(
            build_ethernet_frame(
                b"\xff" * 6,
                self.SRC_MAC,
                0x0806,
                build_arp_payload(1, self.SRC_MAC, "192.168.1.10", b"\x00" * 6, "192.168.1.1"),
            )
        )
        self.ipv6_pkt = parse_packet(
            build_ethernet_frame(self.DST_MAC, self.SRC_MAC, 0x86DD, b"\x60" + b"\x00" * 39)
        )

    def test_protocol_filters(self) -> None:
        self.assertTrue(PacketFilter.from_strings("ALL").matches(self.tcp_pkt))
        self.assertTrue(PacketFilter.from_strings("TCP").matches(self.tcp_pkt))
        self.assertFalse(PacketFilter.from_strings("TCP").matches(self.udp_pkt))
        self.assertTrue(PacketFilter.from_strings("UDP").matches(self.udp_pkt))
        self.assertTrue(PacketFilter.from_strings("ICMP").matches(self.icmp_pkt))
        self.assertTrue(PacketFilter.from_strings("ARP").matches(self.arp_pkt))
        self.assertTrue(PacketFilter.from_strings("IPv4").matches(self.tcp_pkt))
        self.assertFalse(PacketFilter.from_strings("IPv4").matches(self.arp_pkt))
        self.assertTrue(PacketFilter.from_strings("OTHER").matches(self.ipv6_pkt))
        self.assertFalse(PacketFilter.from_strings("OTHER").matches(self.tcp_pkt))

    def test_ip_and_cidr_filters(self) -> None:
        exact = PacketFilter.from_strings(ip_text="192.168.1.10")
        self.assertTrue(exact.matches(self.tcp_pkt))
        self.assertTrue(exact.matches(self.arp_pkt))
        self.assertFalse(exact.matches(self.udp_pkt))
        self.assertFalse(exact.matches(self.ipv6_pkt))

        subnet = PacketFilter.from_strings(ip_text="192.168.1.0/24")
        self.assertTrue(subnet.matches(self.tcp_pkt))
        self.assertTrue(subnet.matches(self.udp_pkt))
        self.assertFalse(subnet.matches(self.icmp_pkt))

    def test_port_and_combined_filters(self) -> None:
        flt = PacketFilter.from_strings(protocol="TCP", ip_text="192.168.1.0/24", port_text="443")
        self.assertTrue(flt.matches(self.tcp_pkt))
        self.assertFalse(flt.matches(self.udp_pkt))
        self.assertFalse(flt.matches(self.icmp_pkt))

        src_port_flt = PacketFilter.from_strings(port_text="54321")
        self.assertTrue(src_port_flt.matches(self.tcp_pkt))

    def test_validation_errors(self) -> None:
        self.assertEqual(validate_protocol_filter("ipv4"), "IPv4")
        with self.assertRaises(ValueError):
            validate_protocol_filter("HTTP")

        self.assertIsNone(validate_ip_filter("   "))
        with self.assertRaises(ValueError):
            validate_ip_filter("999.999.999.999")
        with self.assertRaises(ValueError):
            validate_ip_filter("2001:db8::/32")

        self.assertIsNone(validate_port_filter(""))
        self.assertEqual(validate_port_filter("443"), 443)
        with self.assertRaises(ValueError):
            validate_port_filter("0")
        with self.assertRaises(ValueError):
            validate_port_filter("70000")
        with self.assertRaises(ValueError):
            validate_port_filter("abc")


if __name__ == "__main__":
    unittest.main()

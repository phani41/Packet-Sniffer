# Packet Sniffer — Linux Layer 2–4 Network Protocol Analyzer

## 1. Overview

A lightweight, dependency-free Python packet sniffer and protocol analyzer built with Linux `AF_PACKET` raw sockets, `struct` binary header decoding, and a responsive Tkinter desktop GUI (plus optional headless CLI mode).

This project decodes real network frames from Layer 2 through Layer 4 without relying on third-party packet libraries such as Scapy, demonstrating practical socket programming, OSI header anatomy, and defensive packet handling.

---

## 2. Key Features

- **Real-Time Raw Packet Capture (Linux):** Captures live Ethernet frames across a chosen interface (e.g., `wlan0`, `eth0`, `lo`) or all interfaces via `AF_PACKET` / `SOCK_RAW`.
- **Binary Header Decoding (Stdlib Only):**
  - **Layer 2 (Ethernet II):** Source MAC, destination MAC, EtherType identification (`IPv4`, `ARP`, `IPv6`, `802.1Q VLAN`, `LLDP`, IEEE 802.3 length frames), and frame length.
  - **Layer 2/3 (ARP):** Operation (`ARP Request` / `ARP Reply`), hardware/protocol types, sender MAC/IP, and target MAC/IP.
  - **Layer 3 (IPv4):** Version, IHL (including IP options), DSCP/ECN, total length, identification, fragmentation flags (`DF`/`MF`) and offset, TTL, protocol number/name, header checksum, and source/destination IPv4 addresses.
  - **Layer 4 (TCP):** Source/destination ports, well-known port hints (e.g., `443 -> HTTPS`, `22 -> SSH`), sequence and acknowledgment numbers, data offset (header length), control flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`, `ECE`, `CWR`), window size, checksum, urgent pointer, and payload byte count.
  - **Layer 4 (UDP):** Source/destination ports, well-known port hints (e.g., `53 -> DNS`, `67/68 -> DHCP`), length, checksum, and payload byte count.
  - **Layer 4 (ICMP):** Message type/name (e.g., `Echo Request`, `Echo Reply`, `Destination Unreachable`), code, checksum, and Echo identifier/sequence.
- **Interactive Filtering:** Filter live or buffered traffic by protocol (`ALL`, `TCP`, `UDP`, `ICMP`, `ARP`, `IPv4`, `OTHER`), IPv4 address or CIDR subnet (e.g., `192.168.1.10` or `10.0.0.0/24`), and TCP/UDP port (`1–65535`).
- **Responsive Tkinter GUI:** Uses a background capture thread and a thread-safe `queue.Queue` polled by the UI thread so high packet rates never freeze the window; includes color-coded `Treeview` rows, an OSI Layer 2–4 detail inspector, auto-scroll toggle, and live protocol counters.
- **Headless CLI Mode:** Supports `--cli`, `--list-interfaces`, and `-c/--count` for SSH or terminal troubleshooting sessions.
- **Privacy-Focused Design:** Discards raw application-layer payload bytes after calculating byte counts so sensitive traffic contents are not stored in memory or displayed.
- **Clear Error & Shutdown Handling:** Explicit handling for non-Linux hosts, missing root/`CAP_NET_RAW` privileges, invalid interfaces, malformed/truncated frames, and clean `Ctrl+C` or window-close shutdown.

---

## 3. Technologies Used

- **Python 3** (standard library only — no third-party `pip` dependencies)
- **`socket` (`AF_PACKET`, `SOCK_RAW`, `if_nameindex`)** — raw Layer 2 frame capture and interface enumeration
- **`struct`** — big-endian (`!`) binary header unpacking
- **`tkinter` / `ttk`** — desktop GUI table, filters, and OSI detail inspector
- **`threading` & `queue`** — non-blocking background capture decoupled from the UI main loop
- **`ipaddress`** — IPv4 host and CIDR subnet filter matching
- **`logging` & `argparse`** — structured diagnostics and CLI argument handling
- **`unittest`** — automated unit tests using synthetic raw frames and mocked sockets

---

## 4. Networking Concepts Demonstrated

| OSI / TCP-IP Layer | Concepts & Implementation Details |
| :--- | :--- |
| **Layer 2 (Data Link)** | Ethernet II 14-byte header parsing, MAC address formatting, EtherType dispatch (`0x0800`, `0x0806`, `0x86DD`, `0x8100`), stripping trailing Layer 2 padding using IPv4 `total_length`, and Ethernet/IPv4 ARP resolution (`Who has X? Tell Y`). |
| **Layer 3 (Network)** | IPv4 variable-length headers (`IHL >= 20` bytes), TTL inspection, DSCP/ECN fields, `DF`/`MF` fragmentation flags, skipping Layer 4 parsing on non-first IP fragments (`fragment_offset > 0`), and handling `total_length == 0` on NICs using TCP Segmentation Offload (TSO). |
| **Layer 4 (Transport)** | TCP 3-way handshake flags (`SYN`, `SYN,ACK`, `ACK`), teardown flags (`FIN`, `RST`), TCP header data offset (`>= 20` bytes), sequence/acknowledgment tracking, receive window inspection, UDP stateless headers, and ICMP Echo diagnostics. |
| **System & OS Networking** | Linux `AF_PACKET` (`ETH_P_ALL = 0x0003`) socket binding per interface, `/sys/class/net` operational state lookup, and Linux capability privilege separation (`CAP_NET_RAW` vs full `root`). |

---

## 5. Architecture and Workflow

```text
  Linux NIC (wlan0 / eth0 / lo)
               │
               ▼
  AF_PACKET Raw Socket (ETH_P_ALL)
               │
               ▼
  PacketSnifferEngine (packet_sniffer/capture.py)
   ├─ Socket timeout loop (interruptible stop via threading.Event)
   ├─ Calls parse_packet() (packet_sniffer/parser.py)
   │    └─ Decodes Ethernet II ─► ARP or IPv4 ─► TCP / UDP / ICMP
   │    └─ Computes payload byte counts and discards raw payload bytes
   ├─ Evaluates PacketFilter (packet_sniffer/filters.py)
   └─ Emits ParsedPacket (packet_sniffer/models.py)
               │
        ┌──────┴──────────────────────┐
        ▼                             ▼
  Tkinter GUI (packet_sniffer/gui.py)   Headless CLI (sniffer_gui.py --cli)
   ├─ Thread-safe queue.Queue            ├─ Streams formatted lines to stdout
   ├─ Bounded deque (max 2,000 rows)     └─ Handles SIGINT (Ctrl+C) cleanly
   └─ Live re-filtering & OSI inspector
```

---

## 6. Project Directory Structure

```text
Packet-Sniffer/
├── packet_sniffer/
│   ├── __init__.py       # Package exports and version
│   ├── capture.py        # AF_PACKET capture engine, interface discovery, error classes
│   ├── filters.py        # Protocol, IPv4/CIDR, and port filter validation & matching
│   ├── gui.py            # Thread-safe Tkinter GUI and OSI header inspector
│   ├── models.py         # Immutable dataclasses for decoded L2-L4 metadata
│   └── parser.py         # Big-endian binary parsers for Ethernet, ARP, IPv4, TCP, UDP, ICMP
├── tests/
│   ├── __init__.py
│   ├── test_capture.py   # Capture engine, error mapping, CLI, and GUI tests
│   ├── test_filters.py   # Filter matching and validation tests
│   └── test_parser.py    # Binary header parser and edge-case tests
├── .gitignore
├── LICENSE               # MIT License (original author attribution preserved)
├── README.md
└── sniffer_gui.py        # Main entry point (GUI default + optional CLI flags)
```

---

## 7. Installation Requirements

| Requirement | Details |
| :--- | :--- |
| **Operating System** | Linux (Ubuntu, Debian, Kali, Parrot OS, Fedora, etc.) for live `AF_PACKET` capture |
| **Python** | Python 3.8 or newer |
| **Tkinter** | Required for GUI mode (`python3-tk` package on Debian/Ubuntu-based distributions) |
| **Privileges** | `sudo` (root) or `CAP_NET_RAW` capability on the Python binary |
| **External `pip` Packages** | **None** (uses Python standard library only) |

---

## 8. Setup Instructions

1. **Clone the repository:**
   ```bash
   git clone https://github.com/phani41/Packet-Sniffer.git
   cd Packet-Sniffer
   ```

2. **Verify Python 3 and Tkinter are installed (Debian / Ubuntu / Kali / Parrot OS):**
   ```bash
   python3 --version
   sudo apt update && sudo apt install -y python3-tk
   ```

3. **(Optional) Run the unit test suite to verify the environment:**
   ```bash
   python3 -m unittest discover -s tests -v
   ```

---

## 9. How to Run on Linux

### Option A: Launch the Graphical Interface (Recommended)

Run with `sudo` so the process has permission to open a Linux `AF_PACKET` raw socket:

```bash
sudo python3 sniffer_gui.py
```

You can also pre-select an interface or filter when launching the GUI:

```bash
sudo python3 sniffer_gui.py -i wlan0 -p TCP
```

### Option B: Run Without `sudo` Using `CAP_NET_RAW` (Advanced)

If you prefer not to run the GUI as `root`, grant `CAP_NET_RAW` to your Python interpreter (use with caution on multi-user systems, as any user executing that interpreter could capture raw packets):

```bash
# Inspect your real Python binary path first (readlink resolves symlinks)
PYTHON_BIN=$(readlink -f "$(which python3)")
sudo setcap cap_net_raw+eip "$PYTHON_BIN"

# Now launch without sudo
python3 sniffer_gui.py
```

To remove the capability later:

```bash
sudo setcap -r "$PYTHON_BIN"
```

### Option C: Headless CLI Mode (SSH / No Display)

```bash
sudo python3 sniffer_gui.py --cli -i eth0
```

---

## 10. Network Interface Configuration

List the interfaces detected by Python on your system:

```bash
python3 sniffer_gui.py --list-interfaces
```

You can also check interface names, link states, and IP addresses using standard Linux utilities:

```bash
ip -br link show
ip -br addr show
```

Common Linux interface names:
- `eth0`, `enp0s3`, `ens33` — wired Ethernet interfaces
- `wlan0`, `wlp2s0` — wireless (Wi-Fi) interfaces
- `lo` — local loopback interface (captures `127.0.0.1` traffic for local testing)
- `All Interfaces` (GUI) / `--interface ALL` (CLI) — listens across all host interfaces

---

## 11. Example Usage

### 1. Capture 10 TCP Packets on `eth0` in CLI Mode

```bash
sudo python3 sniffer_gui.py --cli -i eth0 -p TCP -c 10
```

### 2. Monitor DNS Traffic (`UDP` Port `53`)

```bash
sudo python3 sniffer_gui.py --cli -i wlan0 -p UDP --port 53
```

### 3. Capture ICMP Ping Packets (`lo` or `wlan0`)

In terminal 1:
```bash
sudo python3 sniffer_gui.py --cli -i lo -p ICMP -c 4
```

In terminal 2:
```bash
ping -c 2 127.0.0.1
```

### 4. Filter Traffic to/from a Specific Subnet

```bash
sudo python3 sniffer_gui.py --cli -i eth0 --ip 192.168.1.0/24
```

### 5. View Full CLI Options

```bash
python3 sniffer_gui.py --help
```

---

## 12. Screenshots

> _Replace the placeholders below with actual screenshots captured from a live Linux session._

### Main GUI Window (Live Packet Table & OSI Header Inspector)
`[Placeholder: docs/screenshots/gui-main-view.png — Shows interface selector, Start/Stop controls, protocol/IP/port filter bar, color-coded packet table, and Layer 2/3/4 detail inspector]`

### Filtered TCP / DNS Capture View
`[Placeholder: docs/screenshots/gui-filtered-capture.png — Shows TCP/UDP filtering and live protocol counter status bar]`

### Headless CLI Mode Output
`[Placeholder: docs/screenshots/cli-capture-output.png — Shows terminal capture output with --cli -p TCP]`

---

## 13. Troubleshooting

| Issue | Cause | Resolution |
| :--- | :--- | :--- |
| `Permission denied opening raw socket` | Non-privileged user lacks raw socket access | Run with `sudo python3 sniffer_gui.py` or grant `CAP_NET_RAW` (see Section 9). |
| `Linux AF_PACKET raw sockets ... not supported on this OS` | Running on Windows or macOS | `AF_PACKET` is Linux-only. Run on a native Linux host or Linux VM (VirtualBox/VMware/WSL2 Linux with X11/WSLg). |
| `Could not bind raw socket to network interface` | Typo in interface name or interface does not exist | Run `python3 sniffer_gui.py --list-interfaces` or `ip -br link show` to verify exact interface names. |
| `No module named 'tkinter'` | `python3-tk` system package is not installed | Install via `sudo apt install -y python3-tk` (Debian/Ubuntu) or `sudo dnf install python3-tkinter` (Fedora). |
| `Unable to initialize Tkinter GUI` (over SSH) | No `$DISPLAY` / X11 server available | Use headless terminal mode (`sudo python3 sniffer_gui.py --cli -i eth0`) or enable X11 forwarding (`ssh -X`). |
| No packets appearing on `wlan0` / `eth0` | Interface is `DOWN`, wrong interface chosen, or no traffic | Check link state (`ip -br link show`), select `All Interfaces` / `lo` to test local `ping 127.0.0.1`, or verify filters are reset. |

---

## 14. Limitations

- **Linux-Only Live Capture:** Live packet capture relies on Linux `socket.AF_PACKET` and does not capture natively on Windows or macOS.
- **Implemented Protocol Scope:** Full header decoding is implemented for **Ethernet II**, **ARP**, **IPv4**, **TCP**, **UDP**, and **ICMP**. Other EtherTypes (such as **IPv6 `0x86DD`** and **802.1Q VLAN `0x8100`**) and other IPv4 protocols (such as `IGMP`, `GRE`, `OSPF`) are identified by name/number only without inner header decoding.
- **No Deep Packet Inspection (DPI):** Service names shown alongside ports (e.g., `443 (Port Hint: HTTPS)`, `53 (Port Hint: DNS)`) are derived strictly from well-known port numbers, not payload inspection.
- **No Payload Storage or Export:** Application payload bytes are intentionally not stored or displayed, and PCAP file export/import is not currently implemented.
- **Bounded GUI Buffer:** The GUI keeps up to the most recent 2,000 captured packets in memory to preserve UI responsiveness during high-traffic sessions.

---

## 15. Future Enhancements

- PCAP (`.pcap`) file export and offline `.pcap` reader support for post-capture analysis in Wireshark.
- Layer 3 IPv6 (`0x86DD`) and 802.1Q VLAN (`0x8100`) tag decoding.
- Optional DNS query name and HTTP request-line summary extraction (opt-in mode).
- BPF (Berkeley Packet Filter) kernel-level socket filtering via `SO_ATTACH_FILTER` for high-throughput interfaces.
- Per-host / per-protocol bandwidth and packet-rate summary panel.

---

## 16. License and Responsible-Use Disclaimer

### License
This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for full terms and original copyright attribution (`Copyright (c) 2025 Sai Phaneendra Kumar`).

### Responsible-Use Disclaimer
**Authorized Network Monitoring Only:** This tool is intended strictly for educational use, network troubleshooting, and authorized security/operations diagnostics. Capture network traffic **only** on systems and networks you own or for which you have explicit, written authorization. Unauthorized packet sniffing may violate organizational policies and applicable laws.

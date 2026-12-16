"""Responsive Tkinter GUI for real-time packet capture, filtering, and inspection."""

from __future__ import annotations

import logging
import queue
import tkinter as tk
from collections import deque
from tkinter import messagebox, scrolledtext, ttk
from typing import Deque, Dict, List, Optional, Tuple

from packet_sniffer.capture import (
    ALL_INTERFACES_LABEL,
    CaptureError,
    InterfaceInfo,
    PacketSnifferEngine,
    is_af_packet_supported,
    list_network_interfaces,
    parse_interface_selection,
)
from packet_sniffer.filters import SUPPORTED_PROTOCOLS, PacketFilter
from packet_sniffer.models import ParsedPacket

logger = logging.getLogger(__name__)

MAX_BUFFERED_PACKETS = 2000
QUEUE_POLL_INTERVAL_MS = 75
MAX_EVENTS_PER_TICK = 100


class PacketSnifferApp:
    """Tkinter desktop interface for Packet Sniffer."""

    def __init__(
        self,
        root: tk.Tk,
        initial_interface: Optional[str] = None,
        initial_filter: Optional[PacketFilter] = None,
    ) -> None:
        self.root = root
        self.root.title("Packet Sniffer — Layer 2-4 Network Analyzer")
        self.root.geometry("1120x720")
        self.root.minsize(880, 560)

        self._initial_interface = initial_interface
        self._active_filter = initial_filter or PacketFilter()

        self._event_queue: "queue.Queue[Tuple[str, object]]" = queue.Queue(maxsize=4000)
        self._all_packets: Deque[ParsedPacket] = deque(maxlen=MAX_BUFFERED_PACKETS)
        self._item_to_packet: Dict[str, ParsedPacket] = {}

        self._engine: Optional[PacketSnifferEngine] = None
        self._after_id: Optional[str] = None
        self._closing = False
        self._dropped_ui_events = 0

        self._interfaces: List[InterfaceInfo] = []

        self._configure_styles()
        self._build_variables()
        self._build_layout()
        self._refresh_interfaces(select_initial=True)
        self._sync_filter_inputs()
        self._update_status_initial()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._schedule_queue_poll()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        available = style.theme_names()
        if "clam" in available:
            try:
                style.theme_use("clam")
            except tk.TclError:
                pass
        style.configure("Treeview", rowheight=22)
        style.configure("Banner.TLabel", foreground="#7A3E00", background="#FFF7E6", padding=(8, 4))

    def _build_variables(self) -> None:
        self.interface_var = tk.StringVar()
        self.protocol_var = tk.StringVar(value=self._active_filter.protocol)
        self.ip_filter_var = tk.StringVar()
        self.port_filter_var = tk.StringVar()
        self.autoscroll_var = tk.BooleanVar(value=True)
        self.active_filter_var = tk.StringVar(value="Active Filter: None")
        self.status_var = tk.StringVar(value="Ready")
        self.stats_var = tk.StringVar(
            value="Captured: 0 | Shown: 0 | TCP: 0 | UDP: 0 | ICMP: 0 | ARP: 0"
        )

    def _build_layout(self) -> None:
        outer = ttk.Frame(self.root, padding=8)
        outer.pack(fill=tk.BOTH, expand=True)

        # Responsible-use reminder banner
        banner = ttk.Label(
            outer,
            text=(
                "Authorized Use Only: Capture traffic only on networks you own or "
                "have explicit permission to monitor. Payloads are not stored."
            ),
            style="Banner.TLabel",
            anchor=tk.W,
        )
        banner.pack(fill=tk.X, pady=(0, 6))

        # Capture controls row
        controls = ttk.LabelFrame(outer, text="Capture Controls", padding=6)
        controls.pack(fill=tk.X, pady=(0, 6))

        ttk.Label(controls, text="Interface:").pack(side=tk.LEFT, padx=(0, 4))
        self.interface_combo = ttk.Combobox(
            controls,
            textvariable=self.interface_var,
            width=26,
        )
        self.interface_combo.pack(side=tk.LEFT, padx=(0, 4))

        self.refresh_btn = ttk.Button(
            controls,
            text="Refresh",
            command=self._refresh_interfaces,
        )
        self.refresh_btn.pack(side=tk.LEFT, padx=(0, 10))

        self.start_btn = ttk.Button(
            controls,
            text="Start Capture",
            command=self._start_capture,
        )
        self.start_btn.pack(side=tk.LEFT, padx=(0, 4))

        self.stop_btn = ttk.Button(
            controls,
            text="Stop Capture",
            command=self._stop_capture,
            state=tk.DISABLED,
        )
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.clear_btn = ttk.Button(
            controls,
            text="Clear",
            command=self._clear_packets,
        )
        self.clear_btn.pack(side=tk.LEFT, padx=(0, 12))

        ttk.Checkbutton(
            controls,
            text="Auto-scroll",
            variable=self.autoscroll_var,
        ).pack(side=tk.LEFT)

        # Filter controls row
        filters = ttk.LabelFrame(outer, text="Display Filters", padding=6)
        filters.pack(fill=tk.X, pady=(0, 6))

        ttk.Label(filters, text="Protocol:").pack(side=tk.LEFT, padx=(0, 4))
        self.protocol_combo = ttk.Combobox(
            filters,
            textvariable=self.protocol_var,
            values=SUPPORTED_PROTOCOLS,
            state="readonly",
            width=8,
        )
        self.protocol_combo.pack(side=tk.LEFT, padx=(0, 10))
        self.protocol_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_filters())

        ttk.Label(filters, text="IP / CIDR:").pack(side=tk.LEFT, padx=(0, 4))
        self.ip_entry = ttk.Entry(filters, textvariable=self.ip_filter_var, width=20)
        self.ip_entry.pack(side=tk.LEFT, padx=(0, 10))
        self.ip_entry.bind("<Return>", lambda _e: self._apply_filters())

        ttk.Label(filters, text="Port:").pack(side=tk.LEFT, padx=(0, 4))
        self.port_entry = ttk.Entry(filters, textvariable=self.port_filter_var, width=8)
        self.port_entry.pack(side=tk.LEFT, padx=(0, 10))
        self.port_entry.bind("<Return>", lambda _e: self._apply_filters())

        ttk.Button(filters, text="Apply Filter", command=self._apply_filters).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        ttk.Button(filters, text="Reset", command=self._reset_filters).pack(
            side=tk.LEFT, padx=(0, 12)
        )
        ttk.Label(filters, textvariable=self.active_filter_var).pack(side=tk.LEFT)

        # Split view: packet list (top) + decoded OSI details (bottom)
        paned = ttk.PanedWindow(outer, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True)

        table_frame = ttk.Frame(paned)
        columns = ("no", "time", "iface", "src", "dst", "proto", "len", "info")
        self.tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            selectmode="browse",
        )

        headings = [
            ("no", "No.", 55, tk.E),
            ("time", "Time", 95, tk.W),
            ("iface", "Interface", 85, tk.W),
            ("src", "Source", 180, tk.W),
            ("dst", "Destination", 180, tk.W),
            ("proto", "Protocol", 75, tk.CENTER),
            ("len", "Len", 60, tk.E),
            ("info", "Info", 360, tk.W),
        ]
        for col_id, label, width, anchor in headings:
            self.tree.heading(col_id, text=label)
            self.tree.column(col_id, width=width, minwidth=45, anchor=anchor, stretch=(col_id == "info"))

        self.tree.tag_configure("TCP", background="#EEF6FF", foreground="#111827")
        self.tree.tag_configure("UDP", background="#EEFAF0", foreground="#111827")
        self.tree.tag_configure("ICMP", background="#FFF4E5", foreground="#111827")
        self.tree.tag_configure("ARP", background="#F5F0FF", foreground="#111827")
        self.tree.tag_configure("OTHER", background="#F7F7F7", foreground="#111827")
        self.tree.tag_configure("ERROR", background="#FDECEC", foreground="#7F1D1D")

        y_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", self._on_packet_selected)

        detail_frame = ttk.LabelFrame(
            paned,
            text="Packet Inspector (Decoded Layer 2 / Layer 3 / Layer 4 Headers)",
            padding=4,
        )
        self.detail_text = scrolledtext.ScrolledText(
            detail_frame,
            height=12,
            wrap=tk.NONE,
            font="TkFixedFont",
            state=tk.DISABLED,
        )
        self.detail_text.pack(fill=tk.BOTH, expand=True)

        paned.add(table_frame, weight=3)
        paned.add(detail_frame, weight=2)

        # Status bar
        status_bar = ttk.Frame(outer)
        status_bar.pack(fill=tk.X, pady=(6, 0))
        ttk.Label(status_bar, textvariable=self.status_var, anchor=tk.W).pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )
        ttk.Label(status_bar, textvariable=self.stats_var, anchor=tk.E).pack(
            side=tk.RIGHT
        )

    def _sync_filter_inputs(self) -> None:
        self.protocol_var.set(self._active_filter.protocol)
        if self._active_filter.ip_network is not None:
            net = self._active_filter.ip_network
            text = str(net.network_address) if net.prefixlen == 32 else str(net)
            self.ip_filter_var.set(text)
        else:
            self.ip_filter_var.set("")
        self.port_filter_var.set(
            str(self._active_filter.port) if self._active_filter.port is not None else ""
        )
        self.active_filter_var.set(f"Active Filter: {self._active_filter.describe()}")

    def _update_status_initial(self) -> None:
        if not is_af_packet_supported():
            self.status_var.set(
                "Ready (Preview mode: Linux AF_PACKET raw capture is unavailable on this OS)."
            )
        else:
            self.status_var.set("Ready — Select an interface and click Start Capture.")

    def _refresh_interfaces(self, select_initial: bool = False) -> None:
        self._interfaces = list_network_interfaces()
        choices = [info.display_label for info in self._interfaces]
        choices.append(ALL_INTERFACES_LABEL)
        self.interface_combo["values"] = choices

        current = self.interface_var.get().strip()
        if select_initial and self._initial_interface:
            matched = next(
                (info.display_label for info in self._interfaces if info.name == self._initial_interface),
                self._initial_interface,
            )
            self.interface_var.set(matched)
            return

        if current and current in choices:
            return

        if self._interfaces:
            self.interface_var.set(self._interfaces[0].display_label)
        else:
            self.interface_var.set(ALL_INTERFACES_LABEL)

    def _start_capture(self) -> None:
        if self._engine is not None and self._engine.is_running:
            return

        selected_iface = parse_interface_selection(self.interface_var.get())
        self._dropped_ui_events = 0

        engine = PacketSnifferEngine(
            interface=selected_iface,
            packet_filter=self._active_filter,
            on_packet=self._enqueue_packet,
            on_error=self._enqueue_error,
            on_stopped=self._enqueue_stopped,
            apply_filter_in_engine=False,
        )

        try:
            engine.start()
        except CaptureError as exc:
            logger.warning("Failed to start capture: %s", exc)
            self.status_var.set(f"Error: {exc}")
            messagebox.showerror("Capture Error", str(exc))
            return
        except Exception as exc:  # pragma: no cover - defensive guard
            logger.exception("Unexpected error starting capture: %s", exc)
            self.status_var.set(f"Unexpected error: {exc}")
            messagebox.showerror("Unexpected Error", str(exc))
            return

        self._engine = engine
        self._set_capturing_state(True)
        iface_desc = selected_iface or ALL_INTERFACES_LABEL
        self.status_var.set(f"Capturing on {iface_desc}...")

    def _stop_capture(self) -> None:
        if self._engine is None:
            return
        self.stop_btn.configure(state=tk.DISABLED)
        self.status_var.set("Stopping capture...")
        self._engine.stop(wait=True, timeout=2.0)
        self._set_capturing_state(False)
        self.status_var.set("Capture stopped.")

    def _set_capturing_state(self, capturing: bool) -> None:
        if capturing:
            self.start_btn.configure(state=tk.DISABLED)
            self.stop_btn.configure(state=tk.NORMAL)
            self.interface_combo.configure(state=tk.DISABLED)
            self.refresh_btn.configure(state=tk.DISABLED)
        else:
            self.start_btn.configure(state=tk.NORMAL)
            self.stop_btn.configure(state=tk.DISABLED)
            self.interface_combo.configure(state=tk.NORMAL)
            self.refresh_btn.configure(state=tk.NORMAL)

    def _clear_packets(self) -> None:
        self._all_packets.clear()
        self._item_to_packet.clear()
        self._dropped_ui_events = 0
        for item_id in self.tree.get_children():
            self.tree.delete(item_id)
        if self._engine is not None:
            self._engine.reset_stats()
        self._set_detail_text("")
        self._update_stats_label()

    def _apply_filters(self) -> None:
        try:
            new_filter = PacketFilter.from_strings(
                protocol=self.protocol_var.get(),
                ip_text=self.ip_filter_var.get(),
                port_text=self.port_filter_var.get(),
            )
        except ValueError as exc:
            messagebox.showwarning("Invalid Filter", str(exc))
            return

        self._active_filter = new_filter
        self.active_filter_var.set(f"Active Filter: {new_filter.describe()}")
        if self._engine is not None:
            self._engine.update_filter(new_filter)
        self._rebuild_table_from_buffer()

    def _reset_filters(self) -> None:
        self._active_filter = PacketFilter()
        self._sync_filter_inputs()
        if self._engine is not None:
            self._engine.update_filter(self._active_filter)
        self._rebuild_table_from_buffer()

    def _rebuild_table_from_buffer(self) -> None:
        self._item_to_packet.clear()
        for item_id in self.tree.get_children():
            self.tree.delete(item_id)

        for packet in self._all_packets:
            if self._active_filter.matches(packet):
                self._insert_packet_row(packet)

        self._set_detail_text("")
        self._update_stats_label()
        if self.autoscroll_var.get():
            children = self.tree.get_children()
            if children:
                self.tree.see(children[-1])

    def _enqueue_packet(self, packet: ParsedPacket) -> None:
        try:
            self._event_queue.put_nowait(("packet", packet))
        except queue.Full:
            self._dropped_ui_events += 1

    def _enqueue_error(self, exc: Exception) -> None:
        try:
            self._event_queue.put_nowait(("error", exc))
        except queue.Full:
            pass

    def _enqueue_stopped(self) -> None:
        try:
            self._event_queue.put_nowait(("stopped", None))
        except queue.Full:
            pass

    def _schedule_queue_poll(self) -> None:
        if not self._closing:
            self._after_id = self.root.after(QUEUE_POLL_INTERVAL_MS, self._process_events)

    def _process_events(self) -> None:
        if self._closing:
            return

        processed = 0
        added_rows = False

        while processed < MAX_EVENTS_PER_TICK:
            try:
                event_type, payload = self._event_queue.get_nowait()
            except queue.Empty:
                break

            processed += 1
            if event_type == "packet":
                packet = payload
                assert isinstance(packet, ParsedPacket)
                self._all_packets.append(packet)
                if self._active_filter.matches(packet):
                    self._insert_packet_row(packet)
                    added_rows = True
            elif event_type == "error":
                exc = payload
                self._set_capturing_state(False)
                self.status_var.set(f"Capture error: {exc}")
                messagebox.showerror("Capture Error", str(exc))
            elif event_type == "stopped":
                if self._engine is None or not self._engine.is_running:
                    self._set_capturing_state(False)

        if added_rows:
            self._trim_tree_rows()
            if self.autoscroll_var.get():
                children = self.tree.get_children()
                if children:
                    self.tree.see(children[-1])
            self._update_stats_label()
        elif processed > 0:
            self._update_stats_label()

        self._schedule_queue_poll()

    def _insert_packet_row(self, packet: ParsedPacket) -> None:
        tag = self._row_tag(packet)
        item_id = self.tree.insert(
            "",
            tk.END,
            values=(
                packet.number,
                packet.formatted_time,
                packet.interface,
                packet.src_endpoint,
                packet.dst_endpoint,
                packet.protocol_label,
                packet.frame_length,
                packet.summary,
            ),
            tags=(tag,),
        )
        self._item_to_packet[item_id] = packet

    def _trim_tree_rows(self) -> None:
        children = self.tree.get_children()
        excess = len(children) - MAX_BUFFERED_PACKETS
        if excess > 0:
            for item_id in children[:excess]:
                self.tree.delete(item_id)
                self._item_to_packet.pop(item_id, None)

    def _row_tag(self, packet: ParsedPacket) -> str:
        if packet.parse_error:
            return "ERROR"
        if packet.tcp is not None:
            return "TCP"
        if packet.udp is not None:
            return "UDP"
        if packet.icmp is not None:
            return "ICMP"
        if packet.arp is not None:
            return "ARP"
        return "OTHER"

    def _on_packet_selected(self, _event: object) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        packet = self._item_to_packet.get(selection[0])
        if packet is not None:
            self._set_detail_text(packet.format_detail())

    def _set_detail_text(self, content: str) -> None:
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)
        if content:
            self.detail_text.insert("1.0", content)
        self.detail_text.configure(state=tk.DISABLED)

    def _update_stats_label(self) -> None:
        if self._engine is not None:
            stats = self._engine.get_stats()
            captured = stats.total_received
            counts = stats.protocol_counts
            tcp = counts.get("TCP", 0)
            udp = counts.get("UDP", 0)
            icmp = counts.get("ICMP", 0)
            arp = counts.get("ARP", 0)
        else:
            captured = len(self._all_packets)
            tcp = sum(1 for p in self._all_packets if p.tcp is not None)
            udp = sum(1 for p in self._all_packets if p.udp is not None)
            icmp = sum(1 for p in self._all_packets if p.icmp is not None)
            arp = sum(1 for p in self._all_packets if p.arp is not None)

        shown = len(self.tree.get_children())
        drop_note = f" | UI Dropped: {self._dropped_ui_events}" if self._dropped_ui_events else ""
        self.stats_var.set(
            f"Captured: {captured} | Shown: {shown} | "
            f"TCP: {tcp} | UDP: {udp} | ICMP: {icmp} | ARP: {arp}{drop_note}"
        )

    def _on_close(self) -> None:
        self._closing = True
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None

        if self._engine is not None and self._engine.is_running:
            self._engine.stop(wait=True, timeout=2.0)

        self.root.destroy()


def launch_gui(
    interface: Optional[str] = None,
    packet_filter: Optional[PacketFilter] = None,
) -> int:
    """Launch the Tkinter GUI application and return an exit status code."""
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        logger.error("Unable to initialize Tkinter GUI (%s)", exc)
        print(
            f"Error: Unable to start graphical interface ({exc}).\n"
            "If running over SSH or without an X11/Wayland display, use '--cli' mode instead."
        )
        return 1

    PacketSnifferApp(root, initial_interface=interface, initial_filter=packet_filter)
    root.mainloop()
    return 0

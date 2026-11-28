"""GTK presentation for nearby Wi-Fi access points and channel estimates.

The plotting helpers are deliberately GTK-free so their geometry can be checked
without a display server. The scan records live only in this view's memory.
"""
from __future__ import annotations

from dataclasses import dataclass
import time

from .i18n import _
from .wifi_channels import channel_for_frequency, classify_frequency, score_channels
from .wifi_scan import AccessPoint, NetworkManagerWifi, WifiSnapshot


BANDS = ("2.4 GHz", "5 GHz", "6 GHz")
BAND_RANGES = {
    "2.4 GHz": (2400.0, 2500.0),
    "5 GHz": (5000.0, 5900.0),
    "6 GHz": (5925.0, 7125.0),
}


@dataclass(frozen=True)
class PlotRegion:
    left: float
    top: float
    right: float
    bottom: float


def plot_region(width: float, height: float, *, left: float = 58,
                right: float = 18, top: float = 28, bottom: float = 42) -> PlotRegion:
    """Return a non-inverted chart rectangle for any allocated drawing size."""
    width, height = max(1.0, float(width)), max(1.0, float(height))
    left = min(max(0.0, left), width - 1.0)
    right = min(max(left + 1.0, width - right), width)
    top = min(max(0.0, top), height - 1.0)
    bottom = min(max(top + 1.0, height - bottom), height)
    return PlotRegion(left, top, right, bottom)


def plot_x(frequency_mhz: float, band: str, region: PlotRegion) -> float:
    """Map a frequency to the chart, clamping points at the band edges."""
    low, high = BAND_RANGES[band]
    fraction = max(0.0, min(1.0, (float(frequency_mhz) - low) / (high - low)))
    return region.left + fraction * (region.right - region.left)


def plot_y(strength_percent: float, region: PlotRegion) -> float:
    """Map NetworkManager signal percent (0–100) to a vertical pixel."""
    strength = max(0.0, min(100.0, float(strength_percent)))
    return region.bottom - strength / 100.0 * (region.bottom - region.top)


def frequency_ticks(band: str) -> tuple[int, ...]:
    """Return actual primary-channel center frequencies for readable ticks."""
    channels = {
        "2.4 GHz": (1, 6, 11, 13),
        "5 GHz": (36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157, 165),
        "6 GHz": tuple(range(1, 234, 32)) + (233,),
    }[band]
    frequencies = []
    for channel in channels:
        if band == "2.4 GHz":
            frequency = 2407 + 5 * channel
        elif band == "5 GHz":
            frequency = 5000 + 5 * channel
        else:
            frequency = 5950 + 5 * channel
        if BAND_RANGES[band][0] <= frequency <= BAND_RANGES[band][1]:
            frequencies.append(frequency)
    return tuple(frequencies)


def footprint_geometry(frequency_mhz: float, strength_percent: float,
                       band: str, region: PlotRegion,
                       width_mhz: float = 20.0) -> tuple[float, float, float, float]:
    """Return the clipped triangular 20 MHz footprint (x0, x1, peak, base)."""
    half_width = max(0.0, float(width_mhz)) / 2.0
    x0 = plot_x(frequency_mhz - half_width, band, region)
    x1 = plot_x(frequency_mhz + half_width, band, region)
    return x0, max(x0 + 1.0, x1), plot_y(strength_percent, region), region.bottom


try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import GLib, Gtk
except (ImportError, ValueError):  # permit use of the pure helpers without GTK
    Gtk = GLib = None


if Gtk is not None:
    class _BandGraph(Gtk.DrawingArea):
        COLORS = (
            (0.14, 0.40, 0.72), (0.78, 0.34, 0.20), (0.20, 0.57, 0.43),
            (0.56, 0.35, 0.72), (0.78, 0.55, 0.12), (0.13, 0.57, 0.65),
            (0.76, 0.27, 0.48), (0.42, 0.49, 0.22), (0.34, 0.40, 0.56),
            (0.60, 0.40, 0.24),
        )

        def __init__(self, band: str):
            super().__init__()
            self.band = band
            self.access_points: tuple[AccessPoint, ...] = ()
            self.selected_key = ("", 0)
            self.set_size_request(620, 280)
            self.set_hexpand(True)
            self.set_vexpand(True)
            self.get_accessible().set_name(_("{band} Wi-Fi channel and signal chart").format(
                band=band))
            self.connect("draw", self._draw)

        def update(self, access_points, selected_key=("", 0)):
            self.access_points = tuple(access_points)
            self.selected_key = selected_key
            self.queue_draw()

        @classmethod
        def _color(cls, point: AccessPoint):
            key = point.identity or point.bssid or f"{point.ssid}:{point.frequency_mhz}"
            return cls.COLORS[sum((i + 1) * ord(c) for i, c in enumerate(key)) % len(cls.COLORS)]

        def _draw(self, _widget, cr):
            width = max(1, self.get_allocated_width())
            height = max(1, self.get_allocated_height())
            region = plot_region(width, height)
            style = self.get_style_context()
            fg = style.get_color(Gtk.StateFlags.NORMAL)
            cr.set_source_rgb(fg.red, fg.green, fg.blue)
            cr.select_font_face("Sans")
            cr.set_font_size(10)

            # Percent is the measurement exposed by NetworkManager; no dBm is inferred.
            for percent in (0, 25, 50, 75, 100):
                y = plot_y(percent, region)
                cr.set_source_rgba(fg.red, fg.green, fg.blue, .16)
                cr.set_line_width(1)
                cr.move_to(region.left, y)
                cr.line_to(region.right, y)
                cr.stroke()
                cr.set_source_rgb(fg.red, fg.green, fg.blue)
                cr.move_to(8, y + 4)
                cr.show_text(str(percent))

            for frequency in frequency_ticks(self.band):
                x = plot_x(frequency, self.band, region)
                cr.set_source_rgba(fg.red, fg.green, fg.blue, .18)
                cr.move_to(x, region.top)
                cr.line_to(x, region.bottom)
                cr.stroke()
                cr.set_source_rgb(fg.red, fg.green, fg.blue)
                cr.move_to(max(0, min(x - 14, width - 32)), region.bottom + 16)
                info = channel_for_frequency(frequency)
                cr.show_text(str(info.channel) if info else str(frequency))
            cr.set_font_size(10)
            cr.move_to(region.left, 14)
            cr.show_text(_("Signal strength (%)"))
            axis_label = _("Channel")
            cr.move_to(max(region.left, (width - len(axis_label) * 6.0) / 2), height - 7)
            cr.show_text(axis_label)

            # Each AP's 20 MHz width is illustrative, centered on its reported
            # primary frequency. The actual bonded-channel center is unknown.
            points = [point for point in self.access_points
                      if classify_frequency(point.frequency_mhz) == self.band]
            for point in points:
                x0, x1, peak, base = footprint_geometry(
                    point.plot_center_mhz, point.strength, self.band, region,
                    point.plot_width_mhz)
                center = (x0 + x1) / 2.0
                r, g, b = self._color(point)
                selected = _access_point_selected(point, self.selected_key)
                cr.move_to(x0, base)
                cr.line_to(center, peak)
                cr.line_to(x1, base)
                cr.close_path()
                cr.set_source_rgba(r, g, b, .31 if selected else .17)
                cr.fill_preserve()
                cr.set_source_rgba(r, g, b, .95 if selected else .72)
                cr.set_line_width(2.6 if selected else 1.4)
                cr.stroke()
                cr.set_source_rgb(r, g, b)
                cr.set_font_size(9)
                label = _short_label(point.ssid, 14)
                cr.move_to(max(region.left, min(center - len(label) * 2.4,
                                                 region.right - len(label) * 4.8)),
                           max(region.top + 10, peak - 5))
                cr.show_text(label)
            return False


    class WifiPage(Gtk.Box):
        """Nearby AP channel map with an accessible, keyboard-selectable AP table."""

        _MODEL_COLUMNS = (str, str, str, str, str, str, str, str)

        def __init__(self, provider=None):
            super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
            self.provider = provider or NetworkManagerWifi()
            self.snapshot = WifiSnapshot("unavailable")
            self._refreshing = False
            self._band_pages: dict[str, tuple[_BandGraph, Gtk.Label]] = {}
            self._band_widgets = {}
            self._six_page_present = False
            self.get_style_context().add_class("page-content")

            controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            title = Gtk.Label(label=_("Nearby Wi-Fi networks"), xalign=0)
            title.get_style_context().add_class("scan-status")
            controls.pack_start(title, True, True, 0)
            self.refresh_button = Gtk.Button(label=_("Refresh"))
            self.refresh_button.get_style_context().add_class("suggested-action")
            self.refresh_button.set_tooltip_text(_(
                "Request a fresh Wi-Fi scan from NetworkManager; system authorization may be requested."))
            self.refresh_button.connect("clicked", self.refresh)
            controls.pack_start(self.refresh_button, False, False, 0)
            self.pack_start(controls, False, False, 0)

            self.status_label = Gtk.Label(xalign=0, wrap=True, selectable=True)
            self.status_label.get_style_context().add_class("scan-status")
            self.pack_start(self.status_label, False, False, 0)
            self.caveat = Gtk.Label(
                label=_("Channel footprints use the reported bandwidth, or 20 MHz if unknown, and are "
                        "centered on an inferred standard block when possible. Otherwise the primary "
                        "frequency is used because the bonded-channel center is not reported here."),
                xalign=0, wrap=True)
            self.pack_start(self.caveat, False, False, 0)

            self.notebook = Gtk.Notebook()
            self.notebook.set_hexpand(True)
            self.notebook.set_vexpand(True)
            for band in BANDS:
                graph = _BandGraph(band)
                page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
                page.pack_start(graph, True, True, 0)
                estimate = Gtk.Label(xalign=0, wrap=True, selectable=True)
                estimate.get_style_context().add_class("scan-status")
                page.pack_start(estimate, False, False, 0)
                estimate_note = Gtk.Label(
                    label=_("Estimate uses only APs received by this adapter at this location and "
                            "weights overlap by reported signal percent. The connected AP is shown but "
                            "excluded from this estimate. DFS candidates are marked. It does not measure airtime, "
                            "noise, or signals not decoded, and it does not configure the router. "
                            "Channel availability depends on router support and local regulations; "
                            "check the router settings."), xalign=0, wrap=True)
                page.pack_start(estimate_note, False, False, 0)
                tab = Gtk.Label(label=_(band))
                self._band_widgets[band] = (page, tab)
                if band != "6 GHz":
                    self.notebook.append_page(page, tab)
                else:
                    page.set_no_show_all(True)
                self._band_pages[band] = graph, estimate
            self._rows = Gtk.ListStore(*self._MODEL_COLUMNS)
            for index in (3, 4, 5, 6):
                self._rows.set_sort_func(index, _numeric_column_sort, index)
            self.tree = Gtk.TreeView(model=self._rows)
            self.tree.set_headers_visible(True)
            self.tree.set_rules_hint(True)
            self.tree.get_accessible().set_name(_("Nearby Wi-Fi access points"))
            self.tree.get_selection().set_mode(Gtk.SelectionMode.SINGLE)
            self.tree.get_selection().connect("changed", self._selection_changed)
            for index, title in ((1, _("SSID")), (2, _("BSSID")), (7, _("Band")),
                                 (3, _("Channel")), (4, _("Frequency (MHz)")),
                                 (5, _("Signal (%)")), (6, _("Bandwidth (MHz)"))):
                renderer = Gtk.CellRendererText()
                column = Gtk.TreeViewColumn(title, renderer, text=index)
                column.set_resizable(True)
                column.set_sort_column_id(index)
                self.tree.append_column(column)
            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_min_content_height(145)
            scrolled.add(self.tree)
            scrolled.get_accessible().set_name(_("Access point table; select a row to highlight its chart trace"))
            self.pack_start(scrolled, False, True, 0)
            self.pack_start(self.notebook, True, True, 0)

            # Read only NetworkManager's existing cache at startup; no scan request.
            self._start_read(refresh=False)

        def refresh(self, *_args):
            if self._refreshing:
                return
            self._start_read(refresh=True)

        def _start_read(self, *, refresh: bool):
            self._refreshing = True
            self.refresh_button.set_sensitive(False)
            self.status_label.set_text(_("Reading nearby Wi-Fi access points…") if not refresh
                                       else _("Requesting a Wi-Fi scan…"))

            def read_in_background():
                try:
                    snapshot = self.provider.refresh() if refresh else self.provider.read()
                except Exception as exc:  # defensive for injected providers
                    snapshot = WifiSnapshot("refresh-error" if refresh else "unavailable",
                                            stale=True, error=str(exc))
                GLib.idle_add(self._apply_snapshot, snapshot)

            import threading
            threading.Thread(target=read_in_background, daemon=True,
                             name="landiscovery-wifi-refresh").start()

        def _apply_snapshot(self, snapshot: WifiSnapshot):
            self._refreshing = False
            self.refresh_button.set_sensitive(True)
            self.snapshot = snapshot
            previous_key = self._selected_key()
            self._rows.clear()
            for point in snapshot.access_points:
                info = channel_for_frequency(point.frequency_mhz)
                channel = str(info.channel) if info else "—"
                band = info.band if info else _("Unknown")
                ssid = point.ssid + (" · " + _("Connected") if point.connected else "")
                self._rows.append((point.selection_key[0], ssid, point.bssid or "—", channel,
                                   str(point.frequency_mhz), f"{point.strength}%",
                                   str(point.bandwidth_mhz) if point.bandwidth_mhz else "—", band))
            has_six_ghz = any(classify_frequency(ap.frequency_mhz) == "6 GHz"
                              for ap in snapshot.access_points)
            if has_six_ghz and not self._six_page_present:
                page, tab = self._band_widgets["6 GHz"]
                page.set_no_show_all(False)
                self.notebook.append_page(page, tab)
                page.show_all()
                self._six_page_present = True
            elif not has_six_ghz and self._six_page_present:
                page, _tab = self._band_widgets["6 GHz"]
                self.notebook.remove_page(self.notebook.page_num(page))
                self._six_page_present = False
            preferred_key = _preferred_selection(snapshot.access_points, previous_key)
            if preferred_key is not None:
                self._select_key(preferred_key)
            selected = self._selected_key()
            for band, (graph, estimate) in self._band_pages.items():
                graph.update(snapshot.access_points, selected)
                estimate.set_text(_channel_estimate(snapshot.access_points, band))
            # Start on the band the adapter actually received most APs from,
            # so the first graph is useful even when another band is empty.
            if selected == ("", 0):
                counts = {band: sum(classify_frequency(ap.frequency_mhz) == band
                                    for ap in snapshot.access_points)
                          for band in BANDS}
                populated = max(BANDS, key=lambda band: counts[band])
                if counts[populated]:
                    page_number = self.notebook.page_num(self._band_widgets[populated][0])
                    if page_number >= 0:
                        self.notebook.set_current_page(page_number)
            self.status_label.set_text(_snapshot_message(snapshot))
            return False

        def _selected_key(self):
            model, tree_iter = self.tree.get_selection().get_selected()
            return (model[tree_iter][0], int(model[tree_iter][4])) if tree_iter is not None else ("", 0)

        def _select_key(self, key):
            for row in self._rows:
                if row[0] == key[0] and int(row[4]) == key[1]:
                    self.tree.get_selection().select_iter(row.iter)
                    return True
            return False

        def _selection_changed(self, selection):
            model, tree_iter = selection.get_selected()
            selected = (model[tree_iter][0], int(model[tree_iter][4])) if tree_iter is not None else ("", 0)
            point = next((ap for ap in self.snapshot.access_points
                          if ap.selection_key == selected), None)
            if point:
                band = classify_frequency(point.frequency_mhz)
                if band in BANDS:
                    page, _tab = self._band_widgets[band]
                    page_number = self.notebook.page_num(page)
                    if page_number >= 0:
                        self.notebook.set_current_page(page_number)
            for graph, _estimate in self._band_pages.values():
                graph.selected_key = selected
                graph.queue_draw()

else:
    class WifiPage:  # pragma: no cover - depends on optional system GTK packages
        def __init__(self, *args, **kwargs):
            raise RuntimeError("GTK 3 is required to create the Wi-Fi page")


def _snapshot_message(snapshot: WifiSnapshot) -> str:
    interface = _("Interface: {name}").format(name=snapshot.interface) if snapshot.interface else ""
    messages = {
        "refreshed": _("Nearby APs updated by a fresh NetworkManager scan."),
        "available": _("Nearby APs are read from NetworkManager's cache; refresh requests a new scan."),
        "no-access-points": _("No nearby access points are present in the current cache."),
        "no-interface": _("No Wi-Fi interface was found."),
        "unavailable": _("NetworkManager Wi-Fi data is unavailable."),
        "refresh-error": _("Refresh failed; showing the last cached results."),
    }
    text = messages.get(snapshot.status, _("Wi-Fi data unavailable."))
    if snapshot.stale:
        text += " " + _("The displayed cache may be stale.")
        age = _scan_age_seconds(snapshot.last_scan)
        if age is not None:
            if age < 60:
                text += " " + _("Last completed scan: about {age} seconds ago.").format(age=age)
            else:
                text += " " + _("Last completed scan: about {age} minutes ago.").format(age=age // 60)
    if snapshot.error:
        if snapshot.error in {
                "NetworkManager requires system authorization to scan Wi-Fi.",
                "NetworkManager cannot scan Wi-Fi right now; wait briefly and try again.",
                "NetworkManager did not complete the Wi-Fi scan before the timeout."}:
            text += " " + _(snapshot.error)
        else:
            text += " " + _("Wi-Fi scan failed: {error}").format(error=snapshot.error)
    return " · ".join(part for part in (text, interface) if part)


def _channel_estimate(access_points: tuple[AccessPoint, ...], band: str) -> str:
    band_points = [ap for ap in access_points
                   if classify_frequency(ap.frequency_mhz) == band]
    if not band_points:
        return _("No APs from this band were received here; there is no local channel estimate.")
    observed = [(ap.frequency_mhz, ap.strength, ap.plot_width_mhz)
                for ap in band_points if not ap.connected]
    if not observed:
        return _("Only the connected AP was received in this band; there is no neighboring-channel estimate.")
    estimates = score_channels(observed, band=band)
    if all(item.tied for item in estimates):
        return _("All candidate channels have the same estimated overlap.")
    lowest = ([item for item in estimates if item.tied] if any(item.tied for item in estimates)
              else [min(estimates, key=lambda item: item.score)])
    channels = [str(item.channel) + (_(" (DFS)") if item.dfs else "") for item in lowest]
    tie = len(channels) > 1
    suffix = _(" (tie)") if tie else ""
    return _("Lowest estimated overlap: channel(s) {channels}{suffix}").format(
        channels=", ".join(channels), suffix=suffix)


def _short_label(text: str, limit: int) -> str:
    text = "".join(ch if ch.isprintable() else "\uFFFD" for ch in text)
    return text if len(text) <= limit else text[:max(1, limit - 1)] + "…"


def _scan_age_seconds(last_scan: int | None) -> int | None:
    """Translate NetworkManager's CLOCK_BOOTTIME millisecond timestamp to age."""
    if last_scan is None or last_scan <= 0:
        return None
    clock = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)
    return max(0, int(time.clock_gettime(clock) - last_scan / 1_000))


def _preferred_selection(access_points: tuple[AccessPoint, ...], current_key):
    keys = {ap.selection_key for ap in access_points}
    if current_key in keys:
        return current_key
    connected = next((ap for ap in access_points if ap.connected), None)
    return connected.selection_key if connected else None


def _access_point_selected(point: AccessPoint, selected_key) -> bool:
    return point.selection_key == selected_key


def _numeric_sort_key(value: str) -> int:
    try:
        return int(str(value).rstrip("%"))
    except (TypeError, ValueError):
        return -1


def _numeric_column_sort(model, iter_a, iter_b, column):
    left = _numeric_sort_key(model.get_value(iter_a, column))
    right = _numeric_sort_key(model.get_value(iter_b, column))
    return (left > right) - (left < right)

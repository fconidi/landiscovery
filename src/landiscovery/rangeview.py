"""GTK view and exact geometry helpers for CIDR target ranges."""
from __future__ import annotations

import ipaddress

from .range_model import RangeAnalysis, RangeGroup


def format_group_bounds(group: RangeGroup) -> str:
    address = ipaddress.IPv4Address if group.version == 4 else ipaddress.IPv6Address
    return f"{address(group.start)} — {address(group.end_exclusive - 1)}"


def bar_geometry(group: RangeGroup, start: int, end_exclusive: int, width: int,
                 left: int = 8, right: int = 8, minimum: int = 3) -> tuple[int, int]:
    """Return an integer pixel span for an address interval inside a group.

    Integer arithmetic keeps IPv6 endpoints exact until the final pixel. Very
    small ranges remain visible as a marker; the accompanying table retains
    their exact prefix and endpoints.
    """
    width = max(1, int(width))
    left = max(0, min(int(left), width - 1))
    right = max(0, min(int(right), width - left - 1))
    usable = max(1, width - left - right)
    span = max(1, group.end_exclusive - group.start)
    x0 = left + (start - group.start) * usable // span
    x1 = left + (end_exclusive - group.start) * usable // span
    x0 = max(left, min(x0, left + usable - 1))
    x1 = max(x0 + 1, min(x1, left + usable))
    if x1 - x0 < minimum:
        center = (x0 + x1) // 2
        x0 = max(left, min(center - minimum // 2, left + usable - minimum))
        x1 = min(left + usable, x0 + minimum)
    return x0, max(1, x1 - x0)


try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk
except ImportError:  # pure geometry remains available without GTK
    Gtk = None


if Gtk is not None:
    class RangeGraph(Gtk.DrawingArea):
        """Cairo chart paired with the dialog's accessible text table."""

        ROW_HEIGHT = 26
        GROUP_GAP = 22

        def __init__(self, analysis: RangeAnalysis, version: int, selected=None):
            super().__init__()
            self.analysis = analysis
            self.selected = selected
            self.duplicate_counts = {index: len(members)
                                     for members in analysis.duplicate_groups
                                     for index in members}
            self.contained_indices = {edge.child_index
                                      for edge in analysis.containments}
            self.groups = [group for group in analysis.groups
                           if group.version == version]
            height = max(150, 20 + sum(
                self.GROUP_GAP + max(1, len(group.occurrence_indices)) * self.ROW_HEIGHT + 4
                for group in self.groups))
            self.set_size_request(620, height)
            self.set_hexpand(True)
            self.connect("draw", self._draw)

        def set_selected(self, index):
            self.selected = index
            self.queue_draw()

        def _occurrence(self, index):
            return self.analysis.occurrences[index]

        def _duplicate_count(self, index):
            return self.duplicate_counts.get(index, 1)

        def _draw(self, _widget, cr):
            width = max(1, self.get_allocated_width())
            style = self.get_style_context()
            fg = style.get_color(Gtk.StateFlags.NORMAL)
            cr.set_source_rgba(fg.red, fg.green, fg.blue, 0.035)
            cr.paint()
            label_width = min(245, max(150, int(width * .31)))
            bar_left = label_width
            bar_right = width - 12
            row_y = 12
            cr.select_font_face("Sans")
            cr.set_font_size(11)
            for group in self.groups:
                group_height = self.GROUP_GAP + max(
                    1, len(group.occurrence_indices)) * self.ROW_HEIGHT
                cr.set_source_rgba(fg.red, fg.green, fg.blue, .055)
                cr.rectangle(6, row_y, max(1, width - 12), group_height - 4)
                cr.fill()
                heading = format_group_bounds(group)
                cr.set_source_rgb(fg.red, fg.green, fg.blue)
                cr.set_font_size(12)
                cr.move_to(12, row_y + 16)
                cr.show_text(_ellipsize(heading, 34))
                cr.set_font_size(10)
                span_top = row_y + self.GROUP_GAP
                for local_row, index in enumerate(group.occurrence_indices):
                    item = self._occurrence(index)
                    y = span_top + local_row * self.ROW_HEIGHT
                    x, available = bar_geometry(
                        group, item.start, item.end_exclusive,
                        max(1, bar_right - bar_left), left=0, right=0, minimum=3)
                    x += bar_left
                    count = self._duplicate_count(index)
                    is_contained = index in self.contained_indices
                    if is_contained:
                        color = (.72, .43, .06)
                    else:
                        color = (.14, .40, .72)
                    if self.selected == index:
                        cr.set_source_rgba(.93, .66, .14, .20)
                        cr.rectangle(8, y - 9, max(1, width - 16), self.ROW_HEIGHT - 1)
                        cr.fill()
                    cr.set_source_rgb(fg.red, fg.green, fg.blue)
                    label = f"{index + 1}. {item.network}"
                    if count > 1:
                        label += f"  ×{count}"
                    cr.move_to(12, y + 7)
                    cr.show_text(_ellipsize(label, 36))
                    cr.set_source_rgb(*color)
                    cr.rectangle(x, y - 3, available, 12)
                    cr.fill_preserve()
                    cr.set_source_rgb(fg.red, fg.green, fg.blue)
                    cr.set_line_width(1)
                    cr.stroke()
                    if count > 1:
                        # A second outline denotes repeated input without relying
                        # on color; exact occurrences are also listed in the table.
                        cr.rectangle(x + 2, y - 1, max(1, available - 4), 8)
                        cr.stroke()
                row_y += group_height + 4
            return False

def _ellipsize(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:max(1, limit - 1)] + "…"

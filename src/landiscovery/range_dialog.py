"""Dialog that presents target CIDR relationships and their address ranges."""
from __future__ import annotations

import ipaddress

from .i18n import _
from .range_model import analyze_ranges
from .rangeview import RangeGraph
from .targets import TargetError


def show_range_dialog(parent, text: str) -> None:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, Pango

    dialog = Gtk.Dialog(title=_("Target range overlaps"), transient_for=parent,
                        modal=True)
    dialog.add_button(_("Close"), Gtk.ResponseType.CLOSE)
    dialog.set_default_size(900, 640)
    dialog.set_resizable(True)
    content = dialog.get_content_area()
    content.set_spacing(10)
    content.set_border_width(12)
    initial_page = None

    if not text.strip():
        message = Gtk.Label(label=_("Enter one or more IP ranges to visualize"),
                            xalign=0, wrap=True)
        content.pack_start(message, False, False, 0)
    else:
        try:
            analysis = analyze_ranges(text)
        except TargetError as exc:
            message = Gtk.Label(label=_target_error_text(str(exc)), xalign=0, wrap=True)
            message.set_line_wrap(True)
            message.get_style_context().add_class("scan-status")
            content.pack_start(message, False, False, 0)
        else:
            overlap_found = bool(analysis.duplicate_groups or analysis.containments)
            summary_text = (_("Overlapping target ranges detected") if overlap_found
                            else _("No overlapping targets"))
            summary = Gtk.Label(label=summary_text, xalign=0, wrap=True)
            summary.get_style_context().add_class("scan-status")
            content.pack_start(summary, False, False, 0)
            scale_note = Gtk.Label(
                label=_("Each address group uses its own scale; tiny ranges appear as markers."),
                xalign=0, wrap=True)
            content.pack_start(scale_note, False, False, 0)

            rows = Gtk.ListStore(int, str, str, str, str)
            duplicate_members = {}
            for members in analysis.duplicate_groups:
                for member in members:
                    duplicate_members[member] = members
            parent_by_child = {edge.child_index: edge.parent_index
                               for edge in analysis.containments}
            children_by_parent = {}
            for edge in analysis.containments:
                children_by_parent.setdefault(edge.parent_index, []).append(
                    edge.child_index)
            adjacent_by_index = {}
            for left, right in analysis.adjacent_pairs:
                adjacent_by_index.setdefault(left, []).append(right)
                adjacent_by_index.setdefault(right, []).append(left)

            for index, item in enumerate(analysis.occurrences):
                relationships = []
                duplicate_group = duplicate_members.get(index)
                if duplicate_group:
                    if index == duplicate_group[0]:
                        relationships.append(_("Repeated in {n} entries").format(
                            n=len(duplicate_group)))
                    else:
                        relationships.append(_("Duplicate of target #{n}").format(
                            n=duplicate_group[0] + 1))
                parent_index = parent_by_child.get(index)
                if parent_index is not None:
                    relationships.append(_("Inside {network}").format(
                        network=analysis.occurrences[parent_index].network))
                children = children_by_parent.get(index, [])
                if children:
                    relationships.append(_("Contains {n} selected range(s)").format(
                        n=len(children)))
                adjacent = adjacent_by_index.get(index, [])
                if adjacent:
                    relationships.append(_("Adjacent to target #{n} (no overlap)").format(
                        n=adjacent[0] + 1))
                if not relationships:
                    relationships.append(_("No overlap"))
                try:
                    interface = ipaddress.ip_interface(item.raw)
                    normalized = ("Host bits normalized" if
                                  interface.ip != item.network.network_address else "")
                except ValueError:
                    normalized = ""
                detail = "; ".join(relationships)
                if normalized:
                    detail += f" · {_(normalized)}"
                interval = (f"{item.network.network_address} — "
                            f"{item.network.broadcast_address}")
                rows.append((index, f"#{index + 1}  {item.raw}", str(item.network),
                             interval, detail))

            tree = Gtk.TreeView(model=rows)
            tree.set_headers_visible(True)
            tree.get_accessible().set_name(_("Target range relationships"))
            for column_index, title in enumerate(
                    (_("Input"), _("Canonical network"), _("Address interval"),
                     _("Relationship"))):
                renderer = Gtk.CellRendererText()
                if column_index == 3:
                    renderer.set_property("wrap-mode", Pango.WrapMode.WORD_CHAR)
                    renderer.set_property("wrap-width", 300)
                column = Gtk.TreeViewColumn(title, renderer, text=column_index + 1)
                column.set_resizable(True)
                column.set_expand(column_index == 3)
                tree.append_column(column)
            table_scroll = Gtk.ScrolledWindow()
            table_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            table_scroll.set_min_content_height(150)
            table_scroll.add(tree)
            content.pack_start(table_scroll, True, True, 0)

            versions = sorted({item.version for item in analysis.occurrences})
            notebook = Gtk.Notebook() if len(versions) > 1 else None
            graphs = {}
            for version in versions:
                graph = RangeGraph(analysis, version)
                graph.get_accessible().set_name(
                    _("IPv{version} address range chart").format(version=version))
                graphs[version] = graph
                graph_scroll = Gtk.ScrolledWindow()
                graph_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
                graph_scroll.set_min_content_height(220)
                graph_scroll.add(graph)
                if notebook:
                    notebook.append_page(graph_scroll,
                                         Gtk.Label(label=_("IPv{version}").format(
                                             version=version)))
                else:
                    content.pack_start(graph_scroll, True, True, 0)
            if notebook:
                content.pack_start(notebook, True, True, 0)
                first_version = analysis.occurrences[0].version
                initial_page = versions.index(first_version)

            def select_range(selection):
                model, selected = selection.get_selected()
                if selected is None:
                    return
                index = model[selected][0]
                version = analysis.occurrences[index].version
                if notebook:
                    notebook.set_current_page(versions.index(version))
                representative = next((members[0]
                                       for members in analysis.duplicate_groups
                                       if index in members), index)
                graphs[version].set_selected(representative)

            tree.get_selection().connect("changed", select_range)
            if len(rows):
                tree.get_selection().select_path(0)

    dialog.show_all()
    if initial_page is not None:
        notebook.set_current_page(initial_page)
    dialog.run()
    dialog.destroy()


def _target_error_text(text: str) -> str:
    if text.startswith("invalid target:"):
        return (_("Invalid target") + text[len("invalid target"):] + ". " +
                _("Accepted targets: an IP address, a network such as "
                  "192.168.1.0/24, or several separated by spaces or commas"))
    return _(text)

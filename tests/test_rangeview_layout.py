import ipaddress

from landiscovery.range_model import RangeGroup
from landiscovery.rangeview import bar_geometry, format_group_bounds


def test_group_bounds_keep_ipv6_addresses_in_ipv6_notation():
    group = RangeGroup(6, 1, 2, (0,))
    assert format_group_bounds(group) == "::1 — ::1"


def test_full_ipv6_space_has_valid_family_specific_bounds():
    group = RangeGroup(6, 0, 1 << 128, (0,))
    assert format_group_bounds(group) == (
        ":: — ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    )


def test_adjacent_ranges_meet_without_visual_overlap_at_full_scale():
    group = RangeGroup(4, 0, 256, (0, 1))
    left = bar_geometry(group, 0, 128, 256, left=0, right=0, minimum=3)
    right = bar_geometry(group, 128, 256, 256, left=0, right=0, minimum=3)
    assert left == (0, 128)
    assert right == (128, 128)


def test_small_ipv6_range_uses_exact_integer_geometry():
    start = (1 << 128) - 16
    group = RangeGroup(6, start, 1 << 128, (0,))
    x, width = bar_geometry(group, (1 << 128) - 1, 1 << 128, 160,
                            left=0, right=0, minimum=3)
    assert (x, width) == (150, 10)


def test_subpixel_address_range_remains_visible_as_a_marker():
    start = int(ipaddress.ip_address("10.0.0.0"))
    end = int(ipaddress.ip_address("10.0.255.255")) + 1
    group = RangeGroup(4, start, end, (0, 1))
    host = int(ipaddress.ip_address("10.0.0.1"))
    x, width = bar_geometry(group, host, host + 1, 600)
    assert width == 3
    assert 8 <= x < 592


def test_geometry_clamps_ranges_to_chart_area():
    group = RangeGroup(4, 100, 200, (0,))
    assert bar_geometry(group, 100, 200, 80, left=8, right=8) == (8, 64)

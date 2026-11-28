"""Display-free geometry tests for the nearby Wi-Fi chart."""
import pytest

from landiscovery.wifi_view import (BAND_RANGES, footprint_geometry, frequency_ticks,
                                    plot_region, plot_x, plot_y, _numeric_sort_key,
                                    _channel_estimate, _scan_age_seconds)
from landiscovery.wifi_scan import AccessPoint


@pytest.mark.parametrize("band", BAND_RANGES)
def test_frequency_axis_maps_band_edges_to_chart_edges(band):
    low, high = BAND_RANGES[band]
    region = plot_region(800, 320)
    assert plot_x(low, band, region) == pytest.approx(region.left)
    assert plot_x(high, band, region) == pytest.approx(region.right)
    assert plot_x((low + high) / 2, band, region) == pytest.approx(
        (region.left + region.right) / 2)


def test_frequency_axis_clamps_out_of_range_values():
    region = plot_region(640, 280)
    assert plot_x(0, "2.4 GHz", region) == region.left
    assert plot_x(10000, "2.4 GHz", region) == region.right


def test_signal_axis_uses_percent_with_zero_at_bottom_and_hundred_at_top():
    region = plot_region(640, 280)
    assert plot_y(0, region) == region.bottom
    assert plot_y(100, region) == region.top
    assert plot_y(50, region) == pytest.approx((region.top + region.bottom) / 2)
    assert plot_y(-20, region) == region.bottom
    assert plot_y(140, region) == region.top


def test_twenty_mhz_footprint_is_centered_and_signal_bounded():
    region = plot_region(1000, 360)
    x0, x1, peak, base = footprint_geometry(2437, 75, "2.4 GHz", region)
    center = plot_x(2437, "2.4 GHz", region)
    assert x0 < center < x1
    assert center - x0 == pytest.approx(x1 - center)
    assert peak == pytest.approx(plot_y(75, region))
    assert base == region.bottom


def test_small_allocation_still_has_a_valid_non_inverted_region():
    region = plot_region(2, 2)
    assert region.left < region.right
    assert region.top < region.bottom


def test_ticks_use_known_primary_channel_centers_within_each_band():
    ticks = frequency_ticks("6 GHz")
    assert ticks[0] == 5955
    assert ticks[-1] == 7115
    assert all(5955 <= tick <= 7115 for tick in ticks)
    assert frequency_ticks("2.4 GHz") == (2412, 2437, 2462, 2472)
    assert frequency_ticks("5 GHz")[0] == 5180


def test_numeric_sort_keys_order_signal_and_channel_numerically():
    assert sorted(("100%", "25%", "6%"), key=_numeric_sort_key) == ["6%", "25%", "100%"]
    assert sorted(("100", "36", "6"), key=_numeric_sort_key) == ["6", "36", "100"]


def test_connected_ap_is_visible_but_excluded_from_channel_overlap_estimate():
    connected = AccessPoint("Mine", "AA:AA", 2412, 95, connected=True)
    neighbor = AccessPoint("Neighbor", "BB:BB", 2437, 40)
    assert _channel_estimate((connected, neighbor), "2.4 GHz") == _channel_estimate(
        (neighbor,), "2.4 GHz")
    only_connected = AccessPoint("Mine", "CC:CC", 5220, 90, connected=True)
    assert "Only the connected AP" in _channel_estimate((only_connected,), "5 GHz")


def test_scan_age_uses_networkmanagers_boottime_milliseconds(monkeypatch):
    import landiscovery.wifi_view as wifi_view
    monkeypatch.setattr(wifi_view.time, "clock_gettime", lambda _clock: 125.0)
    assert _scan_age_seconds(100_000) == 25
    assert _scan_age_seconds(-1) is None

import pytest

from landiscovery.wifi_channels import (channel_center_frequency, channel_for_frequency, classify_frequency,
                                        score_channels, signal_quality)


@pytest.mark.parametrize(("frequency", "band", "channel"), [
    (2412, "2.4 GHz", 1), (2472, "2.4 GHz", 13), (2484, "2.4 GHz", 14),
    (5000, "5 GHz", 0), (5180, "5 GHz", 36), (5895, "5 GHz", 179),
    (5935, "6 GHz", 2), (5955, "6 GHz", 1), (7115, "6 GHz", 233),
])
def test_frequency_band_and_channel_boundaries(frequency, band, channel):
    info = channel_for_frequency(frequency)
    assert classify_frequency(frequency) == band
    assert (info.band, info.channel) == (band, channel)


@pytest.mark.parametrize("frequency", [0, 2400, 2500, 4900, 5900, 5930, 7120])
def test_out_of_band_frequencies_are_unclassified(frequency):
    assert classify_frequency(frequency) is None
    assert channel_for_frequency(frequency) is None


def test_signal_quality_is_percent_and_clamped():
    assert signal_quality(68) == 68
    assert signal_quality(-4) == 0 and signal_quality(140) == 100


def test_overlap_scoring_is_deterministic_and_ties_are_explicit():
    estimates = score_channels([], band="2.4 GHz")
    assert all(item.score == 0 and item.tied for item in estimates)
    ranked = score_channels([2412], band="2.4 GHz")
    assert ranked[0].channel == 1 and ranked[0].score > ranked[-1].score


def test_signal_weighted_overlap_changes_estimate():
    strong = score_channels([(2412, 100)], band="2.4 GHz")
    weak = score_channels([(2412, 10)], band="2.4 GHz")
    assert strong[0].score == pytest.approx(20)
    assert weak[0].score == pytest.approx(2)


def test_reported_bandwidth_changes_overlap_and_dfs_channels_are_marked():
    narrow = score_channels([(5180, 100, 20)], band="5 GHz")
    wide = score_channels([(5180, 100, 80)], band="5 GHz")
    assert next(item for item in narrow if item.channel == 44).score == 0
    assert channel_center_frequency(5180, 80) == 5210
    assert all(next(item for item in wide if item.channel == channel).score > 0
               for channel in (36, 40, 44, 48))
    assert next(item for item in wide if item.channel == 52).dfs
    assert not next(item for item in wide if item.channel == 149).dfs


def test_six_ghz_320_mhz_centers_handle_overlapping_and_edge_blocks():
    assert channel_center_frequency(5950 + 5 * 221, 320) == 5950 + 5 * 191
    # Channel 33 belongs to both the 31 and 63 center blocks; leave it
    # centered on its primary and let the UI caveat explain the uncertainty.
    assert channel_center_frequency(5950 + 5 * 33, 320) == 5950 + 5 * 33

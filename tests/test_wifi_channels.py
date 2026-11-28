import pytest

from landiscovery.wifi_channels import (channel_for_frequency, classify_frequency,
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

"""Pure channel and interference-estimate helpers for nearby Wi-Fi BSSs."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class ChannelInfo:
    band: str
    channel: int
    frequency_mhz: int


def classify_frequency(frequency_mhz: int) -> str | None:
    """Return ``2.4 GHz``, ``5 GHz`` or ``6 GHz`` for a Wi-Fi center frequency."""
    if frequency_mhz == 2484 or 2412 <= frequency_mhz <= 2472:
        return "2.4 GHz"
    if 5000 <= frequency_mhz <= 5895:
        return "5 GHz"
    if frequency_mhz == 5935 or 5955 <= frequency_mhz <= 7115:
        return "6 GHz"
    return None


def channel_for_frequency(frequency_mhz: int) -> ChannelInfo | None:
    band = classify_frequency(frequency_mhz)
    if band == "2.4 GHz":
        channel = 14 if frequency_mhz == 2484 else (frequency_mhz - 2407) // 5
    elif band == "5 GHz":
        channel = (frequency_mhz - 5000) // 5
    elif band == "6 GHz":
        channel = 2 if frequency_mhz == 5935 else (frequency_mhz - 5950) // 5
    else:
        return None
    return ChannelInfo(band, channel, frequency_mhz)


def signal_quality(strength: int) -> int:
    """Normalize NetworkManager's percent value, never a dBm value."""
    return max(0, min(100, int(strength)))


@dataclass(frozen=True)
class ChannelEstimate:
    band: str
    channel: int
    score: float
    tied: bool = False


def score_channels(frequencies_mhz: Iterable[int], *, band: str) -> list[ChannelEstimate]:
    """Rank legal-looking candidate channel numbers by estimated 20 MHz overlap.

    Each observed BSS is represented as a 20 MHz interval centered on its primary
    frequency. Score is the sum of overlap MHz weighted by the BSS's signal percent
    when supplied as ``(frequency, strength)`` pairs; bare frequencies use weight 1.
    Results are estimates only and do not account for local regulations or router
    capabilities.
    """
    candidates = _candidate_frequencies(band)
    observed: list[tuple[int, float]] = []
    for item in frequencies_mhz:
        if isinstance(item, (tuple, list)):
            freq, strength = item
            observed.append((int(freq), signal_quality(strength) / 100.0))
        else:
            observed.append((int(item), 1.0))
    ranked = []
    for channel, center in candidates:
        lo, hi = center - 10, center + 10
        score = sum(max(0, min(hi, f + 10) - max(lo, f - 10)) * weight
                    for f, weight in observed)
        ranked.append((channel, score))
    minimum = min((score for _, score in ranked), default=0)
    return [ChannelEstimate(band, channel, score, score == minimum and
                            sum(s == minimum for _, s in ranked) > 1)
            for channel, score in ranked]


def _candidate_frequencies(band: str) -> list[tuple[int, int]]:
    if band == "2.4 GHz":
        return [(ch, 2484 if ch == 14 else 2407 + 5 * ch) for ch in range(1, 14)]
    if band == "5 GHz":
        return [(ch, 5000 + 5 * ch) for ch in
                (36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116,
                 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165)]
    if band == "6 GHz":
        return [(ch, 5950 + 5 * ch) for ch in range(1, 234, 4)]
    raise ValueError(f"banda Wi-Fi non valida: {band!r}")

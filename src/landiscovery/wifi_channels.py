"""Pure channel and interference-estimate helpers for nearby Wi-Fi BSSs."""
from __future__ import annotations

from dataclasses import dataclass
import math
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


def channel_center_frequency(frequency_mhz: int, bandwidth_mhz: int | None) -> int:
    """Infer a bonded-channel center when standard channel blocks identify it.

    NetworkManager exposes the primary frequency and bandwidth but not always
    the bonded center. For 5/6 GHz standard blocks, derive the center from the
    primary channel. Otherwise retain the primary frequency as an explicitly
    illustrative center.
    """
    info = channel_for_frequency(int(frequency_mhz))
    width = max(20, min(320, int(bandwidth_mhz or 20)))
    if info is None or width == 20:
        return int(frequency_mhz)
    if info.band == "5 GHz":
        blocks = {
            40: ((36, 40), (44, 48), (52, 56), (60, 64), (100, 104),
                 (108, 112), (116, 120), (124, 128), (132, 136), (140, 144),
                 (149, 153), (157, 161), (165, 169), (173, 177)),
            80: ((36, 40, 44, 48), (52, 56, 60, 64), (100, 104, 108, 112),
                 (116, 120, 124, 128), (132, 136, 140, 144),
                 (149, 153, 157, 161), (165, 169, 173, 177)),
            160: ((36, 40, 44, 48, 52, 56, 60, 64),
                  (100, 104, 108, 112, 116, 120, 124, 128),
                  (149, 153, 157, 161, 165, 169, 173, 177)),
        }
        for block in blocks.get(width, ()):
            if info.channel in block:
                return round(sum(5000 + 5 * channel for channel in block) / len(block))
        return int(frequency_mhz)
    if info.band == "6 GHz" and width == 320:
        centers = (31, 63, 95, 127, 159, 191)
        matches = [center for center in centers
                   if center - 30 <= info.channel <= center + 30 and
                   center - 30 >= 1 and center + 30 <= 233]
        if len(matches) == 1:
            return 5950 + 5 * matches[0]
        # 320 MHz blocks overlap, so a primary channel can be ambiguous.
        return int(frequency_mhz)
    if info.band == "6 GHz" and width in (40, 80, 160):
        subchannels = width // 20
        stride = subchannels * 4
        first = ((info.channel - 1) // stride) * stride + 1
        block = tuple(first + 4 * offset for offset in range(subchannels))
        return round(sum(5950 + 5 * channel for channel in block) / len(block))
    return int(frequency_mhz)


def signal_quality(strength: int) -> int:
    """Normalize NetworkManager's percent value, never a dBm value."""
    return max(0, min(100, int(strength)))


@dataclass(frozen=True)
class ChannelEstimate:
    band: str
    channel: int
    score: float
    tied: bool = False
    dfs: bool = False


def score_channels(frequencies_mhz: Iterable[int | tuple[int, int] | tuple[int, int, int]],
                   *, band: str) -> list[ChannelEstimate]:
    """Rank candidate channels by estimated frequency overlap.

    Each observed BSS uses its reported bandwidth, or 20 MHz if unknown, centered
    on its primary frequency. Score is overlap MHz weighted by signal percent when
    supplied as ``(frequency, strength[, bandwidth])`` tuples; bare frequencies
    use weight 1. Results are estimates only and do not account for local
    regulations, router capabilities or the true bonded-channel center.
    """
    candidates = _candidate_frequencies(band)
    observed: list[tuple[int, float, int]] = []
    for item in frequencies_mhz:
        if isinstance(item, (tuple, list)):
            freq, strength = item[:2]
            width = max(20, min(320, int(item[2]))) if len(item) > 2 and item[2] else 20
            center = channel_center_frequency(int(freq), width)
            observed.append((center, signal_quality(strength) / 100.0, width))
        else:
            observed.append((channel_center_frequency(int(item), 20), 1.0, 20))
    ranked = []
    for channel, center in candidates:
        lo, hi = center - 10, center + 10
        score = sum(max(0, min(hi, f + width / 2) - max(lo, f - width / 2)) * weight
                    for f, weight, width in observed)
        ranked.append((channel, score))
    minimum = min((score for _, score in ranked), default=0)
    tied = sum(math.isclose(score, minimum, rel_tol=1e-12, abs_tol=1e-9)
               for _, score in ranked) > 1
    return [ChannelEstimate(band, channel, score,
                            math.isclose(score, minimum, rel_tol=1e-12, abs_tol=1e-9) and tied,
                            band == "5 GHz" and 52 <= channel <= 144)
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

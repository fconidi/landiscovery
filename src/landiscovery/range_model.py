"""Exact, presentation-oriented analysis of IPv4 and IPv6 target ranges.

This module never changes the strings used for scanning.  It keeps each input
token alongside the canonical network produced with the same ``strict=False``
semantics as :func:`landiscovery.targets.parse_targets`.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .targets import parse_target_tokens


@dataclass(frozen=True)
class RangeOccurrence:
    """One raw input token and its normalized address range."""

    raw: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    start: int
    end_exclusive: int

    @property
    def version(self) -> int:
        return self.network.version


@dataclass(frozen=True)
class RangeGroup:
    """A connected presentation interval; scan targets remain unmodified."""

    version: int
    start: int
    end_exclusive: int
    occurrence_indices: tuple[int, ...]


@dataclass(frozen=True)
class Containment:
    """A nearest-parent strict containment edge between occurrence indices."""

    parent_index: int
    child_index: int


@dataclass(frozen=True)
class RangeAnalysis:
    occurrences: tuple[RangeOccurrence, ...]
    duplicate_groups: tuple[tuple[int, ...], ...]
    containments: tuple[Containment, ...]
    adjacent_pairs: tuple[tuple[int, int], ...]
    groups: tuple[RangeGroup, ...]


def analyze_ranges(text: str) -> RangeAnalysis:
    """Parse target text and return exact range relationships.

    Separators, validation, and empty-input errors match ``parse_targets``.
    CIDRs are canonicalized with ``strict=False``. Duplicate and containment
    relationships are based on that canonical form; containment edges form a
    nearest-parent forest, avoiding a quadratic list of transitive pairs.
    """

    occurrences: list[RangeOccurrence] = []
    for token, network in parse_target_tokens(text):
        start = int(network.network_address)
        occurrences.append(RangeOccurrence(token, network, start, int(network.broadcast_address) + 1))

    # Canonical duplicates are represented as one geometric network while all
    # original occurrences remain available to callers.
    canonical: dict[tuple[int, int, int], list[int]] = {}
    for index, item in enumerate(occurrences):
        key = (item.version, item.start, item.end_exclusive)
        canonical.setdefault(key, []).append(index)
    unique = sorted((indices[0] for indices in canonical.values()),
                    key=lambda i: (occurrences[i].version, occurrences[i].start,
                                   -occurrences[i].end_exclusive))
    duplicate_groups = tuple(tuple(indices) for indices in canonical.values() if len(indices) > 1)

    # CIDR intervals of one family can overlap only by containment. A stack
    # over start-ordered canonical intervals yields nearest strict parents.
    containments: list[Containment] = []
    stack: list[int] = []
    active_version = 0
    for index in unique:
        item = occurrences[index]
        if item.version != active_version:
            stack.clear()
            active_version = item.version
        while stack and item.start >= occurrences[stack[-1]].end_exclusive:
            stack.pop()
        if stack and item.end_exclusive <= occurrences[stack[-1]].end_exclusive:
            containments.append(Containment(stack[-1], index))
        # Equal ranges were removed above; only strict CIDR nesting remains.
        stack.append(index)

    # Report every touching pair. A furthest-reaching interval is not enough:
    # a containing supernet can otherwise hide adjacency between its children.
    by_start = sorted(unique, key=lambda i: (occurrences[i].version, occurrences[i].start,
                                             occurrences[i].end_exclusive))
    adjacent: list[tuple[int, int]] = []
    ending_at: dict[tuple[int, int], list[int]] = {}
    for index in by_start:
        item = occurrences[index]
        adjacent.extend((previous, index)
                        for previous in ending_at.get((item.version, item.start), ()))
        ending_at.setdefault((item.version, item.end_exclusive), []).append(index)

    groups: list[RangeGroup] = []
    for version in (4, 6):
        family = [i for i in unique if occurrences[i].version == version]
        family.sort(key=lambda i: (occurrences[i].start,
                                   -occurrences[i].end_exclusive))
        group_indices: list[int] = []
        start = end = 0
        for index in family:
            item = occurrences[index]
            if group_indices and item.start > end:
                groups.append(RangeGroup(version, start, end, tuple(group_indices)))
                group_indices = []
            if not group_indices:
                start, end = item.start, item.end_exclusive
            else:
                end = max(end, item.end_exclusive)
            group_indices.append(index)
        if group_indices:
            groups.append(RangeGroup(version, start, end, tuple(group_indices)))

    return RangeAnalysis(tuple(occurrences), duplicate_groups, tuple(containments),
                         tuple(adjacent), tuple(groups))

import ipaddress

import pytest

from landiscovery.range_model import analyze_ranges
from landiscovery.targets import TargetError


def test_preserves_tokens_and_finds_duplicates_after_host_bit_normalization():
    result = analyze_ranges("192.168.1.7/24, 192.168.1.0/24 192.168.1.7/24")
    assert [item.raw for item in result.occurrences] == [
        "192.168.1.7/24", "192.168.1.0/24", "192.168.1.7/24"
    ]
    assert all(item.network == ipaddress.ip_network("192.168.1.0/24")
               for item in result.occurrences)
    assert result.duplicate_groups == ((0, 1, 2),)
    assert len(result.groups) == 1


def test_nested_ranges_form_nearest_parent_edges():
    result = analyze_ranges("10.0.0.0/8 10.1.0.0/16 10.1.2.0/24 10.2.0.0/16")
    assert [(edge.parent_index, edge.child_index) for edge in result.containments] == [
        (0, 1), (1, 2), (0, 3)
    ]
    assert len(result.groups) == 1
    assert result.groups[0].occurrence_indices == (0, 1, 2, 3)


def test_adjacent_networks_are_reported_separately_but_share_presentation_group():
    result = analyze_ranges("192.0.2.0/25 192.0.2.128/25 192.0.3.0/24")
    assert result.adjacent_pairs == ((0, 1), (1, 2))
    assert len(result.groups) == 1
    assert result.groups[0].start == int(ipaddress.ip_address("192.0.2.0"))
    assert result.groups[0].end_exclusive == int(ipaddress.ip_address("192.0.4.0"))


def test_adjacent_child_ranges_are_reported_even_when_a_parent_contains_both():
    result = analyze_ranges("10.0.0.0/8 10.1.0.0/16 10.2.0.0/16")
    assert result.adjacent_pairs == ((1, 2),)
    assert [(edge.parent_index, edge.child_index) for edge in result.containments] == [
        (0, 1), (0, 2)
    ]


@pytest.mark.parametrize(("parent", "child"), [
    ("192.0.2.0/24", "192.0.2.128/25"),
    ("192.0.2.0/24", "192.0.2.255/32"),
    ("2001:db8::/64", "2001:db8::ffff:ffff:ffff:ffff/128"),
])
def test_containment_includes_children_that_share_the_parent_end(parent, child):
    result = analyze_ranges(f"{parent} {child}")
    assert [(edge.parent_index, edge.child_index) for edge in result.containments] == [
        (0, 1)
    ]


def test_far_apart_components_and_families_stay_separate():
    result = analyze_ranges("10.0.0.1 10.0.2.1 2001:db8::1 2001:db8::3")
    assert [(g.version, len(g.occurrence_indices)) for g in result.groups] == [
        (4, 1), (4, 1), (6, 1), (6, 1)
    ]
    assert result.adjacent_pairs == ()


def test_single_ipv4_and_ipv6_addresses_have_exact_integer_bounds():
    result = analyze_ranges("255.255.255.255 ::1")
    v4, v6 = result.occurrences
    assert v4.start == (1 << 32) - 1 and v4.end_exclusive == 1 << 32
    assert v6.start == 1 and v6.end_exclusive == 2


def test_high_ipv6_endpoint_uses_exact_exclusive_sentinel():
    item = analyze_ranges("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").occurrences[0]
    assert item.end_exclusive == 1 << 128


@pytest.mark.parametrize("text", ["", "  ,,,", "1.2.3.4;bad", "1.2.3.4/33", "--help"])
def test_empty_and_malformed_inputs_match_target_parser_errors(text):
    with pytest.raises(TargetError):
        analyze_ranges(text)


def test_comma_and_whitespace_tokenization_matches_target_parser():
    result = analyze_ranges("10.0.0.1,\n 10.0.0.2\tfd00::1")
    assert [item.raw for item in result.occurrences] == ["10.0.0.1", "10.0.0.2", "fd00::1"]


def test_host_bits_are_normalized_without_losing_raw_input():
    item = analyze_ranges("2001:db8::abcd/64").occurrences[0]
    assert item.raw == "2001:db8::abcd/64"
    assert item.network == ipaddress.ip_network("2001:db8::/64")

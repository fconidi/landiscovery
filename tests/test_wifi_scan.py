from landiscovery.wifi_scan import (NetworkManagerWifi, decode_ssid,
                                    normalize_access_point, normalize_access_points,
                                    snapshot_from_raw, _unwrap)


def test_decode_ssid_handles_hidden_and_invalid_utf8():
    assert decode_ssid(b"") == "<hidden>"
    assert decode_ssid(bytes([0xff, 0xfe])).startswith("\ufffd")
    assert decode_ssid(b"\x00\x00") == "<hidden>"


def test_decode_ssid_replaces_embedded_control_characters():
    assert decode_ssid(b"Office\x00Net\n") == "Office\ufffdNet\ufffd"


def test_normalizes_nm_properties_and_clamps_percent_strength():
    ap = normalize_access_point({"Ssid": [72, 105], "HwAddress": "aa:bb:cc:dd:ee:ff",
                                 "Frequency": 5180, "Strength": 120, "Bandwidth": 80,
                                 "LastSeen": 42})
    assert (ap.ssid, ap.bssid, ap.frequency_mhz, ap.strength) == (
        "Hi", "AA:BB:CC:DD:EE:FF", 5180, 100)
    assert ap.bandwidth_mhz == 80 and ap.last_seen == 42 and ap.plot_width_mhz == 80


def test_deduplicates_bssid_frequency_pairs_but_keeps_distinct_bss_and_same_ssid():
    raw = [
        {"Ssid": b"Cafe", "HwAddress": "00:00:00:00:00:01", "Frequency": 2412,
         "Strength": 40, "LastSeen": 10},
        {"Ssid": b"Cafe", "HwAddress": "00:00:00:00:00:01", "Frequency": 2412,
         "Strength": 90, "LastSeen": 20},
        {"Ssid": b"Cafe", "HwAddress": "00:00:00:00:00:02", "Frequency": 2437,
         "Strength": 60},
        {"Ssid": b"Cafe", "HwAddress": "00:00:00:00:00:01", "Frequency": 5180,
         "Strength": 50},
    ]
    points = normalize_access_points(raw)
    assert len(points) == 3
    assert {ap.strength for ap in points} == {50, 60, 90}


def test_connected_access_point_is_marked_and_listed_first():
    points = normalize_access_points([
        {"Ssid": b"Other", "HwAddress": "00:00:00:00:00:01", "Frequency": 2412,
         "Strength": 80},
        {"Ssid": b"TestNet-5G", "HwAddress": "02:00:00:00:00:02", "Frequency": 5220,
         "Strength": 55, "Connected": True},
    ])
    assert points[0].ssid == "TestNet-5G" and points[0].connected


def test_distinct_access_points_without_bssid_are_not_collapsed():
    raw = {"Ssid": b"Hidden", "Frequency": 2412, "Strength": 30}
    points = normalize_access_points([raw, raw])
    assert len(points) == 2
    assert points[0].selection_key != points[1].selection_key


def test_refresh_requests_interactive_networkmanager_authorization():
    raw = [{"Ssid": b"Test", "HwAddress": "aa:bb:cc:dd:ee:ff",
            "Frequency": 2412, "Strength": 60}]
    cached = snapshot_from_raw(raw, interface="wlan0", last_scan=10)
    fresh = snapshot_from_raw(raw, interface="wlan0", last_scan=20)

    class Reply:
        def unpack(self):
            return (["/device"],)

    class FakeWifi(NetworkManagerWifi):
        def __init__(self):
            super().__init__(poll_interval=0, timeout=1, sleeper=lambda _delay: None)
            self.calls = []
            self.selected = 0
            self.active_device = "/device"
            self.last_scan = 10

        def _bus(self):
            return object()

        def _active_wifi_device(self, _connection):
            self.selected += 1
            return "wlan0", self.active_device

        def _read_device(self, _connection, device, interface):
            assert (device, interface) == ("/device", "wlan0")
            return cached if self.last_scan == 10 else fresh

        def _prop(self, _connection, device, _interface, name):
            assert name == "LastScan"
            assert device == "/device", "refresh must keep polling the original adapter"
            return self.last_scan

        def _call(self, _conn, _path, _interface, method, signature=None, args=(), **kwargs):
            self.calls.append((method, signature, args, kwargs))
            if method == "RequestScan":
                self.active_device = "/other-device"
                self.last_scan = 20
            return Reply()

    wifi = FakeWifi()
    result = wifi.refresh()
    assert result.status == "refreshed"
    assert result.last_scan == fresh.last_scan
    assert wifi.selected == 1
    request = next(call for call in wifi.calls if call[0] == "RequestScan")
    assert request[1:3] == ("(a{sv})", ({},))
    assert request[3] == {"interactive": True, "timeout_ms": 120_000}


def test_refresh_rejects_zero_or_unknown_last_scan_timestamp():
    cached = snapshot_from_raw([], interface="wlan0", last_scan=-1)

    class Reply:
        def unpack(self):
            return ([],)

    class FakeWifi(NetworkManagerWifi):
        def __init__(self):
            super().__init__(poll_interval=0, timeout=0, sleeper=lambda _delay: None)

        def _bus(self):
            return object()

        def _active_wifi_device(self, _connection):
            return "wlan0", "/device"

        def _read_device(self, _connection, device, interface):
            assert (device, interface) == ("/device", "wlan0")
            return cached

        def _prop(self, _connection, device, _interface, name):
            assert device == "/device" and name == "LastScan"
            return 0

        def _call(self, *_args, **_kwargs):
            return Reply()

    result = FakeWifi().refresh()
    assert result.status == "refresh-error" and result.stale
    assert "timeout" in result.error


def test_snapshot_no_data_and_stale_refresh_failure_are_distinct():
    empty = snapshot_from_raw([], interface="wlan0")
    assert empty.status == "no-access-points" and empty.access_points == ()
    cached = snapshot_from_raw([{"Ssid": b"A", "HwAddress": "aa", "Frequency": 2412,
                                "Strength": 55}], interface="wlan0", last_scan=10)

    class FailingWifi(NetworkManagerWifi):
        def __init__(self):
            super().__init__()
            self._cache = cached

        def read(self):
            return cached

        def _bus(self):
            raise PermissionError("scan denied")

    stale = FailingWifi().refresh()
    assert stale.status == "refresh-error" and stale.stale
    assert stale.access_points == cached.access_points and "denied" in stale.error


def test_no_interface_and_nm_unavailable_statuses():
    wifi = NetworkManagerWifi()
    wifi._bus = lambda: (_ for _ in ()).throw(OSError("no bus"))
    assert wifi.read().status == "unavailable"


def test_dbus_property_unwrap_accepts_variant_or_plain_primitive():
    class Variant:
        def __init__(self, value):
            self.value = value

        def unpack(self):
            return self.value

    assert _unwrap(Variant(Variant(100))) == 100
    assert _unwrap(100) == 100

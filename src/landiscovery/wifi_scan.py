"""Read nearby Wi-Fi BSS data from NetworkManager without changing connections."""
from __future__ import annotations

from dataclasses import dataclass, replace
import time
from typing import Any, Callable, Iterable

from .wifi_channels import channel_center_frequency


@dataclass(frozen=True)
class AccessPoint:
    ssid: str
    bssid: str
    frequency_mhz: int
    strength: int
    bandwidth_mhz: int | None = None
    last_seen: int | None = None
    connected: bool = False
    identity: str = ""

    @property
    def plot_width_mhz(self) -> int:
        """Reported width or 20 MHz, centered illustratively on primary frequency."""
        return max(20, min(320, self.bandwidth_mhz or 20))

    @property
    def selection_key(self) -> tuple[str, int]:
        return (self.identity or self.bssid, self.frequency_mhz)

    @property
    def plot_center_mhz(self) -> int:
        return channel_center_frequency(self.frequency_mhz, self.bandwidth_mhz)


@dataclass(frozen=True)
class WifiSnapshot:
    status: str
    interface: str = ""
    access_points: tuple[AccessPoint, ...] = ()
    last_scan: int | None = None
    stale: bool = False
    error: str = ""


class NoWifiInterface(RuntimeError):
    """NetworkManager has no Wi-Fi device available for scanning."""


def decode_ssid(raw: Any) -> str:
    """Decode SSID bytes safely; empty/zero-length values are labeled hidden."""
    if isinstance(raw, str):
        value = raw
    elif isinstance(raw, (bytes, bytearray, memoryview)):
        value = bytes(raw).decode("utf-8", errors="replace")
    elif isinstance(raw, (list, tuple)):
        try:
            value = bytes(int(part) & 0xff for part in raw).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            value = ""
    else:
        value = ""
    if not value or not any(ch != "\x00" for ch in value):
        return "<hidden>"
    return "".join(ch if ch.isprintable() else "\uFFFD" for ch in value)


def normalize_access_point(properties: dict[str, Any]) -> AccessPoint:
    """Normalize NetworkManager AP properties. Strength is a 0–100 percent value."""
    raw_ssid = properties.get("Ssid", properties.get("SSID", b""))
    bssid = str(properties.get("HwAddress", properties.get("BSSID", ""))).strip().upper()
    freq = _integer(properties.get("Frequency", properties.get("frequency", 0)))
    strength = max(0, min(100, _integer(properties.get("Strength", properties.get("strength", 0)))))
    width = _integer(properties.get("Bandwidth", properties.get("BandwidthMHz", 0))) or None
    last_seen = _integer(properties.get("LastSeen", 0))
    identity = str(properties.get("Identity", properties.get("identity", ""))).strip()
    return AccessPoint(decode_ssid(raw_ssid), bssid, freq, strength, width,
                       last_seen if last_seen else None,
                       bool(properties.get("Connected", properties.get("connected", False))),
                       identity)


def normalize_access_points(raw_points: Iterable[dict[str, Any]]) -> tuple[AccessPoint, ...]:
    """Deduplicate BSSs by BSSID, retaining the freshest/highest quality record."""
    by_bssid: dict[tuple[str, int], AccessPoint] = {}
    anonymous = []
    for index, raw in enumerate(raw_points):
        ap = normalize_access_point(raw)
        if not ap.bssid and not ap.identity:
            anonymous.append(replace(ap, identity=f"anonymous:{index}"))
            continue
        key = (ap.bssid or ap.identity, ap.frequency_mhz)
        previous = by_bssid.get(key)
        if previous is None or (ap.connected, ap.last_seen or 0, ap.strength) > (
                previous.connected, previous.last_seen or 0, previous.strength):
            by_bssid[key] = ap
    return tuple(sorted([*by_bssid.values(), *anonymous],
                        key=lambda ap: (not ap.connected, ap.frequency_mhz,
                                        ap.ssid, ap.bssid, ap.identity)))


def snapshot_from_raw(raw_points: Iterable[dict[str, Any]], *, interface: str = "",
                      last_scan: int | None = None, status: str | None = None,
                      stale: bool = False, error: str = "") -> WifiSnapshot:
    points = normalize_access_points(raw_points)
    return WifiSnapshot(status or ("available" if points else "no-access-points"), interface,
                        points, last_scan, stale, error)


class NetworkManagerWifi:
    """Small lazy Gio client. ``refresh`` requests a scan and polls boundedly."""

    ROOT = "/org/freedesktop/NetworkManager"
    NM = "org.freedesktop.NetworkManager"
    PROPS = "org.freedesktop.DBus.Properties"
    WIFI = "org.freedesktop.NetworkManager.Device.Wireless"

    def __init__(self, connection: Any | None = None, *, poll_interval: float = 0.25,
                 timeout: float = 15.0, sleeper: Callable[[float], None] = time.sleep):
        self._connection = connection
        self.poll_interval, self.timeout, self._sleep = poll_interval, timeout, sleeper
        self._cache = WifiSnapshot("unavailable")

    def read(self) -> WifiSnapshot:
        """Read NetworkManager's current AP cache; no scan is requested."""
        try:
            connection = self._bus()
            interface, device = self._active_wifi_device(connection)
            self._cache = self._read_device(connection, device, interface)
        except NoWifiInterface:
            self._cache = WifiSnapshot("no-interface")
        except Exception as exc:
            self._cache = WifiSnapshot("unavailable", stale=bool(self._cache.access_points),
                                       access_points=self._cache.access_points,
                                       interface=self._cache.interface, last_scan=self._cache.last_scan,
                                       error=str(exc))
        return self._cache

    def refresh(self) -> WifiSnapshot:
        """Request a scan; on denial/timeout return the last cache marked stale."""
        cached = self._cache
        try:
            conn = self._bus()
            interface, device = self._active_wifi_device(conn)
            # Pin one adapter for the baseline, request, and LastScan polling.
            # NetworkManager may have more than one Wi-Fi device and its active
            # device can change while a scan is in progress.
            cached = self._read_device(conn, device, interface)
            initial = cached.last_scan
            # Ask NetworkManager to use its normal PolicyKit authorization
            # flow. This is only reached after the user presses Refresh;
            # cache reads never request elevated permissions.
            self._call(conn, device, self.WIFI, "RequestScan", "(a{sv})", ({},),
                       interactive=True, timeout_ms=120_000)
            deadline = time.monotonic() + max(0.0, self.timeout)
            while True:
                self._sleep(min(self.poll_interval, max(0.0, deadline - time.monotonic())))
                last_scan = _integer(self._prop(conn, device, self.WIFI, "LastScan"))
                if last_scan > 0 and (initial is None or last_scan > initial):
                    snapshot = self._read_device(conn, device, interface)
                    self._cache = WifiSnapshot(
                        "refreshed" if snapshot.access_points else snapshot.status,
                        snapshot.interface, snapshot.access_points, snapshot.last_scan,
                        snapshot.stale, snapshot.error)
                    return self._cache
                if time.monotonic() >= deadline:
                    raise TimeoutError("NetworkManager scan timed out")
        except NoWifiInterface:
            self._cache = WifiSnapshot("no-interface")
            return self._cache
        except Exception as exc:
            text = str(exc)
            lowered = text.lower()
            if "notauthorized" in lowered or "not authorized" in lowered or "permissiondenied" in lowered:
                text = "NetworkManager requires system authorization to scan Wi-Fi."
            elif "notallowed" in lowered or "not allowed" in lowered or "busy" in lowered:
                text = "NetworkManager cannot scan Wi-Fi right now; wait briefly and try again."
            elif isinstance(exc, TimeoutError):
                text = "NetworkManager did not complete the Wi-Fi scan before the timeout."
            self._cache = WifiSnapshot("refresh-error", cached.interface, cached.access_points,
                                       cached.last_scan, True, text)
            return self._cache

    def _read_device(self, connection, device, interface):
        ap_paths = self._call(connection, device, self.WIFI, "GetAllAccessPoints").unpack()[0]
        active_ap = str(self._prop(connection, device, self.WIFI, "ActiveAccessPoint"))
        raw = []
        for path in ap_paths:
            properties = self._all_props(connection, path,
                                         "org.freedesktop.NetworkManager.AccessPoint")
            properties["Connected"] = path == active_ap
            properties["Identity"] = str(path)
            raw.append(properties)
        last_scan = _integer(self._prop(connection, device, self.WIFI, "LastScan"))
        return snapshot_from_raw(raw, interface=interface, last_scan=last_scan,
                                 status="available" if raw else "no-access-points")

    def _active_wifi_device(self, conn):
        devices = self._call(conn, self.ROOT, self.NM, "GetDevices").unpack()[0]
        device = self._select_wifi(conn, devices)
        interface = str(self._prop(conn, device, "org.freedesktop.NetworkManager.Device",
                                   "Interface"))
        return interface, device

    def _select_wifi(self, conn, devices):
        choices = []
        for path in devices:
            dtype = int(self._prop(conn, path, "org.freedesktop.NetworkManager.Device", "DeviceType"))
            if dtype == 2:
                state = int(self._prop(conn, path, "org.freedesktop.NetworkManager.Device", "State"))
                choices.append((state == 100, path))
        if not choices:
            raise NoWifiInterface("no Wi-Fi interface")
        return next((path for active, path in choices if active), choices[0][1])

    def _bus(self):
        if self._connection is None:
            from gi.repository import Gio
            self._connection = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        return self._connection

    @staticmethod
    def _call(conn, path, interface, method, signature=None, args=(), *,
              interactive=False, timeout_ms=5000):
        from gi.repository import Gio, GLib
        variant = GLib.Variant(signature, args) if signature else None
        flags = (Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION if interactive
                 else Gio.DBusCallFlags.NONE)
        return conn.call_sync("org.freedesktop.NetworkManager", path, interface, method,
                              variant, None, flags, timeout_ms, None)

    @classmethod
    def _prop(cls, conn, path, interface, name):
        return _unwrap(cls._call(conn, path, cls.PROPS, "Get", "(ss)",
                                (interface, name)).unpack()[0])

    @classmethod
    def _all_props(cls, conn, path, interface):
        values = cls._call(conn, path, cls.PROPS, "GetAll", "(s)", (interface,)).unpack()[0]
        return {key: value.unpack() if hasattr(value, "unpack") else value
                for key, value in values.items()}



def _integer(value: Any) -> int:
    value = _unwrap(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _unwrap(value: Any) -> Any:
    """Unwrap nested Gio variants while leaving already-plain values untouched."""
    while hasattr(value, "unpack") and callable(value.unpack):
        value = value.unpack()
    return value

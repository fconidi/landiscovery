# LAN Discovery

LAN Discovery helps you understand what is reachable on a local IP network. It
collects host and service details, keeps a local history, highlights changes
between comparable scans, and draws an **inferred** network map.

![LAN Discovery scan window](docs/images/landiscovery.png)

## What you can do

- **Find devices:** scan an IP address or CIDR range and inspect IP, hostname,
  MAC address, vendor, latency, open ports, services and operating system hints
  when the network and selected profile provide them. IPv4 and IPv6 targets are
  supported.
- **Preview targets:** visualize IPv4 and IPv6 ranges before scanning, including
  duplicate, contained and adjacent ranges.
- **Inspect Wi-Fi channels:** view nearby access points and compare estimated
  channel overlap across the 2.4, 5 and, when detected, 6 GHz bands.
- **Choose the depth:** use `ping` for host discovery, `quick` for common ports,
  `full` for ports 1–65535 with service and OS detection, or `security` for
  selected service checks. Custom profiles can enable mDNS, SSDP, SNMP and
  traceroute where the required tools and network support are available.
- **Track changes:** save scans locally, reopen them from History, and compare
  newly seen, missing or changed hosts. The app reports new and missing hosts
  only when both scans are complete and cover comparable targets with the same
  discovery method.
- **Keep an inventory:** attach a name, notes and tags to a device key so useful
  context remains available across scans.
- **Review service exposure:** the Security view presents findings from a fixed
  set of non-intrusive Nmap scripts, including service banners and selected
  Telnet, FTP, SMB, HTTP, SSH, TLS and RDP checks. Findings are observations,
  not proof that a device is vulnerable.
- **Act on a host:** right-click a result to copy its IP or open SSH, RDP, a
  browser, ping or traceroute. Wake on LAN is available when a MAC address is
  known. External clients must be installed for the corresponding actions.
- **Share results:** export a saved scan as CSV, JSON or a standalone HTML table.

## Inferred network map

The Map view places discovered hosts around the gateway and lets you zoom, pan,
move nodes and select a host to return to its result row. Lines represent an
estimate from discovery and route data. They **do not** identify physical switch
ports or prove which cables connect devices.

![LAN Discovery inferred network map](docs/images/landiscovery-map.png)

## Install

Install from the [SysLinuxOS-Tools APT repository](https://github.com/fconidi/SysLinuxOS-Tools)
with `sudo apt install landiscovery`, or download the
[1.0.6 Debian package](https://github.com/fconidi/landiscovery/releases/tag/v1.0.6)
and install it with `sudo apt install ./landiscovery_1.0.6_all.deb`.

The graphical application appears in the **SysLinuxOS Tools** and **Networking**
menus. Run `landiscovery gui` or `lds gui` from a terminal. The package requires
Python 3.11 or newer, GTK 3, Nmap, arp-scan and polkit. Avahi and SNMP tools
provide optional discovery features.

## Scan and review

Enter an IP address or CIDR network, choose a profile and select **Start**. A
larger or public range needs confirmation; IPv6 networks wider than `/112` are
refused. Privileged steps request authorization through polkit. Without it,
some fields may be unavailable and the result is marked as reduced. **Cancel**
stops an active scan and keeps the partial result distinct from a complete one.

## Visual target range preview (1.0.5)

Select **Visualize ranges** before scanning to inspect the entered IPv4 and IPv6
targets. The table shows each input, its canonical network and address
interval. Separate charts make duplicate and contained ranges visible while
identifying adjacent ranges as touching without overlap. Each address family
uses its own scale, so a very large network does not hide smaller ranges. This
is a preview only: it preserves the scan targets and never starts a scan.

![LAN Discovery preview of IPv4 and IPv6 target ranges, duplicates, containment and adjacency](docs/images/landiscovery-ranges.png)

## Wi-Fi channel analysis (1.0.6)

Open **Wi-Fi channels** to inspect access points reported by NetworkManager.
The table includes SSID, BSSID, band, channel, frequency, signal percentage and
reported bandwidth. Charts cover 2.4 and 5 GHz, and show 6 GHz when the adapter
reports access points in that band. Select a table row to highlight its channel
footprint in the chart. The axis uses the concise **Channel** label so it stays
readable in the window.

The first view reads NetworkManager's current cache. **Refresh** requests a new
scan and may ask for system authorization. Channel footprints use the reported
bandwidth, or 20 MHz when it is unavailable. Standard bonded-channel centers
are inferred when possible; otherwise the primary frequency is used because
NetworkManager does not always report the bonded center. The connected access
point stays visible and is excluded from the neighboring-channel estimate,
which weights overlap by the signal percentages of other access points
received at the current location. DFS channels are marked. These estimates do
not measure airtime, noise or signals the adapter cannot decode, and they do
not change router settings. Check channel availability in the router because
supported and permitted channels vary.

![Nearby access points and the 2.4 GHz Wi-Fi channel chart](docs/images/landiscovery-wifi-24ghz.png)

![Nearby access points and the 5 GHz Wi-Fi channel chart](docs/images/landiscovery-wifi-5ghz.png)

## Further use

Use **History** to reopen or export a scan, **Compare** to inspect changes,
**Inventory** to edit device notes, and **Security** to review findings. The
**Columns** button controls which host details are visible in the results table.

The command line offers the same core workflow:

```text
landiscovery scan 192.168.1.0/24 --profile quick
landiscovery history
landiscovery compare 1 2
landiscovery export 2 --format html -o scan.html
```

Use `--json` with `scan` for structured output. A profile using SNMP asks for
its community interactively; automation can supply one line on standard input
with `--snmp-community-stdin`. The community is not stored in scan history.
Scan history and device notes live in the user's local data directory. Results
can vary when devices are offline, filtered or change during a scan.

License: GPL-3.0-or-later.

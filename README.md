# <img src="static/icons/icon.svg" alt="" width="44" align="top"> fwdash

[![Tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

A live dashboard for an **OPNsense** firewall. It runs as one Docker container and talks
**directly to the OPNsense API**: no database server, log shipper or other containers needed.

![fwdash overview](docs/screenshots/overview.png)

<sub>Screenshots use made-up data: every name, address, domain and number is an example.</sub>

## What it shows

- **At a glance**: blocks and passes per minute, threats in the last hour, internet download and
  upload right now with a graph of the last 15 minutes, and the countries your GeoIP rules block
- **Live firewall log** (pass / block) with filters; click a rule to hide its entries (one switch
  turns that off again, kept on the server for every browser). In the history views the footer says
  how many entries the range holds, how far back the shown ones go and how long the log is kept.
  **Suricata threats**, grouped per sender; mute a noisy signature with one click.
  Behind a reverse proxy of your own (say a VPS reached over WireGuard) the real sender is shown,
  taken from the proxy's `X-Forwarded-For` header in Suricata's alert (see `TRUSTED_PROXIES`)
- **IP details** for any address: country, owner (AS), reverse DNS, first and last seen, blocks per
  hour, ports tried and recent events, with **Block this IP**
- **Top blocked** source IPs, targeted ports and the rules that block most
- **World map** of traffic per country, with the countries your GeoIP rules block hatched (every
  WAN rule that uses a GeoIP alias is read, allow-lists and block-lists together);
  click a country to allow or block it. **Exceptions** are shown too: addresses in a blocked country
  that a pass rule placed above the GeoIP block lets in anyway get an amber `[DE 203.0.113.7]` tag,
  and hovering the country lists them with their rule. In the 1 h / 24 h / 7 d views a red dot per country shows the
  number of blocks; zoom in (Ctrl + scroll, pinch or the + button) to see the blocked IPs at their
  approximate city location (live blocks too). Hover a country or dot for details; the text updates live
- **Traffic per device** (download / upload, local traffic included), top talkers and a live "who talks to whom" flow chart
- **Devices** from DHCP with names, MAC vendor, new-device detection, live connections
  (close one with a click), **pause internet** per device, now or on a weekly **schedule**
  (e.g. no internet 21:00–07:00 on school nights), and **watched devices** that notify you
  when they go offline or come back, and a **sinkhole** per device: traffic to chosen IPs, networks or
  domains goes to a fake server in fwdash instead, so a device that phones home thinks it got through
- **Exposure**: port forwards and WAN rules that let traffic in
- Firewall **health**: gateways, latency and loss history, CPU, memory, states, interface errors,
  DHCP pool usage, temperature, services (with restart), certificate expiry, logins,
  configuration changes with a diff view
- **Updates and known vulnerabilities**: fwdash makes OPNsense look for updates every hour and
  lists the packages a pending update changes. Every 6 hours it runs OPNsense's security audit,
  which checks the installed packages against the FreeBSD vulnerability database, and shows each
  vulnerable package with links to its CVEs and whether the pending update installs a newer version
- **Checks itself**: once a day fwdash compares the Go version and Go modules it was built with, and
  the packages of its image, with [OSV.dev](https://osv.dev), and shows known vulnerabilities next
  to OPNsense's (with a notification). Only these package names and versions are sent. Advisories
  about Go packages fwdash does not contain, or about another operating system, are left out
- **Configuration history**: fwdash keeps its own copy of the OPNsense configuration each time it
  changes (up to 400 days, secrets not stored) and compares any two versions by section, item and
  field; an urgent alert when IDS settings, firewall rules, port forwards, aliases, users, admin
  access or WireGuard change
- **Connection watch**: an alert when fwdash cannot reach OPNsense or one of your AdGuard Home servers for 5 minutes, and
  after a restart if fwdash itself was down; a Docker healthcheck
- **WireGuard** peers, **CrowdSec** decisions (with unban), firewall **rule usage**
- **Zenarmor**: engine health, threats detected / blocked, threat categories, top apps and hosts;
  alerts for malware or phishing detections and when Zenarmor stops or goes into bypass
- **DNS per device** (from up to three AdGuard Home servers, or the Unbound query log): the domains each device looks up,
  devices that skip your DNS (their own DNS server or encrypted DNS), and devices that suddenly
  use a network or service they never used before
- **Monthly data use** per device with optional limits. It counts internet traffic only, so a
  backup to your NAS does not use up a device's limit
- **Notifications** to ntfy, Telegram or Discord, with quiet hours, a weekly summary and your own
  alert rules. Each alert can be turned on or off: high-severity threats, new devices, a device
  talking to a new country or using a new service, DNS bypass, a device over a bandwidth limit,
  WAN down or packet loss, block spikes, WireGuard peers offline, CrowdSec bans, Zenarmor,
  configuration changes, OPNsense updates, new known vulnerabilities, logins, certificates about to
  expire, services that stop, DHCP pools almost full, monthly data limits and watched devices
- **Full view of every panel** (the ⤢ button): the panel full screen with more detail, longer
  lists you can sort and page through, filters, and its own time range: Live, 1 h to 1 year, this or
  last month, or any from/to you pick; the range you pick is kept for the next panel you open. Drag
  across a chart (or click a bar) to zoom in. In Live it updates as new data comes in (about every
  second), and can be paused. The map shows blocks (red dots) and threats (warning signs coloured
  by level, with a level filter), each can be switched off; zoom in to see where the addresses are, and click a country or dot for its log
- **Reports**: export a full view, or any set of panels (the Export button), as an HTML page with
  charts and tables (prints well to PDF), as CSV (a .zip with one file per table) or as plain text
- History (1 h, 24 h, 7 d, 30 d, 1 y), customisable layout, installable as a web app on phones

## Screenshots

| | |
|---|---|
| ![Full view of the world map with blocks and threats](docs/screenshots/full-map.png) | ![Full view of the threats with the export menu](docs/screenshots/full-threats.png) |
| **Full view** of any panel · time range, threat signs by level, zoom in to cities | **Reports** · export a full view as HTML, CSV or text |
| ![World map with GeoIP allow/block](docs/screenshots/map.png) | ![Live firewall log](docs/screenshots/firewall-log.png) |
| **World map** · click a country to allow or block it | **Live firewall log** · filter by action, interface or text |
| ![Traffic per device and Suricata threats](docs/screenshots/traffic-threats.png) | ![Who talks to whom](docs/screenshots/flows.png) |
| **Traffic per device** and **Suricata threats** | **Who talks to whom** · live flows from devices to remote hosts |
| ![Device details](docs/screenshots/device.png) | ![Exposure, logins and certificates](docs/screenshots/exposure-security.png) |
| **Device details** · pause internet, live connections | **Exposure**, **logins** and **certificates** |
| ![Connection quality and OPNsense health](docs/screenshots/health.png) | <img src="docs/screenshots/phone.png" alt="Phone view" width="260"> |
| **Connection quality**, OPNsense **updates** and **known vulnerabilities** | **Phone** · installable as a home-screen app |

## Requirements

- OPNsense 24.1 or newer (firewall rules made in the new "Rules [new]" editor are visible to the API)
- Docker with Compose
- Optional, each enables its own section: Suricata (Intrusion Detection), Kea DHCP, WireGuard,
  CrowdSec plugin, Zenarmor, ACME client plugin, Unbound query logging

## Setup

### 1. API user in OPNsense

System > Access > Users: add a user (for example `fwdash`), give it the privileges below,
then create an **API key** for it (a key and secret file is downloaded).

Read access used by the dashboard:
- Diagnostics: Firewall Live View / Log, Traffic, System activity / health, Interface statistics
- Status: DHCP leases, Gateways, Services
- Services: Intrusion Detection, Unbound, Kea DHCP
- VPN: WireGuard, System: Firmware, Configuration history, Certificates
- (plugins) CrowdSec, Zenarmor, ACME client

System: Firmware also lets fwdash start OPNsense's update check and security audit; neither
installs anything.

Needed for the actions (Block IP, pause internet, GeoIP edit, unban, service restart,
closing connections): Firewall: Alias: Edit, Firewall: Rules: Edit, Diagnostics: Firewall states,
Services: restart, CrowdSec decisions. The sinkhole also needs Firewall: NAT: Port Forward and
Firewall: NAT: Outbound.

OPNsense has no read-only privilege for aliases and rules, so "Edit" is needed even just to read them.
Every action that changes the firewall asks for confirmation in the UI first.

Make sure the rules you want to see in the live log have **Log** enabled.

### 2. Run it

A ready-made image for amd64 and arm64 is published as `ghcr.io/tomfriart/opnsense-fwdash`
(`latest`, or a version such as `1.2`).

```sh
mkdir fwdash && cd fwdash
curl -fsSLo docker-compose.yml https://raw.githubusercontent.com/tomfriart/opnsense-fwdash/main/docker-compose.example.yml
# edit docker-compose.yml: OPNSENSE_URL, OPNSENSE_KEY, OPNSENSE_SECRET, TZ
chmod 600 docker-compose.yml   # it contains your API secret
mkdir -p data && sudo chown 65532:65532 data   # the container runs as user 65532, not root
docker compose up -d
```

To build it yourself instead: clone this repository, copy `docker-compose.example.yml` to
`docker-compose.yml`, switch it to `build: .` as described in the file, and run
`docker compose up -d --build`.

Open `http://<docker-host>:8084`.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `OPNSENSE_URL` | (required) | `192.168.1.1`, `192.168.1.1:442` or `https://fw.example.lan`. Without `http(s)://` fwdash uses HTTPS. `OPNSENSE_HOST` is accepted as an older name for the same setting |
| `OPNSENSE_KEY` / `OPNSENSE_SECRET` | (required) | API key and secret |
| `OPNSENSE_INSECURE_TLS` | `false` | `true` accepts a self-signed certificate (OPNsense's own certificate usually is). It also applies to the AdGuard Home servers |
| `RETENTION_DAYS` | `7` | full detail kept for log, alerts and traffic. Hourly totals (30 d and 1 y views) are kept 400 days, monthly totals 13 months. `0` or an invalid value means `7` |
| `ADGUARD_URL` | (empty) | AdGuard Home, e.g. `http://192.168.1.1:3000`: per-device domains and "new today". Empty: fwdash reads the Unbound query log of OPNsense instead (if Unbound's query logging is on) |
| `ADGUARD_USER` / `ADGUARD_PASSWORD` | (empty) | the AdGuard Home login |
| `ADGUARD2_…`, `ADGUARD3_…` | (empty) | up to two more AdGuard Home servers, each with its own `_URL`, `_USER` and `_PASSWORD`, for devices that use a second DNS server. Each is optional and read on its own; a query one server passes on to another is counted once, for the device that asked |
| `SINK` | (empty) | turns on the **sinkhole**: `<docker host IPv4>:<port>`, e.g. `192.168.1.2:8085`, with that port mapped for TCP and UDP in `ports:` (`"8085:8085/tcp"` and `"8085:8085/udp"`). See "Good to know" |
| `TZ` | UTC | time zone, e.g. `Europe/Brussels`: for quiet hours, schedules, day and month totals and reports |
| `HTTP_PORT` | `8080` | port inside the container. Change the left side of `ports:` in `docker-compose.yml` to use another port on the host |
| `ALLOWED_HOSTS` | (empty) | host names you open fwdash with, comma separated, e.g. `fwdash.home.lan`. IP addresses and `localhost` always work. Any other name gets an error page: this stops a web page from reaching fwdash through a DNS name it controls (DNS rebinding) |
| `SELF_VULN_CHECK` | `true` | `false` stops fwdash from checking itself at OSV.dev |
| `DATA_DIR` | `/data` | folder inside the container for the database, configuration backups and the GeoIP files. Mount a volume there |
| `STATIC_DIR` | `/static` | folder inside the container with the web page. Only for development: mount `./static` there to try changes without a rebuild |
| `TRUSTED_PROXIES` | (empty) | addresses or networks of your own reverse proxies, comma separated, whose `X-Forwarded-For` header names the real sender of a threat. Empty: any address on a WireGuard or OpenVPN tunnel (a VPS that forwards to you). Other devices could put any address in that header, so it is not trusted from them |

Notification channels, alert rules and quiet hours are set in the web UI (bell icon).

## Good to know

- **Pause internet** creates, on first use and after you confirm, two aliases
  (`fwdash_paused`, `fwdash_lan_nets`) and one block rule on your inside interfaces.
  Schedules use the same alias; fwdash adds and removes the device at the set times, so it
  must be running for a schedule to start or end.
- **Sinkhole** (with `SINK` set): per device, a list of IPv4 addresses, networks and domains.
  Traffic from the device to them (TCP and UDP on any port, and ping) is redirected to fwdash's
  fake server: TCP connections are accepted (plain HTTP gets an empty `200 OK`), UDP is
  dropped quietly. HTTPS connects but never completes (no certificate is sent); most devices treat
  that as a server problem and retry. On first use for a device, after you confirm, fwdash creates an alias
  `fwdash_sink_<ip>` (addresses and networks) with `fwdash_sink_<ip>_dns` (domains) inside it and
  two port forwards for that device, and once one outbound NAT rule
  (the way back for devices on the same network as the docker host; outbound NAT must be on
  hybrid or manual) and one pass rule, `fwdash: sinkhole quiet return path`, that lets that
  traffic out without logging it (OPNsense would otherwise log every packet through its
  "let out anything from firewall host itself" rule). Whether a device's redirected traffic shows
  in the firewall log is a checkbox in its sinkhole section, set at setup and changeable later
  (off by default). Removing the device's last destination deletes its objects again, and the
  shared rules go with the last device. A domain is
  resolved by OPNsense, and with AdGuard Home fwdash also adds the addresses the device itself
  was given for the domain and its subdomains. Large services share addresses, so other sites
  on the same address are sinkholed too for that device.
- A watched device counts as offline when it has left the firewall ARP table for 3 minutes.
  OPNsense keeps an idle device there for up to 20 minutes, so the alert can take that long.
- **Block this IP** adds addresses to an alias `fwdash_blocklist`. On first use, after you
  confirm, fwdash creates that alias and a block rule at the top of WAN that uses it
  ("fwdash: blocked addresses"). If you made the alias yourself, fwdash only changes its content.
- DHCP names come from **Kea**; with ISC DHCP devices are still found through ARP, without names.
- The internet speed and the exposure view use the interface OPNsense calls WAN, whatever its
  description. The WAN status and WAN-down alert use the gateways with "WAN" in their name (the
  defaults are `WAN_DHCP`, `WAN_PPPOE` and so on). With more than one internet connection only that
  first WAN is counted.
- A network port's counters include the VLANs on it. fwdash takes the traffic of the VLAN
  interfaces you assigned off their port, so a VLAN on the WAN port is not counted as internet
  traffic. VLANs that are not assigned to an interface cannot be measured and stay included.
- The security audit is the one in OPNsense under System > Firmware > Run an audit > Security.
  A package marked "update → version" gets that newer version from the pending OPNsense update;
  that usually fixes the advisory, but the audit itself does not say so. Run the audit again after
  updating (or wait for fwdash's next one) to be sure.
- The page has no login. Run it on a trusted network only, or put it behind a reverse proxy
  with authentication.
- Other websites open in your browser cannot use fwdash: requests from another site and requests
  for an unknown host name (DNS rebinding) are refused. Opening fwdash by a name instead of its IP
  needs that name in `ALLOWED_HOSTS`.
- **Pause internet** blocks the device by its IPv4 address. On a network that also hands out IPv6
  addresses to devices, a paused device could still reach the internet over IPv6.
- IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), downloaded monthly into the data volume.
  World map from [world-atlas](https://github.com/topojson/world-atlas) (ISC, Natural Earth data).
- Single events (firewall log, threats, flows, gateway measurements) are kept for
  `RETENTION_DAYS` (7). A full view or report reaching further back shows hourly and daily totals
  for that part and says so. An HTML report shows up to 5,000 rows per table; its CSV has them all.
- One container per firewall: each has its own data folder and port.
- A copy of fwdash's database is made daily in `backups/` in the data folder (the newest three are
  kept), and once more before an update changes its tables. To go back: stop fwdash, copy a backup
  over `fwdash.db`, delete `fwdash.db-wal` and `fwdash.db-shm`, start it again.
- The configuration copies are in `configs/` in the data folder. Passwords, keys and certificates
  are replaced by a short fingerprint before saving, so a change to them is still noticed. Settings
  stored as a name/value pair (like the abuse.ch key) are hidden the same way unless the name is
  known to be harmless (an interval, a port, a mode…). The API
  user needs the **Diagnostics: Configuration History** privilege to download the configuration.

## Development

```sh
cd go
go test ./...      # parsers are tested against anonymised OPNsense API samples in testdata/
```

With the `./static` folder mounted (see `docker-compose.example.yml`), changes in `static/` are live
after a browser reload; Go changes need `docker compose up -d --build`. Every push runs the tests and
the JavaScript lint on GitHub, and builds the Docker image. A version tag such as `v1.2.0`
publishes the image as `1.2.0`, `1.2` and `latest`, so `latest` is always the newest version.
Every week (and when the Go code changes) `govulncheck` checks the code and the program in the
published `latest` image for known vulnerabilities in code fwdash calls; a failed run means a new
release is due.

## License

[MIT](LICENSE). Bundled data keeps its own licence: IP geolocation by DB-IP (CC BY 4.0, downloaded at runtime)
and the world map from world-atlas (ISC, Natural Earth data).

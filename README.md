# <img src="static/icons/icon.svg" alt="" width="44" align="top"> fwdash for OPNsense

[![Tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

A live dashboard for an **OPNsense** firewall. It runs as one Docker container and talks
**directly to the OPNsense API**: no database server, log shipper or other containers needed.

Version 2 has a new page with your own layout, HTTPS, a password, Teams notifications and much faster long
periods. Coming from version 1? Read [the note about that](#3-run-it) before you update.

![The Overview board](docs/screenshots/overview.png)

<details>
<summary>More screenshots</summary>

**Traffic**

![Traffic](docs/screenshots/traffic.png)

**Security**

![Security](docs/screenshots/security.png)

**Devices**

![Devices](docs/screenshots/devices.png)

**OPNsense**

![OPNsense](docs/screenshots/opnsense.png)

**Why is this blocked?**

![Why is this blocked?](docs/screenshots/why.png)

**Light theme**

![Light theme](docs/screenshots/light.png)

**A list of changes, applied in one go**

![Pending changes](docs/screenshots/changes.png)

**On a phone**

<img src="docs/screenshots/phone.png" alt="On a phone" width="390">

</details>

<sub>Screenshots use made-up data: every name, address and number is an example.</sub>

## The page

- **Five boards**: Overview, Traffic, Security, Devices and OPNsense. A tile that needs you turns
  amber or red and says why
- **Your own layout**: **Unlock** in the header lets you drag tiles, resize them by the corner, take
  them off a board and put them back from the tray (with the keyboard: arrows move, Shift + arrows
  resize, Delete takes off). Undo and *Default layout* are there too; Escape or **Lock** locks it
  again. The layout is kept on the server, so every browser shows the same
- **Live, or a period** (1 h, 24 h, 7 d, 30 d, 1 y) for the whole page, and a pause button
- **Map**: Ctrl + scroll zooms at the pointer (Cmd on a Mac, pinch on a touch screen), drag moves it.
  Live, a red dot pulses where a connection is blocked and slowly fades; a period shows how many per
  country. Blocked countries have soft stripes, grey ones without traffic; **Settings**, **World map**
  has other marks, such as finer lines or dots. Hovering a country shows its traffic, connections,
  last block and rules, refreshed every second. The play button plays back the last 24 hours, or the
  chosen period, in half a minute
- **Dark and light**, works on a phone, and can be installed there as an app

## What it shows

- **Internet speed**, and **blocked and allowed connections** in the same kind of live graph, with
  what is usual at this hour
- **Live firewall log** with filters. Click a rule to hide its entries; the choice is kept on the
  server. The search finds addresses, ports, rules, device names and services such as `Telnet`
- **Threats** from Suricata, grouped per sender: country, network and AS number, the targeted device
  and service, the port forward it came through, and links to the CVE. High ones stay at the top for
  24 hours. Hide a sender, or mute a noisy signature. Behind a reverse proxy of your own (say a VPS
  reached over WireGuard) the real sender is shown, taken from the proxy's `X-Forwarded-For` header
  in Suricata's alert (see `TRUSTED_PROXIES`)
- **Details of any address**: country, owner (AS), reverse DNS, first and last seen, blocks per hour,
  ports tried and recent events, with a button to block it. With your own free AbuseIPDB account also
  how often others reported it
- **Why is this blocked?** Fill in a device and where it wants to go: fwdash follows the DNS filter,
  port forwards, rules and lists of OPNsense and tells what stops it. Also the other way, from the
  internet to a device. It only looks
- **World map** of traffic per country, with the countries your GeoIP rules block. Every WAN rule
  that uses a GeoIP alias is read, allow-lists and block-lists together. Select a country to allow or
  block it. **Exceptions** are shown too: addresses in a blocked country that a rule placed above the
  GeoIP block lets in anyway
- **Traffic per device**, stacked so you see the total and who uses it, top talkers and a live "who
  talks to whom" flow chart
- **Devices** from DHCP with names, maker and new-device detection, their live connections (close one
  with a click), **pause internet** now or on a weekly schedule, **watched devices** that notify you
  when they go offline or come back, and a **sinkhole** per device: traffic to chosen addresses,
  networks or names goes to a fake server in fwdash instead
- **A list of changes**: what you block, allow, pause, sinkhole, approve or restart waits in a list until
  you apply it with your password. OPNsense then applies everything at once, and you see each step
- **History with undo**: what fwdash changed, when and from which device. An undo goes on the same list.
  You find it on the OPNsense tab under Configuration changes, and in the Changes window
- **New devices held back** (off by default): on the networks you choose, a device that was never seen
  before has no internet until you approve it, on the page or from your phone
- **New behaviour**: after 3 days of learning what each device normally does, a device that uses a
  new network (AS) or service is noted in its details and, if you want, notified; a new country
  already after 24 hours
- **DNS per device** (from up to three AdGuard Home servers, or the Unbound query log): the names each
  device looks up, and devices that skip your DNS
- **Open to the internet**: port forwards and WAN rules that let traffic in
- **OPNsense itself**: gateways with delay and loss history, CPU, memory, states, interface errors,
  DHCP pools, temperature, services (with restart), certificates, logins
- **Updates and known vulnerabilities**: fwdash makes OPNsense look for updates every hour and lists
  what a waiting update changes. Every 6 hours it runs OPNsense's security audit and shows each
  vulnerable package with its CVEs, and whether the waiting update brings a newer version
- **Configuration history**: a copy each time the configuration changes (up to 400 days, secrets not
  stored). Click a change to see what it changed, or compare any two versions. Changes to rules, port
  forwards, aliases, users, admin access, intrusion detection or WireGuard get their own urgent alert
- **WireGuard** peers, **CrowdSec** bans (with unban), **Zenarmor** and firewall **rule usage**
- **Data used per month** per device, with an optional limit. It counts internet traffic only
- **Checks itself**: once a day fwdash asks [OSV.dev](https://osv.dev) whether its Go version or the
  libraries built into it have known vulnerabilities. Only their names and versions are sent
- **Connection watch**: an alert when OPNsense or an AdGuard Home server has not answered for
  5 minutes, and one when it is back. When it cannot be reached, the page says why
- **Notifications** to Microsoft Teams, ntfy, Telegram or Discord, with quiet hours, a weekly summary,
  your own alert rules and one page for all their settings
- **Full view** of each tile (the button in its corner): its own period, filters, every row with
  sorting and paging, charts you can zoom by dragging, and an export as HTML (prints to PDF), CSV or
  text. **Export** in the header makes one report of any panels

## What it changes on OPNsense

Looking at the page changes nothing on your firewall. These buttons do. Each asks first, and says what
it will add the first time:

| Button | What fwdash adds or changes on OPNsense |
|---|---|
| Block an address | the alias `fwdash_blocklist` and a block rule at the top of WAN |
| Allow or block a country | the content of the GeoIP alias you already use |
| Pause internet, schedules, hold back new devices | the aliases `fwdash_paused` and `fwdash_lan_nets` and one block rule on your inside interfaces |
| Sinkhole | two aliases and two port forwards per device, one outbound NAT rule and one pass rule |
| Unban, start or restart a service, close a connection | only that |

By itself, fwdash only starts OPNsense's update check (every hour) and security audit (every 6 hours),
which install nothing, starts and ends the pauses you planned, and keeps the addresses of sinkholed
names up to date. When you switch on holding back new devices, it also adds each new device to
`fwdash_paused`.

## Requirements

- OPNsense 24.1 or newer (rules made in the new "Rules [new]" editor are visible to the API)
- Docker with Compose
- Optional, each enables its own part: Suricata (Intrusion Detection), Kea DHCP, WireGuard, CrowdSec
  plugin, Zenarmor, ACME client plugin, Unbound query logging

## Setup

### 1. API user in OPNsense

System > Access > Users: add a user (for example `fwdash`), give it the privileges below, then create
an **API key** for it. OPNsense downloads a file with the key and the secret.

To read:
- Diagnostics: Firewall Live View / Log, Traffic, System activity / health, Interface statistics,
  Configuration History
- Status: DHCP leases, Gateways, Services
- Services: Intrusion Detection, Unbound, Kea DHCP
- VPN: WireGuard, System: Firmware, Certificates
- (plugins) CrowdSec, Zenarmor, ACME client
- for *Why is this blocked?*: Diagnostics: PF Table IP addresses, Firewall: Groups, Status: Interfaces.
  Without them more of its answers are "not certain"

System: Firmware also lets fwdash start OPNsense's update check and security audit; neither installs
anything.

For the buttons: Firewall: Alias: Edit, Firewall: Rules: Edit, Diagnostics: Firewall states,
Services: restart, CrowdSec decisions. The sinkhole also needs Firewall: NAT: Port Forward and
Firewall: NAT: Outbound.

OPNsense has no read-only privilege for aliases and rules, so "Edit" is needed even just to read them.
Without it, the page has no blocked countries, rule usage or WAN rules, and the buttons for blocking,
pausing and the sinkhole do not work.

Make sure the rules you want to see in the live log have **Log** ticked.

### 2. Store the address, key and secret

They give access to your firewall, so keep them out of the project folder (which may be synced by
OneDrive or end up in git) and out of the container's environment (`docker inspect` shows it).

Put each value in its own file, with nothing else in it: `opnsense_url`, `opnsense_key` and
`opnsense_secret`.

**Windows**: put them in `%USERPROFILE%\.fwdash-opnsense`, where the example compose file looks.

**Linux**: put them for example in `/etc/fwdash/`, and set those paths under
`secrets:` in `docker-compose.yml`. The container runs as user 65532, so give it the files:

```sh
sudo chown 65532 /etc/fwdash/* && sudo chmod 400 /etc/fwdash/*
```

Docker refuses to start when a file under `secrets:` does not exist. Remove what you do not use in
three places: the list of the service, its `..._FILE` line, and `secrets:` at the bottom.

### 3. Run it

```sh
cp docker-compose.example.yml docker-compose.yml
# edit docker-compose.yml: WEB_HOSTNAME, TZ
docker compose pull
docker compose run --rm fwdash probe
docker compose up -d
```

`probe` only reads. It shows the fingerprint of OPNsense's certificate, for
`OPNSENSE_TLS_FINGERPRINT`, and per part whether the API user can read it, with the missing privilege.
It prints no addresses or names from your network.

Open `https://<WEB_HOSTNAME>:8084` right away and choose a password: until you do, anyone who can open
the page can choose it. The browser warns about fwdash's self-signed certificate.

- **Password**: opens the page and applies changes on OPNsense. Change it in the settings. If you forgot
  it, run `docker exec -it fwdash /fwdash password` on the Docker host: it asks for a new one and signs
  out every device
- **Wrong passwords**: after five in a row the address has to wait a minute, and you get a notification
  that says where they came from. This also works behind a reverse proxy on OPNsense itself; for one
  elsewhere, set `TRUSTED_PROXIES`
- **Certificate**: upload your own (`.pfx`, `.p12` or `.pem`) in the settings, or go back to the
  self-signed one there. An `http://` address is sent on to `https://`

**Coming from 2.2 or older?** A password in `WEB_PASSWORD` is taken over once, without the user name.
After that you can take `WEB_USER`, `WEB_PASSWORD` and their secrets out of your compose file. If you had
no login, fwdash asks you to choose a password.

**Coming from version 1?** Its database works here, history included. The page now uses HTTPS unless you
set `TLS_DISABLE: "true"`, which keeps it on `http://` as before. Stop the old
container, copy its `data` folder, and use the copy: replace `fwdash-data:/data` with `./data:/data`
in `docker-compose.yml`. On Linux it must belong to user 65532 (`sudo chown -R 65532:65532 data`).
Keep the old folder until you are happy with version 2; to go back, use it with the image
`ghcr.io/tomfriart/opnsense-fwdash:1.1.1`. To run both next to each other, give one another
`container_name` and change the left side of its `"8084:8080"`.

### 4. Notifications (optional)

Open **Settings** (the button next to the bell). Under **Sending**, fill in one or more:

- **Microsoft Teams**: open the channel's **⋯** menu > **Workflows** > **Send webhook alerts to a
  channel**, and copy the address it shows
- **ntfy**: the address of a topic with a long name that nobody can guess, and an access token
  (`tk_…`) if your server asks for one. Fill in the address your phone opens fwdash by, such as
  `https://192.168.1.2:8084`, and the notifications get buttons: block the sender, or approve or pause a
  new device. Each works once, for a day, and only where the phone can reach fwdash (at home or over your
  VPN). They need no password, so keep the topic secret. A name instead of an IP address must be in
  `ALLOWED_HOSTS`, and with HTTPS the phone must trust the certificate
- **Telegram**: the token of your bot and the chat to send to
- **Discord**: the address of a webhook of your channel

**Save**, then **Send a test**. These addresses are like passwords: the page shows a saved one only as
dots. The same page sets what to notify and from which limits, quiet hours, your own alert rules, the
watched devices and the muted signatures. If fwdash needs a proxy to reach the internet, set
`HTTPS_PROXY` on the container.

A message that a channel does not take is kept and tried again for a day, also after a restart. It then
says when it happened. Notifications held back by the quiet hours are only listed under the bell.

### 5. New devices and address reputation (optional)

Both are off until you set them up in **Settings**.

- **New devices**: switch it on and choose the networks. Everything fwdash knows at that moment is
  approved. It uses the rule of *Pause internet*, so only the networks in that rule can be chosen, and a
  waiting device still reaches your own networks. A server or container that makes up a new MAC address
  at each start is recognised when it has a fixed address, nothing else changed, and OPNsense's Kea
  gives out the addresses on that network; otherwise list it under *Never hold these back*. IPv4 only.
  Switch it off before you go back to a version older than 2.1: that one does not know the devices
  that wait, and they would stay without internet
- **Address reputation**: the API key of a free [AbuseIPDB](https://www.abuseipdb.com) account. fwdash
  then sends the public addresses you open to AbuseIPDB, keeps each answer for a day, and never shows the
  key again. *Remove the account* deletes the key and the answers. Without a key nothing is sent

## Settings

Every variable marked with * can also be read from a file, by adding `_FILE` to its name (a Docker
secret). Use one or the other, not both.

| Variable | Default | Meaning |
|---|---|---|
| `OPNSENSE_URL` * | (required) | `192.168.1.1`, `192.168.1.1:442` or `https://fw.example.lan`. Without `http(s)://` fwdash uses HTTPS. `OPNSENSE_HOST` is an older name for the same setting |
| `OPNSENSE_KEY` *, `OPNSENSE_SECRET` * | (required) | API key and secret |
| `OPNSENSE_TLS_FINGERPRINT` | (empty) | SHA-256 of OPNsense's certificate: only that certificate is trusted, so a self-signed one is safe to use. `docker compose run --rm fwdash probe` shows it; compare it with OPNsense before you use it |
| `OPNSENSE_INSECURE_TLS` | `false` | `true` accepts any certificate, so someone in between could read the key. Not needed with a fingerprint. It also applies to the AdGuard Home servers |
| `TRUSTED_PROXIES` | (empty) | addresses or networks of your own reverse proxies, comma separated, whose `X-Forwarded-For` header names the real sender of a threat, and who typed a wrong password for fwdash. Empty: for threats any address on a WireGuard or OpenVPN tunnel, for passwords only OPNsense itself |
| `ADGUARD_URL` *, `ADGUARD_USER` *, `ADGUARD_PASSWORD` * | (empty) | AdGuard Home, e.g. `http://192.168.1.1:3000`. Empty: fwdash reads the Unbound query log instead, if that is on |
| `ADGUARD2_…`, `ADGUARD3_…` | (empty) | up to two more AdGuard Home servers, each with its own `_URL`, `_USER` and `_PASSWORD` |
| `SINK` | (empty) | turns on the sinkhole: `<docker host IPv4>:<port>`, e.g. `192.168.1.2:8085`, with that port mapped for TCP and UDP in `ports:` |
| `LOCKOUT_MINUTES` | `1` | after 5 wrong passwords an address has to wait this many minutes (1-1440) |
| `LOCKOUT_DISABLED` | `false` | `true` = never lock anyone out |
| `WEB_HOSTNAME` | (empty) | the name you open fwdash by; put in the self-signed certificate, and checked against your own certificate at start-up |
| `ALLOWED_HOSTS` | (empty) | other host names you open fwdash with, comma separated. IP addresses and `localhost` always work |
| `TLS_CERT_FILE` | (empty) | instead of uploading your certificate in the settings: name of a `.pfx` (PKCS#12) file in the `ssl` folder next to the compose file. A replaced file is loaded within a minute; TLS 1.3 only. When it is empty, missing or cannot be opened, fwdash uses a self-signed certificate it makes itself. An expired certificate stays in use. fwdash notifies you of these, and 14 days before the certificate expires |
| `TLS_CERT_PASSWORD` * | (empty) | the password of the `.pfx` file |
| `TLS_DISABLE` | `false` | `true` = plain HTTP: your password can then be read on the way. Only behind a proxy that does HTTPS itself |
| `WEB_ALLOW`, `WEB_ALLOW_ENABLED` | (empty), `false` | who may open fwdash: addresses or CIDR ranges, comma separated, enforced when the second is `true` |
| `RETENTION_DAYS` | `7` | full detail kept for log, low threats and traffic. High and medium threats (the newest 20,000 of each) and hourly totals (30 d and 1 y) are kept 400 days, monthly totals 13 months |
| `BACKUP_KEEP` | `3` | daily database copies kept in `/data/backups`; `0` turns them off |
| `GEO_CITY` | `true` | `false` skips the DB-IP city database (about 130 MB, downloaded monthly) used to place blocks by town on the zoomed-in map |
| `SELF_VULN_CHECK` | `true` | `false` stops the daily check of fwdash's own Go version and libraries at OSV.dev |
| `TZ` | UTC | time zone, e.g. `Europe/Brussels`: for quiet hours, schedules, day and month totals and reports |
| `HTTP_PORT` | `8080` | port inside the container. To use another port on the host, change the left side of `ports:` |

## Good to know

- **Applying a change** on OPNsense applies everything that is waiting there. If someone left changes
  unapplied in OPNsense itself, applying the list of fwdash applies those too.
- **No password is needed** for closing one connection, fwdash's own settings, schedules you applied
  before and the buttons in notifications. A change that fails stays in the list with the reason, and
  does not stop the others.
- **Pause internet** blocks the device by its IPv4 address: on a network that also hands out IPv6
  addresses it could still reach the internet. fwdash must be running for a schedule to start or end.
- **Sinkhole**: traffic from the device to the chosen addresses (TCP and UDP on any port, and ping) is
  redirected to fwdash's fake server. Plain HTTP gets an empty `200 OK`; HTTPS connects but never
  finishes, as no certificate is sent. Outbound NAT must be on hybrid or manual. Large services share
  addresses, so other sites on the same address are sinkholed too for that device. Taking out the last
  address of a device deletes what was made for it.
- A watched device counts as offline when it has left the firewall's ARP table for 3 minutes. OPNsense
  keeps an idle device there for up to 20 minutes, so the alert can take that long.
- DHCP names come from **Kea**; with ISC DHCP devices are still found through ARP, without names.
- The internet speed and the open ports use the interface OPNsense calls WAN, whatever its
  description. The WAN status and WAN-down alert use the gateways with "WAN" in their name.
- A network port's counters include the VLANs on it. fwdash takes the traffic of the VLAN interfaces
  you assigned off their port. VLANs that are not assigned cannot be measured and stay included.
- The security audit is the one under System > Firmware > Run an audit > Security. "Update ready" means
  the waiting update brings a newer version; that usually fixes it, but only the next audit is sure.
- **After a power cut** fwdash is often up before OPNsense. It then tries again after 15 seconds, and
  a little longer each time, until OPNsense answers.
- **Long periods**: over 6 hours, charts and totals come from hourly totals, so a month or a year opens
  at once. Single events are kept for `RETENTION_DAYS`, high and medium threats for 400 days. In those totals, "allowed" also counts what
  OPNsense itself sent.
- **Who may open fwdash** (`WEB_ALLOW`): checks the address of each connection; `X-Forwarded-For` is
  ignored, as any client can send it. **Docker Desktop (Windows / Mac) hides the visitor's address**,
  so the list locks everyone out there. Limit access with the Windows firewall instead.
- fwdash keeps only a hash of your password (PBKDF2), in `/data/auth.json`. The health check and the
  buttons in notifications work without signing in; nothing else does.
- Other websites open in your browser cannot use fwdash: requests from another site and requests for an
  unknown host name (DNS rebinding) are refused. The browser gets a strict Content-Security-Policy.
- The container runs as an unprivileged user with a read-only filesystem, no Linux capabilities and
  `no-new-privileges`. `docker ps` shows `healthy` or `unhealthy`.
- **Database copies** are made daily in `/data/backups`. To go back: stop fwdash, copy one over
  `fwdash.db`, delete `fwdash.db-wal` and `fwdash.db-shm`, start it again.
- **Configuration copies** are in `/data/configs`. Passwords, keys and certificates are replaced by a
  short fingerprint before saving, so a change to them is still noticed.
- IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), downloaded monthly. It places an address
  where it is registered, often its provider's town, not where the sender is.
- One container per firewall: each has its own data and port.

## Development

```sh
cd go
go test ./...      # parsers are tested against anonymised OPNsense API samples in testdata/
```

The page is plain JavaScript in `static/js/` (no build step, no libraries): `main.js` starts it,
`grid.js` is the layout, `panels*.js` are the tiles, `full.js` the full views, `drawers.js` the side
panels, `actions.js` what can be changed on OPNsense, `charts.js` and `map.js` draw. The
Content-Security-Policy forbids inline scripts and styles and turning text into HTML; a test checks the
page files for it. The map is drawn by `go/mapgen` (`cd go && go run ./mapgen`).

To run your own build, use `build: .` in `docker-compose.yml` (see the example). With `./static` mounted,
changes there are live after a browser reload; Go changes need `docker compose up -d --build`.

## License

[MIT](LICENSE). Bundled data keeps its own licence: IP geolocation by DB-IP
(CC BY 4.0, downloaded at runtime) and the world map from Natural Earth (public domain), by way of
[world-atlas](https://github.com/topojson/world-atlas) (ISC).

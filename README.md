# Stormwarden

Dockerized Go service for diagnosing intermittent DNS and internet problems on a home network. It compares independent probes at each layer, classifies incidents with evidence and a confidence level, and serves a password-protected dashboard.

## Diagnostic architecture

Stormwarden finds the lowest layer that is demonstrably healthy, then estimates where failure begins.

```
Stormwarden (Docker bridge in stock Compose)
     |
     +---- Local resolver ICMP + randomized TCP/UDP DNS
     +---- Public UDP DNS + fresh DoH (+ optional TCP DNS)
     |
     +---- LAN Gateway ICMP
     |
     +---- ISP first hop ICMP (optional / auto)
     |
     +---- Public ICMP target
     |
     +---- TCP Target A (IP)
     +---- TCP Target B (IP)
     +---- TCP Target C (IP)
     |
     +---- HTTP/HTTPS probes (DNS + TCP-after-DNS + TLS + TTFB)
```

TCP-to-IP, hostname DNS, and TCP-after-DNS are recorded separately so a DNS failure cannot contaminate an IP TCP test.

Normal polling runs every 15 seconds. [Network evidence](docs/network-diagnostics.md) records the first affected cycle, including short symptoms that never open an alert. Linux socket observations and carrier details from existing status reads add no scheduled network requests. Extra TCP DNS, persistent HTTP comparisons and extended bursts are opt-in.

## Measurements

- Randomized local DNS TCP and UDP checks on standard port `53`
- Direct public UDP and DNS-over-HTTPS control checks
- Multiple independent TCP-to-IP controls (default Cloudflare, Google, Quad9)
- HTTP DNS, connect, TLS, time-to-first-byte, total duration, and status
- Optional bounded transfer-speed test
- Configurable fixed asset loads every 30 seconds and cache-busted loads every 5 minutes, capped at 512 KiB each
- On-anomaly ICMP bursts to the local resolver, gateway, ISP hop, and a public target
- Optional bounded traceroute after repeated upstream loss
- Optional NIC error/drop deltas during bursts
- Evidence-based incident classification with confidence and contradictions
- Optional Pi-hole v6 query and FTL diagnostic correlation for local DNS incidents
- Manual annotations for network changes (`stormwarden annotate "..."`)

Probe traffic profiles are selectable in UI:

| Profile | Transfer probe | Estimated traffic |
| --- | --- | --- |
| Minimal | Disabled | Very low |
| Low | 256 KiB every 15 minutes | About 0.75 GB/month |
| Detailed | 5 MiB every 15 minutes | About 15 GB/month |

Asset traffic is separate from the selected profile. Configure up to eight targets in Probe settings. `Name|URL` runs every 30 seconds. `Name|cache-bust|URL` adds a random query and runs every 5 minutes. Downloads stop after 512 KiB. The defaults use a fixed 21 KiB YouTube thumbnail and a cache-busted 32 KiB Cloudflare test response, totaling about 2.1 GB/month.

## Run

Compose publishes the UI on `APP_PORT` (default `8080`) and adds `NET_RAW` for ICMP. Set `GATEWAY_ADDR` to the LAN router; the container default route is the Docker bridge.

```sh
cp .env.example .env
# Edit APP_PASSWORD and LOCAL_DNS_ADDR. Set GATEWAY_ADDR if auto-detect is wrong.
mkdir -p data
sudo chown -R 100:101 data
docker compose up -d --build
```

Open `http://HOST-IP:8080`.

To publish observations to an MQTT broker, set `MQTT_BROKER` in `.env`.
See [MQTT telemetry](docs/mqtt.md) for authentication, TLS, discovery, topic schemas, and event delivery.
To see network health and active incidents in Home Assistant, install [Stormwarden Companion](https://github.com/adamcsk1/ha-stormwarden-companion) through HACS.

To serve under a subpath, set `BASE_HREF=/stormwarden/` in `.env`, recreate the
container, and open `http://HOST-IP:8080/stormwarden/`. The reverse proxy must
forward the full path unchanged (do not strip `/stormwarden`). Empty or `/`
keeps root hosting. Leading and trailing slashes are normalized; nested paths
are supported. Path segments may contain letters, digits, hyphens and underscores.
The Docker healthcheck continues to use `/healthz`.

Update on the NAS after pulling:

```sh
git pull
docker compose pull
docker compose up -d
```

The image is published to GitHub Container Registry after CI passes on `main`.

For HTTPS behind reverse proxy, set `APP_COOKIE_SECURE=true`. Do not expose the UI to the internet.

### Install as an app (PWA)

Serve Stormwarden over **trusted HTTPS**, at the root or under the configured `BASE_HREF`. `localhost` is also allowed for development; ordinary `http://HOST-IP:8080` does not support service workers or PWA installation. A reverse proxy must preserve the configured prefix for all requests, including the service worker, manifest, offline page, and static assets, without caching authenticated responses. Set secure cookies for HTTPS.

- In Chrome or Edge, use the browser's install menu. On iPhone/iPad, use Safari's **Share → Add to Home Screen**. Stormwarden has no custom install button. Availability depends on the browser and device.
- Installed windows use the app name, shield icon, and standalone display. Monitoring still runs on the Stormwarden server, not in the browser's background. This feature does not add web push notifications.
- Only an explicit list of public static assets and the offline page is cached. Dashboard HTML, login responses, measurements, exports, and action requests are never saved by the service worker. Private HTTP responses use `Cache-Control: no-store`.
- When Stormwarden cannot be reached, navigation shows a branded offline page, not old monitoring data. Connection errors in an already open page show a warning that displayed measurements may be outdated. Recovery actions are never queued for later replay.
- New asset versions install in the background and can activate after all Stormwarden windows close. To update sooner, save any edits and select **Update available · Reload** in Settings. Only that window reloads. Old Stormwarden public caches are removed on activation, without touching other applications' caches. Returning from the browser's back/forward cache reloads the page to recheck authentication.

The raster install/email icons are derived from the existing shield artwork. To regenerate them, run `python scripts/generate-icons.py` in a development environment with Pillow installed; production does not need Python or Pillow.

Annotate a network change:

```sh
docker compose exec stormwarden stormwarden annotate "Disabled Omada IDS/IPS"
```

## Configuration

Open **Settings → Collection → Network diagnostics** to choose which checks run. Standard settings cover packet loss and routing, local evidence and additional network checks. Expand **Advanced settings** to adjust how much context to keep before a trigger and after recovery (90 and 60 seconds by default). Under **Settings → Connections → MQTT telemetry**, choose whether to publish TCP and WAN summaries.

On the first start after installation or upgrade, Stormwarden imports [these 11 preferences](docs/network-diagnostics.md#configuration) from the container environment into SQLite. Keep your existing `.env` and data volume for the upgrade. After import, use the UI: changes take effect without restarting and survive **Clear recorded data**. Probe targets, credentials, the trusted WAN source and resource limits remain deployment settings.

| Variable | Default | Purpose |
| --- | --- | --- |
| `APP_PASSWORD` | required | UI password |
| `APP_PORT` | `8080` | Host port published for the UI |
| `BASE_HREF` | `/` | UI base path, e.g. `/stormwarden/`; also scopes cookies and PWA installation |
| `LOCAL_DNS_ADDR` | `127.0.0.1:53` | Local resolver endpoint (no plugin required) |
| `STORMWARDEN_PLUGIN_DNS_URL` | disabled | Pi-hole v6 API base URL |
| `STORMWARDEN_PLUGIN_DNS_PASSWORD` | disabled | Pi-hole v6 application password |
| `STORMWARDEN_PLUGIN_DNS_ALLOW_INSECURE_HTTP` | `false` | Allow API credentials over HTTP on a trusted LAN |
| `PUBLIC_DNS_ADDR` | `1.1.1.1:53` | Control DNS endpoint |
| `DOH_PROBE_URL` | Cloudflare DoH | DNS-over-HTTPS control endpoint |
| `HTTP_PROBE_URL` | Google 204 endpoint | Small HTTP timing target |
| `HTTP_DNS_ADDR` | `LOCAL_DNS_ADDR` | Resolver used by HTTP probes |
| `HTTP_EXPECTED_STATUS` | `204` | Required probe response; `0` = any 2xx/3xx |
| `TRANSFER_PROBE_URL` | Cloudflare speed endpoint | Bounded transfer target |
| `ASSET_PROBES` | YouTube + Cloudflare test | Initial asset targets |
| `TCP_CONTROLS` | CF/Google/Quad9 `:443` | Independent TCP-to-IP controls `name\|host:port;...` |
| `GATEWAY_ADDR` | auto | LAN router IP. Set this if discovery is wrong. |
| `ISP_HOP_ADDR` | empty | A fixed ISP first hop overrides automatic discovery. |
| `PING_PIHOLE_ADDR` | host of `LOCAL_DNS_ADDR` | Local resolver ICMP target |
| `PING_INTERNET_ADDR` | `1.1.1.1` | Public ICMP target |
| `DIAG_BURST_COUNT` | `10` | Pings per burst target |
| `DIAG_BURST_INTERVAL_MS` | `150` | Spacing between burst pings |
| `DIAG_BURST_COOLDOWN` | `2m` | Minimum time between bursts |
| `DIAG_BURST_TIMEOUT` | `8s` | Time budget for the existing ICMP/trace collection |
| `WAN_COUNTER_SOURCE` | empty | Plugin ID for passive WAN rates, e.g. `teltonika` |
| `TRACEROUTE_MAX_HOPS` | `15` | Traceroute cap |
| `TRACEROUTE_COOLDOWN` | `10m` | Minimum time between traces |
| `APP_TIMEZONE` | `Europe/Budapest` | Display timezone |
| `APP_COOKIE_SECURE` | `false` | Require HTTPS session cookies |
| `DATA_PATH` | `/data/stormwarden.db` | SQLite location in image |
| `EXPORT_DIR` | `/data/exports` | Generated reports |
| `SMTP_HOST` | empty (off) | SMTP server. Set with `SMTP_TO` to enable mail |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USER` | | SMTP login |
| `SMTP_PASSWORD` | | SMTP password |
| `SMTP_FROM` | | From address (falls back to user / first To) |
| `SMTP_TO` | | Recipient(s), comma-separated |
| `SMTP_STARTTLS` | `1` | STARTTLS on 587 |
| `SMTP_SSL` | `0` | SMTPS (port 465); set `SMTP_STARTTLS=0` with this |
| `SMTP_INSECURESKIPVERIFY` | `false` | Skip TLS cert verify (self-signed SMTP) |
| `STORMWARDEN_PLUGINS_FILE` | empty (off) | Device manifest; see [Device plugins](#device-plugins-polling-push-and-optional-controls) |
| `STORMWARDEN_PLUGINS_DIR` | empty (off) | Directory of instance manifests; mutually exclusive with `STORMWARDEN_PLUGINS_FILE` |
| `STORMWARDEN_PLUGIN_TARGET_URL` | | Device API origin |
| `STORMWARDEN_PLUGIN_TARGET_USERNAME`, `STORMWARDEN_PLUGIN_TARGET_PASSWORD` | | Device credentials for password login |
| `STORMWARDEN_PLUGIN_TARGET_TOKEN` | | Device API token instead of password login |
| `STORMWARDEN_PLUGIN_TARGET_ALLOW_INSECURE_HTTP` | `false` | Allow HTTP on a trusted LAN |
| `STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY` | `false` | Skip TLS certificate verification for a self-signed device |

## Email alerts

Optional. Set `SMTP_HOST` and `SMTP_TO` (same names as elprotector). Empty = no mail.

With SMTP configured, open **Settings → Connections → Email notifications** to choose incident alerts and reminders, modem recovery results, SIM switch results, and digest frequency. All three alert types default to on. Saving takes effect without restarting. Turning off an alert type cancels its pending retries. Re-enabling it does not replay old recovery or SIM results; an incident that is still open can alert again. These preferences do not change monitoring, recovery actions, digest contents, or the manual SMTP test.

Weekly and monthly digests are both enabled by default. Existing installations keep their saved frequency. Weekly mail is due Monday at 08:00 and monthly mail on the first at 08:00 in `APP_TIMEZONE`. Each covers the previous calendar week or month, ending at local midnight. The first digest is scheduled for the next matching day (including today). If both schedules coincide, each gets its own email.

The cards show new incidents, the longest recorded incident duration **within the period**, and how many incidents were still open at period end. A carried-over incident can be the highlight without counting as new. Confirmed modem recovery and verified SIM-switch outcomes appear separately, without implying they caused an incident to close. Quiet periods get a compact summary. “Coverage incomplete” means at least one 15-minute interval lacked an aggregate observation in raw history and retained rollups; the digest is not an uptime guarantee.

Highlights use severity observed within the reporting period. Older incidents that cross a period boundary may show “severity unavailable for this period” if no period-specific observation was retained.

Digests run after immediate notifications and never start probes or generate exports. SQLite preserves the schedule and prepared message; a failed submission retries after 15 minutes. A restart resumes outstanding periods. Clearing recorded data discards queued digests and keeps the selected frequency. Disabling a cadence pauses it. As with alert mail, a crash between SMTP acceptance and local acknowledgement can produce a duplicate.

Incident alerts, modem-recovery notifications, and SMTP test messages include a Stormwarden-styled HTML version with dark green cards, mint accents, and an embedded shield logo. A plain-text alternative preserves the original notification details. The logo is attached inside the message, so no external image fetch or tracking service is needed. HTML content is escaped; mail-client rendering can vary, especially in Outlook and forced light/dark modes. Delivery cadence and retry behavior are unchanged.

Mail is sent for **error** and **critical** incidents in:

- `internet_outage`
- `wan_or_isp_packet_loss`
- `host_or_nic`
- `local_network_or_host`
- `external_dns`
- `dns_resolution_failure`
- `local_dns`
- `radio_poor:<instance-id>` (poor radio readings from a device plugin; two qualifying samples at least five minutes apart). The historical `teltonika` instance uses `radio_poor`. Each instance has its own alert cadence.

Warnings, gateway ICMP, single-path DNS, assets, HTTP/TLS remote, and probe-health events are not mailed.

Per category, not per poll (same cadence as elprotector):

1. First opened
2. Still open 8 hours after first seen
3. Still open 4 hours after that
4. Then once a day until it is gone

Gone → cadence resets after that alert was sent. An unsent alert is kept and sent once when SMTP works again; that mail names the problem time, not only the send time. No all-clear mail. A failed SMTP send does not advance the counter and does not stop probing. Failed attempts wait 15 minutes before retry. SMTP runs in the background with a 30s timeout so a dead WAN cannot stall health checks.

## Device plugins: polling, push, and optional controls

Stormwarden ships the Python [Teltonika plugin](plugins/teltonika/) in the image. Select the [bundled manifest](plugins/teltonika/devices.json) with `STORMWARDEN_PLUGINS_FILE=/opt/stormwarden/plugins/teltonika/devices.json`. No mount is needed. The manifest enables all six capabilities; automatic recovery requires a separate opt-in. The Docker image includes Python. Standalone binaries accept the same manifest path and use the embedded plugin if it is not installed there; put Python 3.10 or later on `PATH`.

**Upgrading:** `TELTONIKA_*` variables are no longer read. Before recreating the container, update your Compose environment and select the manifest above. Rename `TELTONIKA_URL`, `TELTONIKA_USER`, and `TELTONIKA_PASSWORD` to `STORMWARDEN_PLUGIN_TARGET_URL`, `STORMWARDEN_PLUGIN_TARGET_USERNAME`, and `STORMWARDEN_PLUGIN_TARGET_PASSWORD`. Set the username explicitly (use `admin` if you relied on the old default), or use `STORMWARDEN_PLUGIN_TARGET_TOKEN` instead of username/password. Carry `TELTONIKA_ALLOW_INSECURE_HTTP` and `TELTONIKA_INSECURESKIPVERIFY` over to `STORMWARDEN_PLUGIN_TARGET_ALLOW_INSECURE_HTTP` and `STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY` if needed. Keep the data volume and bundled ID `teltonika` to retain history and recovery settings. Give replacement devices new IDs.

Entries that use the shipped Teltonika scripts receive the same startup checks in any manifest. Supply an HTTPS URL with a host and without credentials, query, or fragment; HTTP requires an explicit opt-in. The HTTP and TLS flags accept `true`/`false`, `t`/`f` (case-insensitive), and `1`/`0`. An unset or empty flag defaults to false. These rules do not apply to entries using only custom scripts.

### Pi-hole DNS API plugin

`LOCAL_DNS_ADDR` selects the resolver for core probes, whether or not it runs Pi-hole. For optional Pi-hole v6 API evidence and a Settings health check, use a dedicated application password and select the [bundled DNS manifest](plugins/pihole/devices.json):

```dotenv
STORMWARDEN_PLUGINS_FILE=/opt/stormwarden/plugins/pihole/devices.json
STORMWARDEN_PLUGIN_DNS_URL=https://dns.example/api
STORMWARDEN_PLUGIN_DNS_PASSWORD=your-application-password
```

Compose forwards these variables to the service. Only the DNS instance maps them to its subprocess's generic target settings. HTTPS is the default; set `STORMWARDEN_PLUGIN_DNS_ALLOW_INSECURE_HTTP=true` only on a trusted LAN. Docker ships the scripts and Python. Standalone binaries embed the same scripts and require Python 3.10+ on `PATH` when using this plugin; plain DNS monitoring does not require Python.

**With Teltonika:** use [one file per integration](#load-built-ins-from-a-mounted-manifest-directory), or mount the [combined manifest](examples/plugins/router-and-dns.json) read-only (e.g. `./examples/plugins/router-and-dns.json:/plugins/devices.json:ro`), set `STORMWARDEN_PLUGINS_FILE=/plugins/devices.json`, and configure both sets of mapped credentials. The non-managed DNS entry can appear before or after the router. Its `name` labels the API card and incident evidence; the core probes remain Local DNS. Configure at most one DNS API provider. Removing its entry removes its features without affecting the router or the core probes.

**Upgrading:** rename `PIHOLE_DNS_ADDR` to `LOCAL_DNS_ADDR`, including in custom Compose files. The old resolver key is rejected at startup. `PIHOLE_API_URL`, `PIHOLE_API_PASSWORD`, and `PIHOLE_API_ALLOW_INSECURE_HTTP` no longer enable an integration. To keep the API, select a manifest and move those values to its mapped URL, password, and optional HTTP flag. Existing probe IDs and history remain intact.

### Load built-ins from a mounted manifest directory

Mount `./plugins:/plugins:ro` under the service's `volumes`, clear `STORMWARDEN_PLUGINS_FILE`, and set `STORMWARDEN_PLUGINS_DIR=/plugins` in `.env`. Put these two files in the mounted host directory to enable both built-ins:

`router.json`:
```json
{"id":"teltonika","builtin":"teltonika"}
```

`dns.json`:
```json
{"id":"dns","name":"Office Pi-hole","builtin":"pihole"}
```

Built-ins use their shipped scripts, display name, managed status, and environment mappings. Keep your existing Teltonika and Pi-hole credentials in the environment. To use different variable names, supply a complete `target_env` mapping and forward those variables in Compose. Custom plugins specify `scripts` instead of `builtin`; push-only instances still work.

On startup Stormwarden reads only top-level `*.json` files, one object per file. Scripts alongside them are never discovered automatically. When migrating a combined manifest, preserve instance IDs and move each object into its own file; remove the old array file from this directory. With multiple managed routers, set `"primary": true` on the one carrying the host's route. Filename order does not select the primary. After changing Compose or `.env`, run `docker compose up -d --force-recreate stormwarden`; after editing only the mounted manifests, restart the service.

### Mount a folder now, keep using built-in Teltonika

You can prepare a folder for custom scripts without activating them. From the directory containing `compose.yaml`, run `mkdir -p plugins` and add this to `compose.override.yaml`:

```yaml
services:
  stormwarden:
    volumes:
      - ./plugins:/plugins:ro
```

Keep `STORMWARDEN_PLUGINS_FILE=/opt/stormwarden/plugins/teltonika/devices.json` and your Teltonika credentials in `.env`, then run `docker compose up -d stormwarden`. `./plugins` is the folder on your host; `/plugins` is its read-only location in the container. Stormwarden runs only scripts listed in the selected manifest. Do not mount over `/opt/stormwarden/plugins`, which would hide the shipped files.

### Run Teltonika and a custom reader together

1. Copy the manifest from the running container to your host. You do not need to copy the Teltonika scripts:

   ```sh
   mkdir -p plugins/my-router
   docker compose cp stormwarden:/opt/stormwarden/plugins/teltonika/devices.json ./plugins/devices.json
   ```

2. Put your [Python radio reader](#write-a-script) at `./plugins/my-router/read_radio.py`. In `./plugins/devices.json`, keep the existing `teltonika` entry and its ID to preserve its history and recovery settings. Add the following object to the array. This reader is not managed, so its position does not change which router supplies the controls.

   ```json
   {
     "id": "my-router",
     "name": "My custom router",
     "scripts": {"read_radio": "/plugins/my-router/read_radio.py"},
     "target_env": {"URL": "MY_ROUTER_URL"}
   }
   ```

3. Keep the mount and forward the new reader's URL in `compose.override.yaml`:

   ```yaml
   services:
     stormwarden:
       volumes:
         - ./plugins:/plugins:ro
       environment:
         MY_ROUTER_URL: ${MY_ROUTER_URL:?set MY_ROUTER_URL in .env}
   ```

   In `.env`, change `STORMWARDEN_PLUGINS_FILE` to `/plugins/devices.json` and set `MY_ROUTER_URL` to your second router's URL. Keep the existing Teltonika credentials. The custom script receives `MY_ROUTER_URL` as `STORMWARDEN_PLUGIN_TARGET_URL`; its script and manifest paths are both **container paths**.

4. Apply the configuration and verify both devices:

   ```sh
   docker compose config --quiet
   docker compose up -d --force-recreate stormwarden
   ```

   Fetch a fresh Teltonika reading in Diagnostics, then check History for a reading from `my-router`. To return to Teltonika only, select the bundled manifest in `.env` and recreate the service; the folder can stay mounted.

`target_env` maps settings to **environment variable names**, not secret values. Each script sees only its mapped `STORMWARDEN_PLUGIN_TARGET_URL`, `STORMWARDEN_PLUGIN_TARGET_USERNAME`, `STORMWARDEN_PLUGIN_TARGET_PASSWORD`, `STORMWARDEN_PLUGIN_TARGET_TOKEN`, `STORMWARDEN_PLUGIN_TARGET_ALLOW_INSECURE_HTTP`, or `STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY`, plus private runtime storage in `STORMWARDEN_PLUGIN_STATE_DIR`. The directory lasts for the service process lifetime. Scripts run as the service user; the environment filter is not a sandbox.

Configure the router carrying the **Stormwarden host's route** as primary. In directory mode, set `"primary": true` when using multiple managed routers. In single-file mode the first managed device remains primary unless explicitly overridden. It supplies the main dashboard and WAN incident evidence and is the only router eligible for automatic connection recovery. Secondary devices can monitor carrier fallback, but cannot automatically restart: host traffic cannot distinguish an idle secondary 5G carrier from genuine fallback. Additional managed devices have their own diagnostics and SIM controls. Non-managed instances can poll radio readings or events, or receive pushes with no script. Records from every source appear in History and `device-records.jsonl`.

Enabling monitoring on a secondary router does not authorize restarts if it later becomes primary. When upgrading from shared plugin settings, Stormwarden retains those settings as monitoring preferences regardless of device order. Enable automatic recovery explicitly on the intended primary router. Upgrades directly from the pre-plugin Teltonika database retain its existing recovery authorization.

If the database already ran the earlier plugin migration, Stormwarden disables automatic restarts once because that migration did not reliably distinguish monitoring from restart consent. Monitoring preferences and cooldown durations are retained. Re-enable recovery on the intended primary after upgrading.

Radio incident evidence is counted per source using observation time. Readings less than five minutes apart are retained but cannot advance the same poor or healthy streak twice. The reading, evidence state, and any incident change are committed together, so a failed write can be retried with the same record ID.

### Write a script

Stormwarden starts the configured Python script directly with a five-second deadline (ten seconds for DNS API operations, including session cleanup). Read one JSON request from stdin (`version`, `capability`, `arguments`); print one JSON result to stdout (64 KiB maximum). Exit nonzero on failure. Raw stderr is not published. Only configure capabilities the device supports:

| Capability | Input and output |
|---|---|
| `check_dns_health` | Read-only. Return e.g. `{"result":{"cleanup_uncertain":false,"pid":42,"uptime_ms":65000}}`. |
| `correlate_dns_query` | Read-only. Input: `probe_ms` (Unix milliseconds) and `query` (exact probe name). Return `cleanup_uncertain`, `query` (`observed`, `not_observed`, or `unavailable`), optional `status`, `upstream`, `reply`, `reply_time` (ms), and `types` (up to three diagnostic types) in `result`. Partial results may include `failure` (`authenticate`, `queries`, `messages`, `health`, or `logout`) and `http_status`. Never return session IDs, unrelated queries, or raw message bodies. |
| `read_radio` | Return one `radio_sample` as below. Omit unknown measurements. |
| `read_events` | Return a `device_event` or an array of events with stable IDs; `[]` means no new events. Polled at startup and every five minutes. |
| `read_modem_state` | Return `{ "id":"modem1", "sim":"1", "safe":true, "switch_safe":true, "connected":true, "radio":{"band":"B3","nr_arfcn":"427010"} }`. Report an error if modem identity is ambiguous. `safe` means ready for a connection restart; `switch_safe` means ready for manual switching. Report carrier evidence independently of advertised mode. |
| `read_sim_state` | Given `{"modem":"modem1"}`, return two physical slots, e.g. `[{"id":"a","slot":1,"default":true},{"id":"b","slot":2,"default":false}]`. Reject ambiguous or unsupported layouts. |
| `activate_sim`, `set_default_sim` | Given `{"modem":"modem1","id":"b","slot":"2"}`, perform only the requested operation. Return `{"accepted":true}` on acceptance. |
| `restart_connection` | Given `{"modem":"modem1"}`, restart the mobile data connection and return `{"accepted":true}`. Never reboot the device or retry an ambiguous write. |

For Teltonika, each supported capability has a matching `/opt/stormwarden/plugins/teltonika/<capability>.py` entry point. The adapter handles login and session reuse. Stormwarden handles action serialization, confirmation, observation, recovery cooldown, and notifications. Configure `read_modem_state` and `restart_connection` for guarded recovery; add `read_sim_state`, `activate_sim`, and `set_default_sim` for manual switching.

#### Optional automatic SIM failover

Under **Settings → Recovery and maintenance → SIM failover**, choose two different physical slots on the router that carries the Stormwarden host's route. Failover is off by default. Only the primary managed plugin with `read_modem_state`, `read_sim_state`, and `activate_sim` qualifies. `activate_sim` must change only the active slot, not the boot default. For automatic writes, `read_modem_state` must also return a stable, opaque `hardware_id` (1–64 letters, digits, dots, underscores or hyphens) that distinguishes physical modems. The bundled Teltonika adapter hashes the modem IMEI locally when available. Without a verified identity, manual controls still work but automation cannot be enabled. Reauthorize in Settings after replacing the router or changing its plugin identity or endpoint.

- **Outage:** The default threshold is three continuous minutes. The HTTP probe and TCP controls to at least two distinct public IPs must confirm failure. Local DNS, Pi-hole API errors, stale readings, and one bad site cannot trigger failover.
  - **Current limitation:** The outage check expects an HTTP sample named `http`, but completed HTTP probes use a redacted URL as their target. Even if all TCP controls fail, the outage can remain `unknown`. This also affects outage-based connection recovery. Diagnostic results never substitute for that missing confirmation.
- **Poor quality (optional):** Uses the same duration. While internet is reachable, TCP connections to at least two distinct public IPs must repeatedly fail or take at least one second. Controls with duplicate names are excluded from quality decisions. This measures failed or slow connections, not modem signal strength.
- **Return to main:** Enabled by default when opting into failover. Each trial briefly interrupts service. After the cooldown (30 minutes by default), Stormwarden activates main and verifies fresh connectivity. It allows three minutes for reconnection and checks for at least 30 seconds of recovery. If verification fails while main is confirmed active, it attempts to restore secondary and waits another cooldown. If the router is temporarily busy or unreadable at the verification deadline, Stormwarden keeps checking for up to three more minutes. It issues a rollback only after confirming the modem, active slot, and readiness; otherwise History records that the trial expired without a rollback. Turn off automatic return to stay on secondary.
- **Manual control:** A manual switch or default change pauses an enabled policy for that router until you resume it in Settings. Disabling automation leaves the current SIM alone and allows an in-flight command to finish observation. Pending commands and cooldowns survive container restarts; commands are not replayed. Avoid competing automatic SIM-switch rules on the router.
- **History and SMTP:** History shows the latest 100 attempts, including manual switches and default-only changes. Router confirmation and internet verification are distinct. With SMTP configured, completed attempts queue an email even if SMTP is temporarily unreachable. A failed trial with rollback produces one summary. As with other SMTP deliveries, interruption after the server accepts mail but before local acknowledgement can produce a duplicate.

### Record format and push

```json
{"version":1,"type":"radio_sample","id":"reading-481","observed_at":"2026-12-11T09:00:00Z","rsrp_dbm":-97,"sinr_db":12}
```
```json
{"version":1,"type":"device_event","id":"failover-481","observed_at":"2026-12-11T09:01:00Z","event":"wan_failover","message":"Switched to cellular backup"}
```

Radio fields: `rssi_dbm`, `rsrp_dbm`, `rsrq_db`, `sinr_db`, `rscp_dbm`, `ecio_db`, `band`, `ca_bands` (`+`-separated), `ca_count`, `operator`, `network_type`, `cell_id`, `tac`, `lte_pci`, `nr_pci`, `earfcn`, `nr_arfcn`, `mcc`, `mnc`. Signal measurements are numbers; cell identifiers and channel numbers are strings. Do not include raw API responses, credentials, or SIM PINs.

Send one record via HTTPS `POST <BASE_HREF>/api/v1/plugin-records` with `Authorization: Bearer <instance token>`. Tokens must be distinct and at least 32 bytes. Keep the sender's token in `STORMWARDEN_PUSH_TOKEN`, separate from router credentials. Source comes from authentication. A `204` acknowledges durable storage; retry the identical ID and payload after a network error. A conflicting payload returns `409`. Deduplication follows raw data retention. Push accepts observations only. See [`examples/plugins/push_event.py`](examples/plugins/push_event.py) for a runnable sender.

For passive rates, select the sender with `WAN_COUNTER_SOURCE` and push [WAN counter readings](docs/network-diagnostics.md#carrier-and-wan-observations). A `radio_sample` can also include carrier details. If the monitor cannot retain a new upload's diagnostics, it returns `400` without consuming the record ID.

## Teltonika mobile radio

Optional. Stormwarden polls RutOS Web API (`POST /api/login`, `GET /api/modems/status`) every 5 minutes for RSSI, RSRP, RSRQ, SINR, band, cell, operator, and carrier aggregation. Opening a WAN/DNS incident also fetches once, unless a poll already ran in that 5-minute window. One in-flight request, 5s timeout. Failures are logged and never change probe severity.

Request diagnostics record connection stage, TCP/TLS timing, time to first byte, HTTP status, connection reuse, lock wait, and a safe error category. They appear in console logs and persist in SQLite for 30 days, including across restarts. Manual checks are labeled `manual`; scheduled and incident-triggered checks are labeled `poll`. Diagnostics use allowlisted fields, never credentials, headers, bodies, or raw error text. Plugin credentials and target URLs are omitted from exported settings. To investigate a failure, run a manual modem check and export that period; old failures cannot be reconstructed.

Self-signed HTTPS:

```
STORMWARDEN_PLUGINS_FILE=/opt/stormwarden/plugins/teltonika/devices.json
STORMWARDEN_PLUGIN_TARGET_URL=https://192.168.1.1
STORMWARDEN_PLUGIN_TARGET_USERNAME=stormwarden
STORMWARDEN_PLUGIN_TARGET_PASSWORD=...
STORMWARDEN_PLUGIN_TARGET_INSECURE_SKIP_VERIFY=true
```

### Manual SIM switching (RUTX50)

The Mobile radio card on Overview and Diagnostics shows the router-reported active SIM, connection status, and observation time. SIM status is read every 30 seconds, independently of radio metrics and automatic recovery. During a manual switch it is checked every 5 seconds for up to 3 minutes. A connected modem does not by itself prove internet access.

On Overview, follow **Radio details** to **Diagnostics → Mobile radio** to switch SIMs. **Switch to SIM 1/2** activates that physical slot and then makes it the default SIM, which also affects selection after a router reboot. **Set SIM 1/2 as default** can update the already-active slot without switching it. Changing SIM briefly interrupts mobile connectivity. Existing router automatic SIM-switch rules can subsequently select another SIM.

Stormwarden requires exactly one identifiable modem with two unambiguous physical SIM configurations. It rechecks active state before sending a switch, coordinates with automatic modem recovery, and never automatically repeats a write after an error or timeout. If activation succeeds but saving the default fails, the UI reports that separately; check permissions and use **Set SIM as default** after verification ends. After a restart Stormwarden resumes observing pending operations without replaying the switch.

Manual switching allows leaving a missing, failed, or PIN/PUK-locked SIM when the active slot and modem are identifiable. Busy, initializing, disabled, and unknown modem states remain blocked. Automatic connection recovery retains its stricter eligibility rules. If saving the default fails, the specific failure remains visible after verification times out.

API contract checked against the official [RutOS 07.26.3 / API v1.18.2 schema](https://developers.teltonika-networks.com/docs/7.26.3_v1.18.2.json). Activation uses `POST /api/modems/{id}/actions/switch_sim` (next SIM); default selection uses `PUT /api/sim_cards/config/{id}` with `{"data":{"primary":"1"}}`. Both active slot and default configuration must be observed before success is reported. Concurrent changes made directly on the router cannot be locked by Stormwarden.

For switching, use a dedicated router account with API read access to `/modems/status` and `/sim_cards/config`, write access to `/sim_cards/config/*`, and permission for `/modems/*/actions/switch_sim`. Keep other permissions restricted. A read-only account can still display active SIM status; denied writes are reported in the card. SIM configuration response bodies (which can contain PINs) are never logged or exported.

### Read-only WebUI user

Do not use `admin` / `root`. On the router:

1. **System → Administration → User Settings → System Users**
2. Add a user, group **`user`**. No SSH.
3. Edit the **`user`** group:
   - **Hide sensitive information:** on
   - **Write action:** Deny
   - **Read action:** Allow
    - **Read access** (paths after `#` in the WebUI URL):

| Path | Page |
| --- | --- |
| `status/network` | **Status → Network** (Mobile: RSSI, RSRP, RSRQ, SINR, CA, cell) |
| `status/overview` | **Status → Overview** (login landing; needed so the user can open WebUI) |

Also allow **API read** for `/modems/*` (or `/modems/status`). Stormwarden uses `GET /api/modems/status`, not WebUI JSON-RPC.

If a path 404s in group settings, open that page as admin and copy the URL starting at `#`. Example: `https://192.168.1.1/#/status/network` → `status/network`.

Default `user` cannot read Network or the modem API. Without `/modems/status` read, the health check returns HTTP 403.

### Optional degradation recovery

After a successful Teltonika connection check, **Probe settings → Teltonika degradation recovery** offers automatic mobile connection recovery. It is **disabled by default**. Enabling it declares that 5G is expected, including when 4G internet still works. Select the minimum time between attempts: **30 minutes, 1 hour, 4 hours (default), 8 hours, 16 hours, or 24 hours**. This is a cooldown, not a periodic restart schedule.

- Observed LTE carriers without an NR carrier must persist for at least **10 minutes**, sampled once a minute. LTE bands (`B...`) or EARFCN identify LTE; NR bands (`n...`) or NR-ARFCN identify 5G. The router's reported mode (such as `5G (NSA)`) is shown separately and does not override carrier evidence. Any observed NR carrier clears the fallback timer. A later LTE-only observation starts a fresh timer. Unknown or missing carrier evidence, API failures, a modem/SIM change, or a monitoring gap also resets that timer; a mode label alone cannot trigger fallback recovery.
- Internet loss must persist for at least **2 minutes** across normal probe cycles. All configured independent public-IP TCP controls (at least two different IPs) and the HTTP control must fail. DNS-only failures, ICMP loss, one failed website, and probe malfunctions do not qualify.
- Before acting, Stormwarden runs a small bounded set of fresh probes, then rechecks the same modem and SIM. If traffic wakes 5G, no restart is sent. Busy, switching, disabled, unknown, or ambiguous multi-modem states block the action. NSA idle behavior cannot always be distinguished from genuine fallback; sustained status and a traffic check reduce false positives but cannot eliminate them.
- Only `POST /api/modems/{id}/actions/restart_connection` is used. There is no router reboot, modem reboot, SIM switch, or automatic replay of a failed write. The attempt is saved in SQLite **before** sending it. Failed and ambiguous requests also consume the shared cooldown. Application restarts and **Clear recorded data** do not erase it.
- Stormwarden observes the result after **5 minutes**. The settings panel shows the request result, observed outcome, and next eligible attempt. Monitoring continues independently; recovery requests do not run in the probe scheduler.
- With SMTP configured, every attempt is queued for email after observation, including failed attempts. Email contains the original attempt time, reason, request result, actual observation time, outcome, and next eligible time. Failed delivery retries after 15 minutes and survives application restarts. Disabling recovery does not discard an unfinished observation or queued email. Without SMTP configured, attempts remain queued and the UI warns that email is unavailable.

The read-only account above cannot perform recovery. If opting in, grant API write access **only** to `/modems/*/actions/restart_connection`, plus the existing login and status-read access; do not grant broad administrator access. Verify that this action permission is supported by the installed RutOS user-group controls. A rejected action is reported and still consumes the cooldown.

**A connection restart briefly interrupts usable internet and may not restore 5G.** Recovery and [automatic SIM failover](#optional-automatic-sim-failover) are separate opt-ins on the primary managed router. A pending switch blocks connection recovery, and an unobserved recovery attempt blocks automatic switching. See the HTTP confirmation limitation above.

## Probe hierarchy and classification

| Classification | Typical evidence | Confidence |
| --- | --- | --- |
| `local_dns` | Local DNS TCP+UDP fail; public DNS and DoH succeed | high when LAN ICMP is healthy |
| `dns_resolution_failure` | TCP-to-IP works; DNS controls fail | high |
| `local_network_or_host` | Packet loss to both gateway and local resolver | high |
| `host_or_nic` | NIC RX/TX errors or drops rose during the incident | high with counter deltas |
| `gateway_or_router` | Gateway ICMP loss; local resolver ping healthy | medium (ICMP can be blocked) |
| `wan_or_isp_packet_loss` | Gateway replied, local resolver healthy, upstream ICMP loss observed | higher when multiple TCP controls agree |
| `destination_or_route_specific` | One TCP IP bad; others healthy | high |
| `tcp_connect_establishment` | Retransmission-like TCP timing; not enough to name WAN vs destination | medium |
| `tls_or_remote_service` | Connect healthy; TLS slow/fail | high |
| `http_or_server` | Connect+TLS healthy; TTFB/status bad | medium |
| `internet_outage` | Local TCP and UDP DNS, public UDP DNS, DoH and all TCP controls failed for consecutive cycles | high |
| `unknown` | Contradictory or thin evidence | low |

Only measured TCP connect time can suggest a retry. Linux `TCP_INFO` can confirm local retransmissions but cannot identify which packet or direction was lost. Diagnosis counts distinct destination IPs. Alert categories, email eligibility and modem sampling still use named controls and whole-dial timings. An alert can therefore retain the `wan_or_isp_packet_loss` key even when the evidence points to slow resolution or a single destination. Confidence applies to the diagnosis, not the alert category.

## Docker networking

Stock Compose publishes the UI and adds `NET_RAW` for ICMP. Probes follow system routing. Set `GATEWAY_ADDR` to the LAN router for diagnostic pings; it does not select an exit. Host and gateway policies can route traffic differently from what the container sees. Stormwarden does not bind probes to WireGuard or verify a direct internet path.

- `NET_RAW`: unprivileged ICMP ping/traceroute.
- Without it, ICMP samples record `icmp_unavailable`; TCP/DNS/HTTP classification still runs.
- Do not run privileged. Interface stats use `/sys/class/net`.

## ISP-hop discovery

When `ISP_HOP_ADDR` is empty and both **Discover the ISP hop** and **Traceroute** are enabled, Stormwarden traceroutes the public ICMP target up to once an hour, skips the LAN gateway hop, and caches the next responding hop. Intermediate `*` hops are ignored. Override with `ISP_HOP_ADDR` if discovery picks the wrong router.

## Interpretation limits

- ICMP failed ≠ internet down. Many networks block ping.
- Traceroute hop did not reply ≠ that router is broken.
- TCP took ~1 second ≠ packet loss as fact.
- Host vs switch vs cable is only claimed when NIC counters move.
- Reports state requested period, available data period, coverage percentage, and monitoring gaps. A "30-day" export with 6 days of samples is labeled as such.

## Diagnostic reports

The dashboard generates ZIP reports for a day, week, month, custom range, or all history. All-history totals include older rollups, but coverage and gaps start with retained raw monitoring data. Each report contains:

- `summary.md`: coverage, classification counts, day-over-day TCP anomalies, annotations, and a comparison with the previous equal period for bounded ranges
- `manifest.json`: evidence schema version, UTC range, units, retention and references
- `measurements.jsonl`: raw probes, optional phase timings and TCP evidence
- `diagnostic-windows.jsonl`, `diagnostic-observations.jsonl`: symptom boundaries and selected socket, burst, comparison, carrier and WAN observations
- `experiments.json`, `device-actions.jsonl`: typed intervals and device action outcomes
- `incidents.jsonl`: classified problem log with evidence and contradictions
- `modem-samples.jsonl`: Teltonika radio readings collected during the report period
- `teltonika-diagnostics.jsonl`: credential-free request timings and fetch outcomes for the report period (a failed request and its failed fetch are separate records)
- `annotations.json`: manual network-change markers
- `settings-redacted.json`: diagnostic configuration without secrets. Use `local_dns_target`, `managed_device_enabled`, and `device_poll_timeout_ms`. The older keys `pihole_dns_target`, `teltonika_enabled`, and `teltonika_timeout_ms` remain aliases; they do not identify the provider.
- `system-info.json`: runtime and discovered network context

Raw measurements retain 30 days; rollups and incidents remain. Cleanup runs daily. Auxiliary observations have a separate seven-day, 64 MiB default budget. See [how to reconstruct an incident](docs/network-diagnostics.md#reading-a-zip).

Pi-hole should continue listening on its standard LAN port `53`. A local dnsproxy listener such as `127.0.0.1:5053` is an internal Pi-hole upstream and must not be configured as Stormwarden's Pi-hole address.

For optional query and FTL evidence, enable the [Pi-hole DNS API plugin](#pi-hole-dns-api-plugin). Stormwarden correlates the exact randomized query on a local DNS incident, logs out, and waits at least five minutes before another correlation attempt. It does not continuously poll the authenticated API. The Settings check and correlation share a session gate; uncertain cleanup pauses both for 30 minutes. API failures do not affect availability or incident severity.

## Development

### Web layout

The authenticated UI has four bookmarkable pages, all under `BASE_HREF`:

- **Overview:** current health, active problems, reachability, and a compact radio summary.
- **Diagnostics:** DNS paths, asset probes, full radio readings, and recent degraded measurements.
- **History:** [linked network charts](docs/network-diagnostics.md#network-history-charts), incident and evidence timelines, A/B comparison, and downloadable reports.
- **Settings:** probe configuration, integration checks, automatic recovery, and maintenance.

Use **Pause live updates** to read a snapshot without changing sample ages.
The dashboard shows the pause time and remembers your choice in the current
tab. Opening another page loads its initial readings. **Refresh** updates
available sections once; **Resume live updates** restores automatic updates.
SIM controls and recovery warnings stay live. Server monitoring, alerts,
and recovery continue while the display is paused.

Automatic updates run only while the tab is visible. Open details, focused
controls, and older incident pages protect their card from replacement, even
during a manual refresh. Close details and return to the newest incident page
to resume that card. **Refresh** reads stored data; **Fetch radio now** and
maintenance probe actions contact devices. Sample ages describe when measurements
were collected. Failed refreshes keep the last readings with a stale-data warning.

Report-list refreshes preserve the date form. Saving one settings section keeps
other sections' drafts. If a field needs correction, the dashboard opens its
section and shows the error next to the field. A successful save returns focus
to the initiating control unless you have already moved elsewhere.

The Overview radio card and Settings recovery status show when degradation was
detected and the earliest possible restart, including the cooldown. The countdown
is an estimate, not a scheduled action: conditions must persist and final checks
must pass. Disabled recovery, stale readings, and observation periods show why
no restart estimate is available.

The dashboard uses browser-native JavaScript modules served by Go. Navigation updates the current view, panels load independently, and failed reads can be retried without resubmitting actions. Node is only needed for development checks:

```sh
npm ci
npm run lint
go test ./...
go run ./cmd/stormwarden
```

`APP_PASSWORD` must be set for local execution.

To run the real-browser recovery-settings regression, set `CHROME_BIN` to an installed Chrome executable and run `go test ./internal/app -run '^TestRecoverySettingsBrowser$' -count=1`. The test uses an isolated headless profile and local fake router/storage failures; it does not contact a real router or send email.

Run `npm ci`, then `npm test` for the JavaScript behavior tests. DOM tests use jsdom; service-worker tests simulate cache and network responses. `npm run test:coverage` reports coverage for production JavaScript and fails if any script in `internal/app/web/static` is missing from the report.

With `CHROME_BIN` set, `go test ./internal/app -run 'Browser$' -count=1` exercises dashboard startup, panel updates, routing, history selection, SIM controls, and sign-in/out in Chrome. It also checks focus after navigation and form submission, validation inside collapsed sections, branding, HTML email previews, service-worker installation, update consent, private-cache exclusion, and offline navigation. Browser execution is not included in Node's coverage percentages. These tests do not replace screen-reader checks, installation checks on real mobile devices, or rendering checks in actual mail clients.

## Current Limits

- ICMP and traceroute need `NET_RAW`. Set `GATEWAY_ADDR` when running on the Docker bridge.
- Sign-in survives application restarts with the same database and password. Each refresh starts a new 30-day inactivity window. An open dashboard that keeps polling can stay signed in; after 30 days without a refresh, sign in again.
- Stormwarden renews its 15-minute JWT access cookie using a rotating refresh cookie. Both are HttpOnly. Signing out clears both cookies and immediately revokes both tokens for that device. Upgrading from the older session cookie requires signing in once.

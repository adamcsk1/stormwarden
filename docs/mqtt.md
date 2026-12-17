# MQTT telemetry

Stormwarden can publish its existing observations to an MQTT 3.1.1 broker. It never subscribes to commands. Enabling telemetry does not schedule probes, call plugins, or contact a monitored device. Monitoring and recovery run independently of broker connectivity.

## Configure

Leave all MQTT variables empty to disable publishing. To enable it, edit `.env` and recreate the container. For example:

```dotenv
MQTT_BROKER=ssl://broker.example:8883
MQTT_USER=stormwarden
MQTT_PASSWORD=replace-with-broker-password
MQTT_TOPIC_PREFIX=sites/west/stormwarden
MQTT_CA_FILE=/data/broker-ca.pem
```

Use an explicit port. `ssl://` verifies the broker certificate and hostname using system trust, or the PEM CA certificates in `MQTT_CA_FILE`. With the supplied Compose file, `./data/broker-ca.pem` on the host is `/data/broker-ca.pem` in the container. Leave the CA setting empty for a publicly trusted certificate. `tcp://` has no encryption. Credentials are optional; put them in the separate environment variables, never in the URL. Give the publisher write access to its prefix and subscribers read access as appropriate.

The default prefix is `stormwarden`. Use a distinct prefix for each installation sharing a broker. The prefix also determines the publisher's client ID.

Under **Settings → Connections → MQTT telemetry**, **Connecting** means the first connection attempt is pending, **Connected** means the publisher has an open broker connection, and **Disconnected** means the connection failed or was lost. The card refreshes automatically and shows the latest connection update separately from the last manual test. Select **Test publish** to send a non-retained QoS 1 message to `<prefix>/diagnostics/test`. Success means the broker acknowledged the publish; it does not confirm delivery to a subscriber. Startup checks do not publish test messages.

## Discover and read

Subscribe to `<prefix>/inventory`. Its retained JSON lists the current `state_topics` and `event_topics` relative to the prefix, and maps plugin instance IDs to their capabilities. Consumers should discover IDs from this inventory and ignore additional fields they do not recognize. Topic names do not depend on device display names. TCP and asset IDs are the first 20 lowercase hexadecimal digits of SHA-256 of their configured UTF-8 name; changing that name creates a new ID.

| Relative topic | Meaning |
| --- | --- |
| `availability` | Retained `online` or `offline` publisher state. The broker publishes the offline Last Will on unexpected disconnection. This signal describes the publisher, not internet reachability. |
| `state/network`, `state/incidents` | Latest network severity, 24-hour availability percentage and severity counts; all active incidents with IDs, start times, categories, severity and available diagnosis. |
| `state/baseline`, `state/network/routes`, `state/network/nic` | Cached 24-hour TCP/DNS latency baseline, observed routing information and the last interface counters read during diagnostics. |
| `state/probes/dns/{local-tcp,local-udp,public-udp,direct-doh}` | Observed path success, severity, duration, available timing phases and validated DNS response details. Direct DoH measures a fresh connection. A validated NXDOMAIN is a successful observation. |
| `state/probes/dns/public-tcp` | The same DNS contract, only when **Public DNS over TCP** is scheduled. Burst-only results are local. |
| `state/diagnostics/tcp` | Gauges for the latest routine TCP control batch when **Publish TCP and WAN summaries** is on. |
| `state/plugins/<id>/wan` | Passive rates for `WAN_COUNTER_SOURCE=<id>` when **Publish TCP and WAN summaries** is on. |
| `state/probes/{http,transfer}`, `state/probes/{tcp,assets}/<id>` | HTTP status, DNS/connect/TLS/first-byte/total timing, bytes and throughput where measured. Asset observations include `cache_bust`. |
| `state/probes/icmp/<path>`, `state/probes/trace`, `state/probes/nic` | Packet counts, loss percentage and RTT statistics; trace hop count and available hops; increases in interface error/drop counters during a diagnostic burst. |
| `state/plugins/<id>/dns/{health,correlation}` | Provider check result, PID, uptime, HTTP failure stage/status and cleanup uncertainty when available; separately, incident correlation reports query outcome, resolver status, reply type/time, upstream IP and diagnostic types when available. It does not expose a queried hostname, client history or a resolver-wide query count. |
| `state/plugins/<id>/{device,radio,diagnostic,health}` | Latest device event code; radio signal and carrier measurements, bands, operator, cell and channel identifiers; last structured device request timing and outcome; radio health from the initial poll or latest manual check. |
| `state/plugins/<id>/{sim,failover,recovery}` | Observed SIM slot, connectivity and switch safety; failover policy and network evidence; recovery policy, observation times, timers and last attempt. `monitor_only` identifies devices monitored without restart authority. |
| `state/integrations/{smtp,storage,probes}` | Last mail health check, aggregate persistence status and process-lifetime probe cancellation/error counters. |
| `state/delivery` | `pending` counts events queued for this destination. `dropped_total` counts capacity evictions; `rejected_total` separately counts malformed stored payloads skipped during replay. Both counters cover all destinations. |

DNS paths report the response code and answer count when a complete reply matches the query, even if the resolver returns `SERVFAIL` or `REFUSED`. These replies have `success: false`. Malformed or mismatched replies have no DNS details.

For direct DoH, `duration_ms` measures the whole DNS-over-HTTPS request. This topic omits `dns_ms`: the stored resolver latency is not a separate endpoint hostname lookup. TCP control names must be unique after trimming; distinct names may use the same address.

When `probe_control` is `cancellation_timeout` and `network_result` is `unknown`, the probe did not return a measurement. The publisher omits `duration_ms` because the monitor's wait time is not network latency.

When 30-day retention removes the last raw observation for a probe stream, its state becomes `expired` without measurement fields or an observation timestamp. A new measurement replaces `expired`; explicitly clearing history resets the stream to `not_checked`. Upgraded databases recognize expired observations where existing rollups identify the stream.

The same expiry rules apply to plugin `device`, `radio`, and `diagnostic` state independently for each instance. Plugin records already deleted before expiry tracking was installed cannot be distinguished from records that were never collected.

On `diagnostic`, `request.connection_reused` is a boolean when reported by a request diagnostic. Operation-level `fetch` summaries omit it.

The bundled Teltonika adapter publishes `ca_count` only when the modem reports a valid count, including zero. Historical counts without a record that the device reported them are omitted, even when nonzero. Band labels remain available independently. An Ec/Io-only reading is a valid radio observation; it does not by itself establish a signal quality grade.

Route state reports the observed default gateway and interface, and `lan_gateway` when explicitly configured. A gateway address does not establish whether the installation uses host networking or a container bridge.

`state/network/nic` and `state/probes/nic` report the `interface` measured, which can differ from the current default route. A diagnostic burst produces no delta sample if a required error or drop counter is missing, or if any counter available in both reads decreases.

For example, `<prefix>/state/probes/dns/local-udp` can contain:

```json
{"version":1,"state":"observed","observed_at":"2026-12-12T09:10:11Z","success":true,"severity":"info","duration_ms":8.4,"dns_ms":8.4,"details":{"dns_rcode":3,"answer_count":0}}
```

Version 1 uses JSON numbers and booleans. Time fields ending in `_at` or `_since` use RFC 3339 UTC; explicitly named `_unix_s` fields use Unix seconds. `_ms` means milliseconds, `_mbps` or `mbps` means megabits per second, `_pct` means percent, `_dbm` means dBm and `_db` means dB. NIC counters count packets, errors or drops, rather than rates.

An unadvertised topic is unsupported or unconfigured. An advertised observation starts at `not_checked`; a completed observation can be unsuccessful. Periodic measurements with a freshness threshold change to `stale` and retain their original timestamp. On-demand results describe the last check, not continuous health. Provider health and correlation start unchecked on process restart; skipping a check during cooldown does not overwrite the last result. Missing fields mean no usable measurement; numeric zero is a value. Older database records can lack protocol details and optional phase timings.

## Optional diagnostics

Enable **Settings → Connections → MQTT telemetry → Publish TCP and WAN summaries** to publish existing observations. **Settings → Collection → Network diagnostics → Public DNS over TCP** independently schedules a probe and publishes its results. Both options default to off. Stormwarden imports `MQTT_DIAGNOSTICS_ENABLED` and `PUBLIC_DNS_TCP_ENABLED` once [on installation or upgrade](network-diagnostics.md#configuration). A broker is still required for publishing.

Saving does not reconnect the broker or trigger a probe. The next successful snapshot updates the inventory and clears obsolete retained topics on the same broker and prefix. For example, turning off summaries keeps scheduled public TCP DNS and the ordinary TCP probe topics.

The wire version remains **1**. The Home Assistant companion discovers scheduled public TCP DNS using its existing DNS entities. Companion 0.2.0 adds TCP gauges on the installation and WAN sensors on the selected plugin device. Existing entries and entity IDs carry over. Older companions ignore unfamiliar groups. A publisher without these options still works with the new companion.

Example `state/diagnostics/tcp`:

```json
{"version":1,"state":"observed","observed_at":"2026-01-01T00:00:00Z","attempts":3,"evidence_eligible":2,"confirmed_attempts":0,"suspected_only_attempts":1}
```

Each valid routine TCP control counts once. Two controls had usable kernel counters; neither showed a retry. The third had compatible connect timing without direct evidence. With zero coverage `confirmed_attempts` is omitted, not zero. These are measurements, not accumulating totals or evidence of loss at any particular hop.

The batch and scheduled TCP DNS go stale after 45 seconds. For a TCP batch, `observed_at` is the time of the newest valid TCP observation in the latest routine cycle. A late cancellation timeout cannot extend freshness. If the cycle has no valid TCP observations, the state is `unavailable`.

Example `state/plugins/north/wan`:

```json
{"version":1,"state":"observed","observed_at":"2026-01-01T00:00:00Z","rx_mbps":0,"tx_mbps":1.5,"interval_s":30,"measurement_point":"modem","freshness_s":600}
```

`measurement_point` is `modem`, `uplink` or `gateway`. The averaging interval `interval_s` ends at `observed_at`. Rates are in decimal Mbit/s. A first observation, counter reset or invalid interval has no rates. `freshness_s` is the maximum age of the result: `60` for a source with managed status reads and `600` for other sources. Stormwarden saves this lifetime with the reading. Restarting with a different reader for the same plugin ID does not change it. Older database rows without a saved lifetime use the current source configuration.

The companion accepts intervals from one second through `freshness_s`, inclusive. Zero rates and zero public TCP DNS latency are valid; negative values are unknown. Public TCP DNS and WAN readings use the shorter [auxiliary retention](network-diagnostics.md#configuration).

Companion 0.2.0 expires all three diagnostic topics locally from `observed_at`, even while the publisher is online. Replaying a retained message does not reset its age. Missing, invalid or future observation times make an observed reading unavailable. If a WAN upload is up to one second ahead of the monitor, Stormwarden keeps the previous reading until the new timestamp arrives. The companion defaults to 600 seconds for WAN payloads without `freshness_s` and rejects other lifetime values.

Individual attempts, socket snapshots, peer addresses, carrier components, experiments and persistent comparisons stay out of these summaries. Existing probes can report `network_result`, `probe_stage` and `probe_control`; retry labels are not network failures. `state/incidents.active` and incident events still refer to formal alerts, never evidence windows. Use `category` for alert routing. The optional `confidence` describes `classification`, which can differ from `category`.

The companion accepts at most 512 advertised state and event topics combined, before filtering, and 256 KiB per message. The publisher checks the full inventory before removing retained topics. To roll back, first disable the optional topics while connected and let inventory reconciliation clear them at the same broker and prefix.

## Delivery

Storage health timestamps the latest aggregate write attempt in this process. `last_write_success` reports that attempt's outcome; `last_success_at` remains the latest known successful write. A malformed queued payload is removed and counted transactionally, and its event ID is logged. Database or broker failures remain retryable.

On recovery state, `observed_at` and `modem_check_succeeded` describe the latest modem check. `modem_safe`, `carrier_known`, and `modem_observed_at` describe the last successful modem observation. A failed check blocks automatic recovery and leaves that historical observation intact. Before the first successful check, the modem observation fields are absent.

Use retained `state/` topics as the authority for current state. Events describe historical transitions, not updates to apply to that snapshot: after reconnect an already-closed incident can appear in replay as `opened` and then `closed`. Use `event_id` for deduplication, not to order snapshots against events.

A configured source that cannot be read remains in inventory with `state: "unavailable"`; other sources continue publishing. Network severity comes from the latest aggregate network probe. Incident severity is reported separately. State refreshes about every six seconds while connected; the rolling 24-hour fields refresh once a minute and carry `window_computed_at`. Event delivery runs independently of that refresh schedule.

State is retained at QoS 1. Intermediate observations can coalesce. On reconnect the publisher sends the full current snapshot and clears retained topics removed from the installation. Changing broker or prefix leaves the former namespace under its administrator's control.

Queued transitions belong to their original broker URL and prefix. Changing either starts a separate delivery stream. Restoring the original pair resumes its pending events. The 4,096-event limit and overflow counter are shared across destinations; `pending` counts only the current destination.

Transitions use non-retained QoS 1 messages at `events/incidents` and `events/plugins/<id>/{device,dns/correlation,sim,failover,recovery}` as advertised. For example:

```json
{"version":1,"event_id":"4d0f67567556451d858038b91af3debc","observed_at":"2026-12-12T09:10:11.231Z","data":{"transition":"opened","incident_id":17,"severity":"warning","category":"local_dns"}}
```

Incident transitions are `opened`, `severity_changed` and `closed`. SIM switches have separate start and finish events carrying the same `switch_id`; recovery events share an `attempt_id`. A device event carries its validated event code without its accompanying text. Correlation carries the provider observation from the actual invocation.

SQLite queues up to 4,096 transitions in commit order, including while the broker is offline. The publisher removes each event after PUBACK. If it restarts between broker acknowledgement and local deletion, it resends the same `event_id`; deduplicate by that ID. Overflow drops the oldest entries and increments `dropped_total`. PUBACK confirms broker acceptance, not delivery to every subscriber. Subscribers that need their own offline history must arrange durable subscriptions or storage on the broker side.

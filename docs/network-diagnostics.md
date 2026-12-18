# Network evidence

Start in **History → Problem log → Recent evidence windows**. A window can exist even if the symptom lasted only one cycle and never opened a formal incident. Load its timeline to compare the failing probe with healthy controls. For longer incidents, use **Earlier samples** and **Later samples**.

Each incident page shows up to 20 linked windows, including the earliest onset, latest observed recovery and latest recorded end. The sample range covers all linked windows. If the page reports omitted windows, export all history and look up the incident ID in `diagnostic-windows.jsonl`.

The timeline shows recovery context only as time elapses. A device event at a page boundary appears on the later page. A monitoring gap longer than two minutes appears once, on the page where the gap ends. Page boundaries and forced checks do not split the gap. The text timeline shows up to 20 radio readings per page in chronological order, prioritizing the newest readings and using any remaining space for context from the preceding ten minutes.

For example, a local TCP DNS check might connect in 3 ms, then fail with `read_length` and `tcp_read_timeout` after four seconds. The client was waiting for the DNS length prefix. If public UDP and DoH both succeeded, investigate the local resolver path first. A four-second total is **not** evidence that the TCP handshake retried. Missing gateway measurements do not establish that the gateway was healthy.

## Network history charts

Open **History → Network history**. Hover over a plot, tap to pin a time, or move the slider with the arrow keys. All plots in that view show the same interval. Use **Pin time** to toggle pointer tracking and **Interval data** for the underlying values. Choose an incident or evidence marker on the strip or in **Browse markers** to open its chart and text timeline.

Each legend shows the line pattern used for that series. The selected range and TCP target are underlined. The **Interval starting** slider announces the selected timestamp. Expand **Interval data** and press Tab to reach the scrollable table. Use the arrow keys to scroll or your screen reader's table commands to explore individual readings. Timeline entries wrap to fit the page. **Back to chart marker** returns focus to the marker you opened.

| Range | Resolution |
| --- | --- |
| 1 hour | Individual probe and radio readings with 15-second inspection intervals |
| 6 hours | 1 minute |
| 24 hours | 5 minutes |
| 7 days | 1 hour |

The plots use existing SQLite records. Opening or inspecting them does not contact the router, run probes or require MQTT. Each network history request reads one snapshot and shares the reporting slot with exports and A/B comparisons. A gap means there was no eligible measurement. An observed zero is a value.

- **TCP:** Compare destination means and peaks with the selected target’s median and P95. P95 requires 20 readings in an interval. The chart shows up to six destinations with successful, separately timed connections, including the selected target when it has measurements. Targets without timings remain selectable and show a gap.
- **TCP retries:** Each affected attempt counts once, including failed attempts. Socket counters confirm retries; timing alone can only suggest them. Coverage shows how many routine TCP checks had usable counters. Older whole-dial checks and failed hostname lookups count toward the total but supply no retry evidence. With no coverage the confirmed count is unknown. If an interval has neither connect timings nor counters, both retry bars show a gap.
- **WAN:** Receive and send rates use the configured source, grouped by measurement point. The mean is weighted by the measured seconds in each interval. A peak is the highest recorded interval rate, not instantaneous throughput or available bandwidth. Compare upload peaks with TCP delays and radio readings to investigate congestion; overlap alone does not establish a cause.
- **DNS and HTTP:** Compare successful local TCP, local UDP, public UDP and direct DoH lookups. Scheduled public TCP appears when available. DoH includes connection setup. HTTP shows measured lookup, TCP, TLS and time to first byte for successful fresh requests. The phases’ peaks may come from different requests.
- **Radio:** RSRP and SINR show individual readings in the one-hour view. Longer ranges show the mean and a thin line from the minimum to the maximum so brief signal drops remain visible.
- **Disruptions:** Each evidence window has its own marker, even when it belongs to an episode that started before the selected range. Only the first window counts as an episode start. Device changes and ICMP loss are point observations. The strip shows up to 100 recent evidence markers; the start counts include the entire range. Use A/B comparison for rates adjusted for monitored time and maintenance.

The chart above each text timeline marks symptom onset, observed recovery, incident boundaries, plugin events and recorded device transitions. If TCP controls changed during the page, the chart gives priority to the triggers and other affected destinations when choosing up to six to display.

Radio charts include all RSRP and SINR readings within the page, even when the text reaches its 20-reading limit. Radio incidents and device-change windows use the affected device. Other timeline charts use the primary router. WAN traffic always comes from `WAN_COUNTER_SOURCE`, which can be a separate gateway.

The text timeline lists up to 120 auxiliary observations per page. The charts include eligible WAN rates, public TCP DNS readings and device transitions across the full page, even after that limit. Select **Earlier samples** or **Later samples** to follow a long incident. Earlier radio context remains in the text, and forced checks and burst probes stay separate from the routine plots. WAN details can expire before probe history under the [auxiliary storage limits](#deployment-settings).

## What runs by default

- The existing 15-second controls still use randomized DNS A queries, fresh DoH and HTTP connections, and the configured TCP targets. A validated negative DNS reply can be healthy. Randomizing the name does not prove a cache miss or an upstream lookup.
- Stormwarden records the routine samples before optional transfers, ICMP and alert handling. A short in-memory ring retains recent socket observations. Relevant windows select snapshots for SQLite; raw probe rows supply the surrounding history. A symptom entirely between checks is invisible.
- On Linux the monitor reads `TCP_INFO` only on its own measurement sockets. A failed literal-IP dial can use a short-lived close-on-exec descriptor duplicate, with at most 16 outstanding. No new capability is required. `NET_RAW` is for the existing ICMP and trace tools. Other platforms keep timing data with socket evidence marked unsupported.
- The bundled Teltonika plugin extracts optional fields from status responses it already receives. It does not start another modem poll. Existing radio grading, SIM status, recovery checks and action permissions are separate.

The normal alert rules still apply. An episode groups related observations; it is not an alert or an automation trigger. A composite DNS, TCP or outage alert links all contributing windows. A device change or ICMP loss marker is a point observation, not an outage duration.

For example, local and public DNS failures can start in separate windows. If both pairs of DNS controls fail alongside degraded TCP connections to two distinct IPs, the report counts one episode from the earliest onset. The original windows keep their IDs, last failure times and recovery times. Expanding the episode does not request another burst. Overlap alone is insufficient: a local DNS stall can still be independent of a TCP symptom.

Two timing symptoms can open windows even when the requests succeed:

- An HTTP TLS handshake takes more than 1,500 ms. A later request that never reaches TLS cannot establish handshake recovery.
- The same TCP control exceeds both 100 ms and three times the cached 24-hour TCP connect p95 in two consecutive routine batches. A missing measurement or a failed routine batch write breaks the qualifying streak. Forced runs do not affect it. Once the window opens, `finding.tcp_deviation_p95_ms` preserves each affected control's p95 across gaps, restarts and baseline updates. Recovery requires a successful, measured connection within the original threshold. Each qualifying sample from the second batch onward records `details.deviation_p95_ms` for historical WAN overlap.

In a shared TCP window, `finding.control_recovered_at` records each control's recovery independently. If one destination recovers while another stays slow, the recovered destination needs two new qualifying batches against the current baseline to establish another deviation. The original window keeps its historical thresholds and recovery times.

For hostname controls, `tcp_dial` windows record failed lookups and slow dials with a healthy measured connection. For example, a 1,000 ms lookup followed by a 20 ms connect can establish TCP recovery while the whole dial still triggers a warning. A failed lookup provides no new evidence about TCP establishment.

After a restart, the first routine batch can count toward a new deviation using the previous 24 hours of stored measurements. If no eligible TCP history exists, the first stored routine connection with a positive measured time and `info` severity seeds the baseline without waiting for the 15-minute refresh. The baseline, charts and A/B percentiles use only successful TCP probes that measured the connection separately. Earlier versions stored the whole dial, including name resolution, in `connect_ms`. Those rows still contribute to end-to-end durations and failure counts.

In the evidence report, connect percentiles include only successful connections, even when a later phase fails. A four-second connect timeout contributes to the failure count and total duration, but not to connect latency.

If a probe never returns after cancellation, the monitor records how long it waited. The dashboard shows `-` for latency, MQTT omits `duration_ms`, and the ZIP marks the stored wait with `duration_missing: true`. A measured network timeout still has a duration even if cleanup also times out.

Neither timing rule changes availability or alert eligibility. The diagnosis counts distinct destination IPs with sustained TCP deviations as degraded even when the probe severity is `info`. For example, with a 20 ms baseline p95, two consecutive batches of 300, 150 and 150 ms across three IPs indicate three affected destinations. Only the 300 ms dial crosses the fixed alert threshold.

An interruption marks a gap and does not establish recovery. Recovery requires fresh observations of the affected controls. For HTTP dependencies, `finding.http_phase` identifies the lookup (`dns`), connection (`connect`) or handshake (`tls`) that must recover. A TLS failure can demonstrate that resolution succeeded. A `503` after a healthy handshake can establish TLS recovery while opening a separate HTTP window.

If the same HTTP request shows a slow or retransmitted TCP connection and a slow or failed TLS handshake, the timeline tracks both phases in separate windows. Each window keeps its own last symptom and recovery time. The report counts one episode, and the second phase does not trigger another burst.

After a redirect, diagnostic timings describe the final attempt. `details.redirect_hop` and `finding.http_hop` identify the redirected host and port by a hash. Only a request that reaches that destination can establish recovery. For example, a `503` from the original server says nothing about a failed lookup at the next hop. A later successful lookup at that hop counts even if the request continues to another destination. Alert routing still uses the last successful dial and completed phases across hops.

When a redirect failure shares a window with TCP or DNS failures, the timeline and `finding.control_recovered_at` record each control's recovery separately. If the redirect destination changes, the original window can still be waiting for HTTP evidence after the other controls recover. A new path outage then starts a new episode and is eligible for a new burst, subject to the usual limits. The original window's `recovered_at` stays empty until every affected control has recovered.

If hosts rotate, Stormwarden keeps up to ten waiting HTTP-only windows and ten previously shared windows that now await only the redirect. These limits exclude the current failure and windows with unresolved TCP or DNS controls. Older waiting windows end as interrupted, without a recovery time.

At startup, Stormwarden ends an interrupted window without recording recovery if an affected control was removed, renamed or pointed at a different endpoint. It checks TCP names and addresses, DNS resolver addresses, the DoH URL and the HTTP URL, resolver and expected status. Changes to other controls or collector budgets do not end a window whose affected controls still match. Older windows without enough information to verify the original HTTP or DoH configuration end as interrupted.

## Configuration

Use **Settings → Collection → Network diagnostics** for collection and **Settings → Connections → MQTT telemetry** for publishing. Each form saves independently. **Collector health** shows skipped work, deadline misses and evictions. These describe the monitor, not internet health.

On the first start with a new or upgraded database, Stormwarden imports the following preferences from the container environment. Stock Compose forwards existing `.env` values. Missing values use the defaults below. Once saved in SQLite, these preferences take precedence over later environment changes, including after a restart or **Clear recorded data**.

### Standard settings

| Topic | Control | Initial variable | Default | Effect |
| --- | --- | --- | --- | --- |
| Packet loss and routing | ICMP ping bursts | `PING_ENABLED` | `true` | Ping available targets on anomalies. Loss can contribute to incident classification. |
| Packet loss and routing | Traceroute | `TRACEROUTE_ENABLED` | `true` | Automatic traces follow qualifying ping bursts. Manual traces can run without ping. |
| Packet loss and routing | Discover the ISP hop | `ISP_HOP_AUTO` | `true` | Trace up to once an hour when traceroute is enabled and `ISP_HOP_ADDR` is empty. |
| Local evidence | TCP socket evidence | `TCP_INFO_MODE` | `auto` | Read available Linux socket fields without extra traffic. Select `off` to skip inspection. |
| Local evidence | Network interface counters | `NIC_STATS_ENABLED` | `true` | Read local interface counters around automatic ping bursts. |
| Additional network checks | Public DNS over TCP | `PUBLIC_DNS_TCP_ENABLED` | `false` | Add one TCP DNS check per routine cycle. `PUBLIC_DNS_ADDR` must be a literal IP and port. |
| Additional network checks | Persistent HTTP comparison | `HTTP_PAIR_ENABLED` | `false` | Add a request about every 30 seconds. The URL must have no credentials, query or fragment. |
| Additional network checks | Extended diagnostics | `DIAG_EXTENDED_ENABLED` | `false` | Allow bounded follow-up rounds. Both DNS addresses must use literal `IP:port` or `[IPv6]:port`. |
| MQTT telemetry | Publish TCP and WAN summaries | `MQTT_DIAGNOSTICS_ENABLED` | `false` | Publish [MQTT v1 summaries](mqtt.md#optional-diagnostics) when a broker is configured. |

New probe batches use the saved preferences without a restart. A batch already underway keeps its settings. Disabling extended collection cancels active follow-ups and clears pending requests. Disabling automatic discovery or traceroute clears the discovered hop. Changing socket inspection mode retires the persistent HTTP connection. Toggling a collector does not reset its cooldown or traffic allowance.

Stormwarden validates the selected checks against their targets on save and startup. Before changing an endpoint to one that is incompatible with a check, turn that check off in Settings. If startup reports an incompatible target, restore a compatible target before editing the preference.

### Advanced settings

Expand **Advanced settings → Evidence windows** to set the context in seconds. Each value accepts 15–300 seconds. A longer window can retain more detail but does not increase probe frequency.

| Control | Initial variable | Default | Effect |
| --- | --- | --- | --- |
| Before a trigger | `DIAG_PRE_WINDOW` | `90s` | Request this much available history when a new window opens. |
| After recovery | `DIAG_POST_WINDOW` | `60s` | Continue recording context after observed recovery or a point observation. |

### Deployment settings

Set these variables in the container environment. The UI shows the WAN source and latest available observation read-only. The source also determines which authenticated plugin can submit counters.

| Variable | Default | Meaning |
| --- | --- | --- |
| `DIAG_EVIDENCE_RETENTION` | `168h` | Auxiliary history, 1–168 hours. Age cleanup runs on startup and every five minutes. |
| `DIAG_EVIDENCE_MAX_BYTES` | `67108864` | Auxiliary record budget, 65,536–67,108,864 bytes. Oldest records are evicted first. |
| `DIAG_EXTENDED_DURATION` | `20s` | Hard collection deadline, 1–20 seconds. |
| `DIAG_EXTENDED_INTERVAL` | `5s` | Round interval, 5–20 seconds. |
| `DIAG_EXTENDED_CONCURRENCY` | `2` | One or two simultaneous follow-up jobs. |
| `WAN_COUNTER_SOURCE` | empty | Choose one configured plugin ID for counter deltas. Leave empty to disable rates. |

The ring has a 2 MiB metadata budget. The auxiliary storage budget counts encoded records plus an allowance per row, not SQLite pages, indexes, WAL or ZIP files. Raw measurements, including compact phase details, have their own 30-day retention. Closed, unlinked windows age out with raw history. Incident-linked summaries and the earliest window of a retained episode can outlive their details. Rollups cannot reconstruct individual attempts or percentiles.

### Extended collection

The worker allows up to four rounds, one burst at a time, with a two-minute cooldown and six starts per rolling hour. It meters up to 256 KiB per burst across socket reads and writes, including TLS records. This is not a carrier billing limit: packet headers, handshakes at the TCP layer and retransmissions cost additional bytes. Reservations survive a restart and **Clear recorded data**.

For a device change or ICMP loss between routine batches, the next batch saves the available socket history even if the post-window has elapsed. With extended collection enabled, the worker can start follow-up checks within 30 seconds of detection. `missed_deadline` means the next batch arrived too late. `coalesced` means another trigger was selected for the same batch.

A local DNS symptom alone repeats local TCP and UDP DNS. This includes an HTTP lookup failure when HTTP uses the failing local resolver, public UDP DNS and DoH are healthy, and there is no separate TCP symptom.

External rounds use up to two literal-IP TCP controls, public UDP DNS, public TCP DNS unless already scheduled, and a small HTTP request when the routine peer is known and the URL is eligible. The HTTP request uses the observed address with the original authority and skips redirects. No follow-up repeats a transfer, asset download or router action. Turning off **ICMP ping bursts** does not disable TCP or DNS diagnostics.

An `incomplete` burst missed a round deadline. `deadline` means the overall collection budget ran out. A probe cut short by the collector has `probe_control: collection_deadline` and `network_result: unknown`. Its elapsed time cannot establish a network timeout or suggest a retransmission. A transport timeout reached before the collector deadline remains a measured failure.

Scheduled TCP DNS adds up to 5,760 checks per day. Persistent HTTP adds up to 2,880 requests per day. Response size, TLS handshakes, server idle limits, retries and burst frequency determine actual traffic. These observations are separate from routine availability, baseline, recovery and SIM policy inputs. Forced runs do not enable these collectors.

### Fresh versus persistent HTTP

`HTTP_PROBE_URL` must be an absolute HTTP(S) URL. Stormwarden checks it at startup even when comparisons are disabled. Use an endpoint you are permitted to check, ideally a stable `204` response or a fixed body smaller than 512 bytes. Paired mode also excludes credentials, queries and fragments. A dedicated client keeps at most one idle connection, expires idle sockets after 75 seconds and rotates after ten minutes. Failures, capped responses and stopped redirects on the persistent connection cause a two-minute backoff. Even with `HTTP_EXPECTED_STATUS=0`, a redirect cannot establish successful reuse.

Both requests negotiate gzip and compare the decoded response bodies. The persistent request has a five-second deadline. The routine fresh request has 9.5 seconds. If the persistent request times out, a fresh success must arrive within five seconds of both start times to count as a contrast. Otherwise the pair is `unmatched`: a shared delay could explain both outcomes.

The persistent and extended clients limit response headers to 8 KiB. If the client rejects oversized headers, it records `probe_control: response_header_limit`, `network_result: unknown` and `details.capped: true`. The pair is `unmatched` even if the routine request succeeded. The local limit cannot establish a connection failure.

`comparable_reuse` requires reuse of the previously observed connection, starts within one second, matching address, port, family, HTTP protocol, status and complete response content. Body comparisons happen in memory. A warm-up, reconnect, transparent retry, redirect, capped body or different destination cannot establish that an existing connection survived. `fresh_connect_failed_reuse_ok_protocol_unverified` means the established connection worked while the fresh dial failed. `reuse_failed_fresh_ok_protocol_unverified` means only the fresh request succeeded and the other response protocol could not be verified. Neither result identifies a faulty hop.

## Socket evidence

`connect_evidence` applies only to a TCP establishment interval:

- `tcp_retransmission_confirmed`: the local kernel reported a positive retransmission count before application data.
- `none_observed`: the available counter was zero. This does not rule out a remote retransmission.
- `tcp_retransmission_suspected`: direct evidence was missing and measured connect time fell within 150 ms of 1, 2 or 3 seconds, or reached 3.85 seconds. Timing is circumstantial.
- `unavailable`: no usable determination. Historic rows can lack the field entirely.

`data_retrans` is a same-socket counter delta over an established interval. It is not a SYN count. In selected snapshots `total_retrans` is cumulative; `retransmits` and `lost` are instantaneous. `rtt_ms`, `rttvar_ms` and `rto_ms` are milliseconds; `cwnd_segments` is in segments. Missing fields are unknown. Neither a retry nor an ICMP non-reply identifies the direction of loss, a specific carrier component or the route used.

## Carrier and WAN observations

The Teltonika adapter treats `cell_info` and `ca_signal` as separate lists. Repeated bands are retained. The component key is local to one snapshot; do not join records by index, band or PCI alone. A reported mode such as `5G (NSA)` does not prove an active NR carrier. The adapter accepts bare numbers and omits readings with unknown or conflicting units. RSRP and RSSI use dBm; RSRQ and SINR use dB. Firmware, API permissions, counter scope and update frequency must be checked on the actual device. The [published schema](https://developers.teltonika-networks.com/docs/7.26.3_v1.18.2.json) and local fixtures are not a device verification.

Use `WAN_COUNTER_SOURCE=teltonika` only if those modem counters measure the relevant link. For another source, configure a dedicated [push plugin](../README.md#record-format-and-push) and select its ID instead. Send the existing authenticated v1 endpoint a record like this, with the actual observation time and a unique record ID:

```json
{
  "version": 1,
  "type": "wan_sample",
  "id": "sample-42",
  "observed_at": "2026-01-02T10:00:30Z",
  "diagnostics": {
    "uptime_s": 3600,
    "counters": {
      "point": "uplink", "profile": "link-1", "generation": 2,
      "rx_bytes": 1250000, "tx_bytes": 32000,
      "rx_packets": 1000, "tx_packets": 150
    }
  }
}
```

`point` must be `modem`, `uplink` or `gateway`. Supply unsigned byte counters, an optional opaque `link-` label with one to three digits, and a new generation when the interface changes. Do not send device or SIM identifiers. Packet counters, drops and errors are optional. `wan_sample` is push-only. `radio_sample` can include a `diagnostics` object; `device_event` cannot. The 64 KiB record limit, per-source authentication and replay rules apply.

New uploads with `diagnostics` must be within auxiliary retention and no more than one second ahead of the monitor when it receives the record. Waiting for a modem check or database connection cannot make a timestamp that was too far ahead valid. Only the selected WAN source can upload counters. Carrier details can also come from a managed plugin that already reports modem status. The monitor stores the base record and the uploaded details together or rejects the upload. A source or time mismatch, or an immediate eviction of the uploaded detail, returns `400` and leaves the ID available for retry. An identical retry of an accepted record returns `204` while its replay ID is retained, even after the detail expires. Reusing the ID for different content returns `409`.

Polls and uploads share a plugin's record IDs. A poll can retain the base radio reading even when it discards some or all of the optional diagnostics. Uploading the full record under that ID returns `409` because the stored reading does not cover the full payload.

Optional `carriers` entries use `key` (`component-1` for example), `rat` (`LTE` or `NR`), `role` (`primary` or `secondary`), `band`, `channel`, `pci`, `cell_id`, `tac`, `bandwidth_mhz`, `rsrp_dbm`, `rsrq_db`, `rssi_dbm` and `sinr_db`. Supply a unique key and a band or channel for each component, at most 32 per record. Omit unknown measurements. Carrier distributions require RAT, channel and cell identity.

The rate is `8 × change in bytes / elapsed seconds / 1,000,000` Mbit/s. The first reading establishes a reference. Intervals must be at least one second and at most 60 seconds for a source with managed status reads or 600 seconds for other sources. Each reading stores that limit as `freshness_s`. The dashboard and MQTT use the stored lifetime even if the plugin configuration changes.

Every successful managed status check can break continuity, including a recovery or SIM preflight that sends no command. Stormwarden checks for missing or decreasing byte counters, reboots, reconnects, changes in data state, operator, interface, SIM or modem, and changes in hardware ID. For example, if a preflight sees a counter reset, the next poll cannot report a rate even if the counter has already passed its previous value. Rates resume after two comparable stored readings.

Scheduled status readings and authenticated counter uploads from the selected plugin share one reference. Stormwarden timestamps a status reading when the plugin finishes, before another operation can use the device. Time spent waiting for the device does not move the reading ahead of an earlier radio poll. A delayed upload is checked against measurements up to its timestamp; later measurements apply to the next interval. Preflights and `read_radio` polls from a plugin with managed status can invalidate an interval without creating another WAN reading or moving the reference. Stormwarden keeps the latest 64 checks per managed device in memory. If it has discarded checks needed to verify an interval, the rate is unavailable.

For a plugin with managed status, a WAN upload waits for the monitor clock to reach its timestamp (at most one second) and for earlier modem checks to finish before starting a database transaction. If a check falls between receipt and the upload's future timestamp, including the endpoint, the order is ambiguous. Stormwarden retains the upload as `out_of_order` and keeps the modem check for rate calculations.

Stormwarden also checks for device transitions when rates are disabled, counters are missing or the interval is too long for a rate. Managed radio polls can reveal a brief disconnect between two connected status readings even when another device supplies the rates. They do not create extra WAN rows.

Before the first stored reading or after storage eviction, fresh managed checks can still establish a device transition. Stormwarden skips checks already covered by a committed reading. It needs two comparable stored readings to calculate a rate.

Stormwarden compares uptime, reconnect count and data state independently. Each reference expires more than ten minutes after the last actual measurement of that field. A recent preflight can therefore supply a comparison even after a longer gap between stored readings. A partial reading can carry `prior_uptime_s`, `prior_reconnects` or `prior_data_state` with the original `prior_uptime_at`, `prior_reconnects_at` or `prior_data_state_at` timestamp. These values are comparison evidence, not measurements at the new timestamp.

If uptime was missing, a later reading can reveal a reset in an earlier interval. `uptime_missing_since` marks the first comparable observation without uptime, so even the first reported uptime can establish a reset within the ten-minute window. It does not imply a measured zero.

For example, uptime of 10 seconds at the start, no uptime at 30 seconds and uptime of 40 seconds at 60 seconds place the reset near second 20. Stormwarden marks the first interval `reboot` and removes its derived rates from retained history. It keeps the raw counters, records `uptime_reset` when detected and can still report the second interval. Whole-second uptime can leave two adjacent intervals in doubt. If a positive uptime reading falls inside the possible restart range, the restart must have happened after that reading. A correction cannot retract values already delivered to other systems.

A different modem, SIM or hardware ID starts a new comparison, so a replacement modem's shorter uptime does not count as a reboot. If an unidentified radio poll or delayed counter upload falls between two different known identities, Stormwarden cannot attribute it to either device. It withholds the rate across that reading and does not infer a reboot, reconnect or data-state change from it. The later identity check still supplies its measurements only to the next interval.

Packet rates require counters at both ends of the interval. A decrease at any intervening check or at the end suppresses only that direction's packet rate. For example, an RX packet reset does not discard valid TX packet or byte rates.

An independent upload or `read_radio` poll without counters, uptime, reconnects, data state or PLMN leaves the WAN reference intact. This includes mode-only and registration-only readings, empty diagnostics and polls without a record ID. A managed status read with missing counters still breaks rate continuity.

Carrier-only observations can establish a carrier aggregation (CA) or 5G NR change even when WAN rates are disabled. Stormwarden compares each reported flag with its most recent observation from the same source within ten minutes. An omitted flag is unknown. For example, if a newer CA-only upload arrives before a modem status read finishes, that read can still establish an NR change, but cannot override the newer CA reading. A reading marked `out_of_order` cannot replace the current reading, set the next baseline or trigger a device transition.

When several values change together, the observation's `transition` field lists all applicable labels, separated by commas. For example, `nr_state_changed, ca_state_changed` appears as one event in the timeline and counts as one device transition in reports.

Counters are never summed across sources. The report counts each complete WAN interval once if it overlaps any symptomatic probe's measured duration. For example, a timeout from second 29 to 33 overlaps both `[0, 30)` and `[30, 60)`. A probe without a measured duration counts only at its start time. Probes that started during maintenance or power loss stay excluded even if they end inside the report period. A coarse interval can hide a short spike, and temporal overlap does not prove congestion or indicate mobile capacity.

If a report ends or a maintenance or power loss interval starts at second 60, the report still counts the complete `[30, 60)` interval. Carrier readings and transitions at second 60 fall outside that period. At a report boundary, the ZIP summary can therefore include a rate whose raw observation belongs to the next period.

## Reading a ZIP

Exports, network history charts and A/B comparisons share one reporting slot so routine writes can continue. Each comparison request reads both periods from one database snapshot. Exports and network charts wait for the slot. While a chart loads in the same tab, the dashboard queues the latest comparison selection ahead of automatic refreshes. If another tab or an export holds the slot, the dashboard offers **Retry** (HTTP `429` with `Retry-After`).

Custom dates use the configured time zone and include the **Through** date. If the range includes today, the report ends when you queue it. The start must be before that time.

For **all history**, health totals include rollups. Coverage, gaps and network evidence start with retained raw monitoring data. With no raw history, coverage is unavailable. Only bounded ranges have a previous equal period. In the network evidence section, percentiles for more than 65,536 values per metric are labeled estimates from a reproducible sample. Observation and failure counts are exact.

1. Check `manifest.json` for version, range and units. Version 1 uses UTC `[from, to)` for measurements. Windows and incidents that overlap the range keep their original timestamps. `clipped_start` and `clipped_end` indicate missing context. A ZIP without a manifest predates this format.
2. Read `summary.md`. **History → A/B comparison → Compare episodes, phases and load** uses the same evidence calculations. Monitored time is the union of observed routine slots capped at 15 seconds each. Each slot starts at the first valid probe in the batch. Legacy history falls back to the aggregate timestamp, which can include a delay for transfers and diagnostics. Health-cycle counts still use completed aggregates. Starts whose trigger samples have expired are listed separately from the rate. Only explicit `maintenance` and `power_loss` intervals are subtracted, once, from evidence rates. Add them in **Settings → Collection → Network changes** with RFC3339 timestamps including the offset. `planned_change`, `experiment` and ordinary notes do not exclude data. These labels never change monitoring or alerts.
3. Use `diagnostic-windows.jsonl` for `onset_at`, `detected_at`, `last_failure`, `recovered_at` and `ended_at`. The `incidents` array contains linked formal incident IDs and is empty for an unlinked window. Group related windows by `episode_id`, the ID of the earliest contributing window. It may fall outside a bounded export. `finding` separates the observation, hypothesis, confidence, supporting samples, healthy controls and missing information. Prior radio references carry their age. In `incidents.jsonl`, `category` identifies the formal alert. `classification` and `confidence` describe the diagnosis when available. The summary counts alert categories and diagnoses separately for incidents overlapping the export period.
4. Join `trigger_sample`, `support`, `healthy_controls` and observation `sample_id` to `measurements.jsonl` by ID. Incident evidence also records `sample_id` for stored transfer and asset probes. `details.v` versions the optional fields. `cycle`, `attempt` and `connection` identify the batch, probe and socket. For TCP, DNS and HTTP probes, `duration_ms` is end-to-end. Ignore it when `duration_missing` is true: the numeric field remains for legacy readers. Aggregate rows can copy a probe's timings and are not separate attempts. Use `resolve_ms`, `connect_ms`, `tls_ms`, `write_ms`, `ttfb_ms`, `read_ms` and `body_ms` only when present. TTFB starts at request write completion. DNS and DoH resolver totals are not extra phases to add.
5. Inspect `diagnostic-observations.jsonl` for `socket`, `pair`, `public-tcp`, `burst` and `wan` records by time and reference. A pair references the fresh sample. A socket record has a `sample_id` and no exclusive `window_id`; match `created_at` against each window's `[pre_at, ended_at)` interval. Check `detail_expired`, `trigger_missing`, `sample_missing`, interruption markers and timestamps before drawing conclusions. Use `device-actions.jsonl`, `modem-samples.jsonl` and `experiments.json` for context, not proof of cause.

Exports can include configured targets, IPs, cell locations, plugin labels and user-entered notes. Review them before sharing. The requested path is `system_default`; the verified path is `unknown`. A management tunnel or the container's default route does not establish which exit a probe used.

## Upgrade and rollback

Use the matching binary and bundled plugins together. The database migration is additive. Back up SQLite consistently, including any outstanding WAL data, and verify restore on a disposable copy. Historical samples do not acquire invented socket data. Existing plugin IDs, script mappings and alert keys continue to identify their original owners.

The companion can upgrade independently. Before rolling the publisher back, disable the optional topics and wait for retained inventory reconciliation on the current broker and prefix. Stop new diagnostic pushes, disable extra probes and use the matching previous binary and plugins. Versions without UI diagnostic preferences read the environment again, so check the old variables before restarting. Restoring a backup also rolls back queued notifications and action history; reconcile pending operations first.

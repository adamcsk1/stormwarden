package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type digestMetric struct{ Icon, Value, Label string }
type digestDetail struct{ Icon, Title, Description string }

// The prepared digest is stored before SMTP submission so retries use the same snapshot.
type mailDigest struct {
	Title, Period, Status      string
	Incomplete, NeedsAttention bool
	Metrics                    []digestMetric
	Details                    []digestDetail
}

func (d mailDigest) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n", d.Period, d.Status)
	for _, m := range d.Metrics {
		fmt.Fprintf(&b, "\n%s %s · %s", m.Icon, m.Value, m.Label)
	}
	for _, item := range d.Details {
		fmt.Fprintf(&b, "\n\n%s %s\n%s", item.Icon, item.Title, item.Description)
	}
	return b.String()
}

func shiftDigestPeriod(boundary time.Time, cadence string, n int) time.Time {
	if cadence == "weekly" {
		return boundary.AddDate(0, 0, n*7)
	}
	return boundary.AddDate(0, n, 0)
}

func firstDigestDate(now time.Time, cadence string) time.Time {
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	if cadence == "weekly" {
		return day.AddDate(0, 0, (8-int(day.Weekday()))%7)
	}
	if day.Day() == 1 {
		return day
	}
	return time.Date(day.Year(), day.Month()+1, 1, 0, 0, 0, 0, day.Location())
}

func (a *App) sendDigests(ctx context.Context, now time.Time) {
	if !a.cfg.smtpEnabled() {
		return
	}
	for _, cadence := range []string{"weekly", "monthly"} {
		mode, err := setting(ctx, a.db, "mail_digest")
		if err != nil {
			a.logger.Error("digest preference unavailable", "error", err)
			return
		}
		if mode != cadence && mode != "both" {
			continue
		}
		sendCtx, cancel := context.WithTimeout(ctx, mailSMTPTimeout+5*time.Second)
		err = a.sendPeriodDigest(sendCtx, now.In(a.cfg.Timezone), cadence)
		cancel()
		if err != nil {
			a.logger.Error("digest delivery failed", "cadence", cadence, "error", redactSMTPErr(err, a.cfg.SMTPPassword))
		}
	}
}

// Called under mailMu, after incident, recovery and SIM mail.
func (a *App) sendPeriodDigest(ctx context.Context, now time.Time, cadence string) error {
	var date, pending string
	var retry int64
	err := a.db.QueryRowContext(ctx, `SELECT due_date,pending,retry_at FROM mail_digests WHERE cadence=?`, cadence).Scan(&date, &pending, &retry)
	if errors.Is(err, sql.ErrNoRows) {
		date = firstDigestDate(now, cadence).Format(time.DateOnly)
		_, err = a.db.ExecContext(ctx, `INSERT OR IGNORE INTO mail_digests(cadence,due_date) VALUES(?,?)`, cadence, date)
	}
	if err != nil {
		return err
	}
	if now.Format(time.DateOnly) < date || now.Unix() < retry {
		return nil
	}
	end, err := time.ParseInLocation(time.DateOnly, date, now.Location())
	if err != nil {
		return err
	}
	due := time.Date(end.Year(), end.Month(), end.Day(), 8, 0, 0, 0, end.Location())
	if now.Before(due) {
		return nil
	}

	var digest mailDigest
	if pending == "" {
		tx, err := a.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		digest, err = buildDigest(ctx, tx, cadence, end)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(digest)
		if err != nil {
			return err
		}
		pending = string(raw)
		if err := tx.Commit(); err != nil {
			return err
		}
	} else if err := json.Unmarshal([]byte(pending), &digest); err != nil {
		return err
	}
	claim, err := a.db.ExecContext(ctx, `UPDATE mail_digests SET pending=?,retry_at=? WHERE cadence=? AND due_date=? AND retry_at<=?`, pending, now.Unix()+mailRetrySecs, cadence, date, now.Unix())
	if err != nil {
		return err
	}
	if n, err := claim.RowsAffected(); err != nil || n == 0 {
		return err
	}
	subject := "[stormwarden] " + digest.Title + " · " + digest.Period
	if a.sendMail != nil {
		err = a.sendMail(subject, digest.text())
	} else {
		err = sendSMTPContent(ctx, a.cfg, subject, digest.text(), &digest)
	}
	if err != nil {
		return err
	}
	next := shiftDigestPeriod(end, cadence, 1)
	_, err = a.db.ExecContext(ctx, `UPDATE mail_digests SET due_date=?,pending='',retry_at=0 WHERE cadence=? AND due_date=?`, next.Format(time.DateOnly), cadence, date)
	return err
}

var digestGroups = []digestDetail{
	{"🌐", "Internet connectivity", "External connectivity checks detected a disruption."},
	{"🧭", "DNS resolution", "One or more resolver paths failed or slowed down."},
	{"📶", "Mobile radio", "Signal measurements indicated poor radio conditions."},
	{"🔌", "Local network", "Local interface or gateway checks detected a problem."},
	{"🌍", "Web and transfer", "HTTP, TLS or download checks detected a problem."},
	{"🔎", "Other detections", "Stormwarden recorded an incident outside the groups above."},
}

func digestGroup(category string) int {
	category, _, _ = strings.Cut(category, ":")
	switch {
	case strings.Contains(category, "dns") || strings.Contains(category, "doh") || strings.HasPrefix(category, "pihole_") || category == "direct_udp_path":
		return 1
	case strings.HasPrefix(category, "radio_poor"):
		return 2
	case category == "host_or_nic" || category == "gateway_or_router" || category == "local_network_or_host":
		return 3
	case category == "asset_path" || category == "asset_cache_bust" || strings.Contains(category, "http") || strings.Contains(category, "tls") || category == "slow_transfer" || category == "slow_ttfb":
		return 4
	case strings.HasPrefix(category, "internet_") || strings.HasPrefix(category, "tcp_") || category == "wan_or_isp_packet_loss" || category == "destination_or_route_specific":
		return 0
	default:
		return 5
	}
}

func digestDuration(d time.Duration) string {
	if d < time.Minute {
		return "<1 min"
	}
	if d < time.Hour {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	if d >= 24*time.Hour {
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	}
	return fmt.Sprintf("%dh %02dm", int(d.Hours()), int(d.Minutes())%60)
}

func buildDigest(ctx context.Context, tx *sql.Tx, cadence string, end time.Time) (mailDigest, error) {
	start := shiftDigestPeriod(end, cadence, -1)
	from, until := dbTime(start), dbTime(end)
	d := mailDigest{Title: "Weekly summary", Period: start.Format("2 Jan 2006") + " – " + end.AddDate(0, 0, -1).Format("2 Jan 2006")}
	if cadence == "monthly" {
		d.Title = "Monthly summary"
	}
	rows, err := tx.QueryContext(ctx, `SELECT category,severity,started_at,ended_at,
(SELECT max(rank) FROM incident_severity_peaks WHERE incident_id=incidents.id AND bucket>=? AND bucket<?),
EXISTS(SELECT 1 FROM incident_severity_peaks WHERE incident_id=incidents.id AND bucket<?)
FROM incidents WHERE category<>'annotation' AND started_at<? AND (ended_at IS NULL OR ended_at>?) ORDER BY started_at,id`, start.Unix(), end.Unix(), start.Unix(), until, from)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	counts := make([]int, len(digestGroups))
	carried := make([]int, len(digestGroups))
	newCount, open, peakRank := 0, 0, -1
	var longest, peakDuration time.Duration
	var highlight string
	for rows.Next() {
		var category, started string
		var severity Severity
		var ended sql.NullString
		var observed sql.NullInt64
		var observedBeforeStart bool
		if err := rows.Scan(&category, &severity, &started, &ended, &observed, &observedBeforeStart); err != nil {
			return d, err
		}
		at, err := parseDBTime(started)
		if err != nil {
			return d, err
		}
		stop := end
		if ended.Valid {
			stop, err = parseDBTime(ended.String)
			if err != nil {
				return d, err
			}
		}
		rank := -1
		severityLabel := "severity unavailable for this period"
		if !at.Before(start) && ended.Valid && !stop.After(end) && !observedBeforeStart {
			// A contained incident's peak includes evidence recorded before the upgrade.
			rank = severityRank(severity)
			severityLabel = string(severity) + " severity"
		} else if observed.Valid {
			rank = int(observed.Int64)
			severityLabel = string([...]Severity{Info, Warning, Error, Critical}[rank]) + " severity"
		}
		// The period ends immediately before midnight; a close at midnight belongs to the next period.
		if !stop.Before(end) {
			open++
			stop = end
		}
		group := digestGroup(category)
		counts[group]++
		when := "Started " + at.In(end.Location()).Format("Mon 2 Jan at 15:04")
		if !at.Before(start) {
			newCount++
		} else {
			carried[group]++
			when = "Already open at the start of the period"
			at = start
		}
		duration := stop.Sub(at)
		longest = max(longest, duration)
		if highlight == "" || rank > peakRank || rank == peakRank && duration > peakDuration {
			peakRank, peakDuration = rank, duration
			highlight = fmt.Sprintf("%s · %s. %s; %s within this period.", digestGroups[group].Title, severityLabel, when, digestDuration(duration))
		}
	}
	if err := rows.Err(); err != nil {
		return d, err
	}

	// Quarter-hour rollups preserve coverage after raw samples age out during a long month.
	var covered int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (
SELECT unixepoch(substr(created_at,1,19))/900 FROM samples WHERE probe_type='aggregate' AND forced=0 AND created_at>=? AND created_at<?
UNION SELECT unixepoch(substr(bucket,1,19))/900 FROM quarter_hour_rollups_v2 WHERE probe_type='aggregate' AND samples>0 AND bucket>=? AND bucket<?)`, from, until, from, until).Scan(&covered)
	if err != nil {
		return d, err
	}
	d.Incomplete = covered < int(end.Sub(start)/(15*time.Minute))
	d.NeedsAttention = open > 0
	switch {
	case d.Incomplete:
		d.Status = "⚪ Coverage incomplete · counts reflect recorded history only"
	case open > 0:
		d.Status = "🟠 Attention needed at period end"
	case highlight == "":
		d.Status = "🟢 No incidents were recorded"
	default:
		d.Status = "🟢 No incidents remained open at period end"
	}
	d.Metrics = []digestMetric{{"🔎", fmt.Sprint(newCount), "New incidents"}}
	if highlight != "" {
		d.Metrics = append(d.Metrics, digestMetric{"⏱", digestDuration(longest), "Longest incident"})
	}
	d.Metrics = append(d.Metrics, digestMetric{"📌", fmt.Sprint(open), "Still open"})
	var groups []int
	for i, n := range counts {
		if n > 0 {
			groups = append(groups, i)
		}
	}
	sort.SliceStable(groups, func(i, j int) bool { return counts[groups[i]] > counts[groups[j]] })
	for _, i := range groups {
		item := digestGroups[i]
		item.Title = fmt.Sprintf("%d · %s", counts[i], item.Title)
		if carried[i] > 0 {
			item.Description = fmt.Sprintf("%d new, %d carried over. %s", counts[i]-carried[i], carried[i], item.Description)
		}
		d.Details = append(d.Details, item)
	}
	if highlight != "" {
		d.Details = append(d.Details, digestDetail{"📍", "Most significant incident", highlight})
	}
	var recovered, switched int
	err = tx.QueryRowContext(ctx, `SELECT
(SELECT count(*) FROM modem_recovery_attempts WHERE outcome='recovered' AND observed_at>=?1 AND observed_at<?2)
+ (SELECT coalesce(sum(recoveries),0) FROM archived_recovery_counts WHERE observed_at>=?1 AND observed_at<?2),
(SELECT count(*) FROM sim_switches WHERE outcome_code='internet_confirmed' AND finished>=?3 AND finished<?4)`, from, until, start.Unix(), end.Unix()).Scan(&recovered, &switched)
	if err != nil {
		return d, err
	}
	if recovered > 0 {
		d.Details = append(d.Details, digestDetail{"📶", fmt.Sprintf("%d · Confirmed modem recovery", recovered), "A follow-up check observed recovery after a modem restart."})
	}
	if switched > 0 {
		d.Details = append(d.Details, digestDetail{"🔁", fmt.Sprintf("%d · Verified SIM switching", switched), "Internet connectivity was verified after switching SIMs."})
	}
	return d, nil
}

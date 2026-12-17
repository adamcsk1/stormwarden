package app

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"
)

func (a *App) incidentTimeline(ctx context.Context, v *incidentView, page int) {
	const pageSize = 120
	now := time.Now()
	c := a.currentDiagnostics().Diagnostics
	from, end := v.StartedAt.Add(-c.Pre), now
	if v.EndedAt != nil {
		end = v.EndedAt.Add(c.Post)
	}
	label := func(t time.Time) string { return t.In(a.cfg.Timezone).Format(time.RFC3339) }
	filter, id := `id=?2`, v.WindowID
	if v.WindowID == 0 {
		filter, id = `id IN (SELECT window_id FROM diagnostic_membership WHERE incident_id=?2)`, v.ID
		v.Boundaries = []string{"Incident opened " + label(v.StartedAt)}
		if v.EndedAt != nil {
			v.Boundaries = append(v.Boundaries, "Incident closed "+label(*v.EndedAt))
		}
	}
	// Overlapping windows can recover out of order. Rank only metadata, then
	// load the selected findings and the full sample range in the same snapshot.
	const limit = 20
	rows, err := a.db.QueryContext(ctx, `WITH ranked AS (
		SELECT id, count(*) OVER () AS total, min(pre_at) OVER () AS first_pre,
			max(COALESCE(ended_at,?1)) OVER () AS last_end,
			row_number() OVER (ORDER BY onset_at,id) AS onset_rank,
			row_number() OVER (ORDER BY recovered_at DESC,id DESC) AS recovery_rank,
			row_number() OVER (ORDER BY ended_at DESC,id DESC) AS end_rank
		FROM diagnostic_windows WHERE `+filter+`
	), shown AS (
		SELECT id,total,first_pre,last_end FROM ranked
		ORDER BY (onset_rank=1 OR recovery_rank=1 OR end_rank=1) DESC,id DESC LIMIT ?3
	)
	SELECT id,onset_at,detected_at,last_failure,COALESCE(recovered_at,''),COALESCE(ended_at,''),
		collection,interrupted,expired,finding,total,first_pre,last_end
	FROM shown JOIN diagnostic_windows USING(id) ORDER BY onset_at,id`, dbTime(now), id, limit)
	if err == nil {
		var count int
		var pre, endAt string
		for rows.Next() {
			var id int
			var onset, detected, last, recovered, closed, collection, raw string
			var interrupted, expired bool
			if err = rows.Scan(&id, &onset, &detected, &last, &recovered, &closed, &collection, &interrupted, &expired, &raw, &count, &pre, &endAt); err != nil {
				break
			}
			if v.WindowID != 0 {
				v.StartedAt, _ = parseDBTime(onset)
			}
			show := func(raw string) string {
				at, err := parseDBTime(raw)
				if err != nil {
					return "not observed"
				}
				return label(at)
			}
			line := fmt.Sprintf("Window #%d · onset %s · detected %s · last symptom %s · recovery %s · end %s · burst %s", id, show(onset), show(detected), show(last), show(recovered), show(closed), collection)
			if interrupted {
				line += " · interrupted; coverage gap"
			}
			if expired {
				line += " · some detail expired"
			}
			var f windowFinding
			hasFinding := json.Unmarshal([]byte(raw), &f) == nil
			if hasFinding && f.HTTPPhase != "" {
				line += " · HTTP phase " + f.HTTPPhase
			}
			v.Boundaries = append(v.Boundaries, line)
			if hasFinding {
				v.Boundaries = append(v.Boundaries, fmt.Sprintf("Observed: %s %v. Hypothesis (%s): %s. Healthy controls %v. Missing: %v.", f.Observation, f.Support, f.Confidence, f.Hypothesis, f.Controls, f.Missing))
				for _, key := range slices.Sorted(maps.Keys(f.RecoveredAt)) {
					control := key
					if key == "http" {
						control = "HTTP"
						if f.HTTPHop != "" {
							control += " redirect"
						}
						control += " (" + f.HTTPPhase + ")"
					}
					v.Boundaries = append(v.Boundaries, control+" recovered "+show(f.RecoveredAt[key]))
				}
				for _, ref := range f.Radio {
					v.Boundaries = append(v.Boundaries, fmt.Sprintf("Prior radio [%s] #%d: %.1f s before onset.", ref.Source, ref.ID, ref.Age))
				}
			}
		}
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
		if count > limit {
			v.Boundaries = append(v.Boundaries, fmt.Sprintf("%d intermediate windows omitted. See diagnostic-windows.jsonl in the all-history ZIP for all %d linked windows.", count-limit, count))
		}
		if at, err := parseDBTime(pre); err == nil && (v.WindowID != 0 || at.Before(from)) {
			from = at
		}
		if at, err := parseDBTime(endAt); err == nil && (v.WindowID != 0 || at.After(end)) {
			end = at
		}
	}
	if err != nil {
		v.Boundaries = append(v.Boundaries, "Window history unavailable")
	}
	if v.WindowID != 0 && v.StartedAt.IsZero() {
		return
	}
	if end.After(now) {
		end = now
	}
	samples, err := listSamples(ctx, a.db, `SELECT `+sampleColumns+` FROM samples WHERE created_at>=? AND created_at<? AND probe_type!='aggregate' ORDER BY created_at,id LIMIT ? OFFSET ?`, dbTime(from), dbTime(end), pageSize+1, pageSize*page)
	if err != nil {
		v.Boundaries = append(v.Boundaries, "Sample history unavailable")
		return
	}
	v.HasNext, v.HasPrevious = len(samples) > pageSize, page > 0
	v.NextPage, v.PreviousPage = page+1, page-1
	if v.HasNext {
		end = samples[pageSize].CreatedAt
		samples = samples[:pageSize]
	}
	// A page cut is not an aggregate completion. Report a gap on the page
	// containing its end, using the last routine completion before the cut.
	gapFrom := from
	if page > 0 {
		if len(samples) == 0 {
			v.Boundaries = append(v.Boundaries, "No routine measurements on this page.")
			return
		}
		from = samples[0].CreatedAt
		var stamp string
		err = a.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(created_at),?1) FROM samples
			WHERE probe_type='aggregate' AND forced=0 AND created_at>=?1 AND created_at<?2`, dbTime(gapFrom), dbTime(from)).Scan(&stamp)
		if err == nil {
			gapFrom, err = parseDBTime(stamp)
		}
	}
	if err != nil {
		v.Boundaries = append(v.Boundaries, "Monitoring gap history unavailable")
	} else {
		for _, gap := range monitoringGaps(ctx, a.db, gapFrom, end, !v.HasNext) {
			v.Boundaries = append(v.Boundaries, "Monitoring gap "+gap)
		}
	}
	if len(samples) == 0 {
		v.Boundaries = append(v.Boundaries, "No routine measurements in this range.")
	}
	source := radioIncidentSource(v.Category)
	modem, _ := modemSamplesBetween(ctx, a.db, from.Add(-10*time.Minute), end, 20, source)
	history, _ := a.recordHistory(ctx, from, end, 80, true, source)
	var events []timelineEntry
	if v.WindowID == 0 && !v.StartedAt.Before(from) && v.StartedAt.Before(end) {
		events = append(events, timelineEntry{v.StartedAt, "Formal opening"})
	}
	if v.EndedAt != nil && !v.EndedAt.Before(from) && v.EndedAt.Before(end) {
		events = append(events, timelineEntry{*v.EndedAt, "Formal close; recovery context follows"})
	}
	for _, item := range history {
		events = append(events, timelineEntry{item.Record.ObservedAt, item.Name + ": " + item.Record.Summary()})
	}
	periods, _ := intervals(ctx, a.db, from, end)
	for _, p := range periods {
		v.Boundaries = append(v.Boundaries, fmt.Sprintf("%s: %s – %s · %s", p.Kind, label(p.Start), label(p.End), p.Label))
	}
	rows, err = a.db.QueryContext(ctx, `SELECT * FROM (`+actionHistory+`) WHERE ?3='' OR source=?3 ORDER BY created_at,id LIMIT 80`, dbTime(from), dbTime(end), source)
	if err == nil {
		for rows.Next() {
			var stamp, name, kind, outcome string
			var id int64
			if rows.Scan(&stamp, &name, &kind, &id, &outcome) != nil {
				break
			}
			if at, err := parseDBTime(stamp); err == nil {
				events = append(events, timelineEntry{at, fmt.Sprintf("%s %s #%d started · %s", name, kind, id, outcome)})
			}
		}
		rows.Close()
	}
	for _, s := range modem {
		if s.CreatedAt.Before(from) {
			v.Boundaries = append(v.Boundaries, fmt.Sprintf("Earlier radio [%s] %s before page start", s.Source, from.Sub(s.CreatedAt).Round(time.Second)))
		}
	}
	rows, err = a.db.QueryContext(ctx, `SELECT created_at,kind,source,record,COALESCE(sample_id,0) FROM diagnostic_observations WHERE created_at>=? AND created_at<? AND kind!='socket' AND (kind!='wan' OR ?='' OR source=?) ORDER BY created_at,id LIMIT 121`, dbTime(from), dbTime(end), source, source)
	if err == nil {
		loaded := 0
		for rows.Next() {
			if loaded == 120 {
				v.Boundaries = append(v.Boundaries, "More diagnostic observations in the ZIP.")
				break
			}
			loaded++
			var stamp, kind, name, raw string
			var sampleID int64
			if rows.Scan(&stamp, &kind, &name, &raw, &sampleID) != nil {
				break
			}
			at, err := parseDBTime(stamp)
			if err != nil {
				continue
			}
			if kind == "wan" {
				var r radioObservation
				if json.Unmarshal([]byte(raw), &r) == nil {
					events = append(events, timelineEntry{at, name + " " + r.summary()})
				}
				continue
			}
			var m measuredSample
			if json.Unmarshal([]byte(raw), &m) != nil {
				continue
			}
			line := kind + " " + name + " " + m.observationText()
			if m.Comparison != "" {
				line += " " + m.Comparison
			}
			if sampleID != 0 {
				line += fmt.Sprintf(" fresh #%d", sampleID)
			}
			if m.Retry != "" {
				line += " " + string(m.Retry)
			}
			if d := m.Details; d != nil && d.Reused != nil && d.AgeMS != nil {
				line += fmt.Sprintf(" · %s reused=%t age %.1f s", d.Protocol, *d.Reused, *d.AgeMS/1000)
			}
			events = append(events, timelineEntry{at, line})
		}
		rows.Close()
	}
	v.Timeline = formatIncidentTimeline(samples, modem, a.cfg.Timezone, events...)
}

package app

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
)

type chartValue struct {
	Value float64
	Count int
	Label string
}

type chartSeries struct {
	Name, Unit, Path, Summary string
	Values                    []chartValue
	Low, High                 float64
	Count                     int
	Bars                      bool
}

type chartEvent struct {
	Label, Start, End string
	X, Width          float64
}

type chartView struct {
	Range, Endpoint, Target, Start, End string
	Radio                               bool
	Targets, Times                      []string
	Series                              []chartSeries
	Events                              []chartEvent
}

func (a *App) chartFragment(w http.ResponseWriter, r *http.Request) {
	radio := strings.HasSuffix(r.URL.Path, "/radio-chart")
	view, err := a.chartData(r.Context(), time.Now(), r.URL.Query().Get("range"), r.URL.Query().Get("target"), radio)
	if err != nil {
		a.logger.Error("chart query failed", "error", err)
		http.Error(w, "Chart data unavailable", http.StatusInternalServerError)
		return
	}
	a.render(w, "charts.html", view)
}

func (a *App) chartData(ctx context.Context, end time.Time, period, target string, radio bool) (chartView, error) {
	step, buckets := 15*time.Minute, 96
	if period == "week" {
		step, buckets = time.Hour, 168
	} else {
		period = "24h"
	}
	start := end.Add(-step * time.Duration(buckets))
	label := func(t time.Time) string { return t.In(a.cfg.Timezone).Format("Jan 02 15:04 MST") }
	v := chartView{Range: period, Radio: radio, Endpoint: "history-charts", Start: label(start), End: label(end)}
	for i := range buckets {
		v.Times = append(v.Times, label(start.Add(time.Duration(i)*step)))
	}
	var err error
	if radio {
		v.Endpoint = "radio-chart"
		err = a.radioSeries(ctx, &v, start, end, step)
	} else {
		err = a.probeSeries(ctx, &v, start, end, step, target)
		if err == nil {
			err = a.chartEvents(ctx, &v, start, end)
		}
	}
	for i := range v.Series {
		v.Series[i].draw()
	}
	return v, err
}

func (v *chartView) series(name, unit string, bars bool) chartSeries {
	return chartSeries{Name: name, Unit: unit, Bars: bars, Values: make([]chartValue, len(v.Times))}
}

// Each series has its own labeled scale. A missing bucket starts a new segment.
func (s *chartSeries) draw() {
	s.Low, s.High = math.Inf(1), math.Inf(-1)
	for _, p := range s.Values {
		if p.Count > 0 {
			s.Count += p.Count
			s.Low, s.High = math.Min(s.Low, p.Value), math.Max(s.High, p.Value)
		}
	}
	if s.Count == 0 {
		return
	}
	s.Summary = fmt.Sprintf("Observed interval values: %.1f to %.1f %s.", s.Low, s.High, s.Unit)
	if s.Bars {
		s.Low, s.High = 0, 100
	}
	if s.Unit == "ms" {
		s.Low = 0
	}
	if s.High == s.Low {
		s.Low--
		s.High++
	}
	var path strings.Builder
	move := true
	for i, p := range s.Values {
		if p.Count == 0 {
			move = true
			continue
		}
		x := (float64(i) + 0.5) * 1000 / float64(len(s.Values))
		y := 98 - 96*(p.Value-s.Low)/(s.High-s.Low)
		switch {
		case s.Bars:
			fmt.Fprintf(&path, "M%.2f 99V%.2f ", x, y)
		case move:
			fmt.Fprintf(&path, "M%.2f %.2fl0 .01 ", x, y)
		default:
			fmt.Fprintf(&path, "L%.2f %.2f ", x, y)
		}
		move = false
	}
	s.Path = path.String()
}

func (a *App) probeSeries(ctx context.Context, v *chartView, start, end time.Time, step time.Duration, target string) error {
	from, until := dbTime(start), dbTime(end)
	rows, err := a.db.QueryContext(ctx, `SELECT DISTINCT target FROM samples WHERE probe_type='tcp' AND `+observedProbeWindow+` ORDER BY target`, from, until)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		v.Targets = append(v.Targets, name)
		if len(v.Targets) == 1 || name == target {
			v.Target = name
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	v.Series = []chartSeries{v.series("DNS failures", "%", true), v.series("TCP failures", "%", true), v.series("HTTP failed or connect >250 ms", "%", true), v.series("TCP median", "ms", false), v.series("TCP P95 (20+ observations)", "ms", false)}
	latency := make([][]float64, len(v.Times))
	rows, err = a.db.QueryContext(ctx, `SELECT created_at,probe_type,target,success,
		CASE WHEN probe_type!='tcp' OR `+measuredConnect+` THEN connect_ms ELSE 0 END
		FROM samples WHERE `+observedProbeWindow+` AND probe_type IN ('dns','tcp','http')`, from, until)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var stamp, kind, name string
		var success bool
		var ms float64
		if err := rows.Scan(&stamp, &kind, &name, &success, &ms); err != nil {
			return err
		}
		at, err := parseDBTime(stamp)
		if err != nil {
			return err
		}
		i := int(at.Sub(start) / step)
		if i < 0 || i >= len(v.Times) {
			continue
		}
		k := 0
		switch kind {
		case "tcp":
			k = 1
			if success && ms > 0 && name == v.Target {
				latency[i] = append(latency[i], ms)
			}
		case "http":
			k = 2
		}
		p := &v.Series[k].Values[i]
		p.Count++
		if !success || (kind == "http" && ms > 250) {
			p.Value++
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i, values := range latency {
		for k := 0; k < 3; k++ {
			p := &v.Series[k].Values[i]
			if p.Count > 0 {
				p.Label = fmt.Sprintf("%.0f of %d", p.Value, p.Count)
				p.Value = 100 * p.Value / float64(p.Count)
			}
		}
		if len(values) > 0 {
			v.Series[3].Values[i] = chartValue{Value: median(values), Count: len(values)}
		}
		if len(values) >= 20 {
			v.Series[4].Values[i] = chartValue{Value: percentile(values, 95), Count: len(values)}
		}
	}
	return nil
}

func (a *App) radioSeries(ctx context.Context, v *chartView, start, end time.Time, step time.Duration) error {
	v.Series = []chartSeries{v.series("Mean signal strength (RSRP)", "dBm", false), v.series("Mean signal quality (SINR)", "dB", false)}
	rows, err := a.db.QueryContext(ctx, `SELECT created_at,rsrp,sinr FROM modem_samples WHERE source=? AND created_at>=? AND created_at<?`, a.deviceID(), dbTime(start), dbTime(end))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var stamp string
		var values [2]sql.NullFloat64
		if err := rows.Scan(&stamp, &values[0], &values[1]); err != nil {
			return err
		}
		at, err := parseDBTime(stamp)
		if err != nil {
			return err
		}
		i := int(at.Sub(start) / step)
		if i < 0 || i >= len(v.Times) {
			continue
		}
		for k, n := range values {
			if n.Valid {
				p := &v.Series[k].Values[i]
				p.Count++
				p.Value += (n.Float64 - p.Value) / float64(p.Count)
			}
		}
	}
	return rows.Err()
}

func (a *App) chartEvents(ctx context.Context, v *chartView, start, end time.Time) error {
	// SIM timestamps are whole seconds. Round both bounds up to retain [start, end).
	ceilSecond := func(t time.Time) int64 {
		if t.Nanosecond() != 0 {
			return t.Unix() + 1
		}
		return t.Unix()
	}
	rows, err := a.db.QueryContext(ctx, `SELECT unixepoch(started_at),unixepoch(ended_at),'Incident: '||summary,1 FROM incidents
WHERE category<>'annotation' AND started_at<? AND (ended_at IS NULL OR ended_at>?)
UNION ALL SELECT unixepoch(created_at),NULL,'Recovery · '||source||': '||CASE WHEN outcome='' THEN 'pending' ELSE outcome END,0
FROM modem_recovery_attempts WHERE created_at>=? AND created_at<?
UNION ALL SELECT started,NULL,'SIM · '||source||' · '||previous||' to '||target||': '||CASE WHEN outcome='' THEN 'pending' ELSE outcome END,0
FROM sim_switches WHERE started>=? AND started<? ORDER BY 1`, dbTime(end), dbTime(start), dbTime(start), dbTime(end), ceilSecond(start), ceilSecond(end))
	if err != nil {
		return err
	}
	defer rows.Close()
	position := func(t time.Time) float64 {
		return min(1000, max(0, 1000*t.Sub(start).Seconds()/end.Sub(start).Seconds()))
	}
	format := func(t time.Time) string { return t.In(a.cfg.Timezone).Format("Jan 02 15:04:05 MST") }
	for rows.Next() {
		var stamp int64
		var finish sql.NullInt64
		var incident bool
		var e chartEvent
		if err := rows.Scan(&stamp, &finish, &e.Label, &incident); err != nil {
			return err
		}
		at := time.Unix(stamp, 0)
		e.Start, e.X = format(at), position(at)
		if incident {
			stop := end
			e.End = "still open"
			if finish.Valid {
				stop = time.Unix(finish.Int64, 0)
				e.End = format(stop)
			}
			e.Width = position(stop) - e.X
		}
		v.Events = append(v.Events, e)
	}
	return rows.Err()
}

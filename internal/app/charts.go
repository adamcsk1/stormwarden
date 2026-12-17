package app

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type chartValue struct {
	Value, Min, Peak float64
	Count            int
	Label            string
	weight           float64
	points           []chartPoint
}

type chartPoint struct {
	x, value float64
}

func (p *chartValue) add(value, weight float64) {
	if p.Count == 0 || value < p.Min {
		p.Min = value
	}
	if p.Count == 0 || value > p.Peak {
		p.Peak = value
	}
	p.Count++
	p.weight += weight
	p.Value += (value - p.Value) * weight / p.weight
}

func chartNumber(value float64) string {
	// Quiet WAN traffic and very short lookups must not read as zero.
	if value != 0 && math.Abs(value) < 0.01 {
		return strconv.FormatFloat(value, 'g', 3, 64)
	}
	return strconv.FormatFloat(value, 'f', 2, 64)
}

func (p *chartValue) Text(unit string) string {
	if p.Count == 0 {
		return "—"
	}
	if len(p.points) > 0 {
		return p.Label
	}
	switch unit {
	case "attempts":
		return fmt.Sprintf("%.0f %s", p.Value, p.Label)
	case "starts":
		return fmt.Sprintf("%.0f", p.Value)
	case "dB", "dBm":
		if p.Min < p.Peak {
			return fmt.Sprintf("%s · min %s · peak %s (n=%d)", chartNumber(p.Value), chartNumber(p.Min), chartNumber(p.Peak), p.Count)
		}
	}
	if p.Label != "" {
		return fmt.Sprintf("%.2f (%s)", p.Value, p.Label)
	}
	if p.weight > 0 && p.Peak > p.Value {
		return fmt.Sprintf("%s · peak %s (n=%d)", chartNumber(p.Value), chartNumber(p.Peak), p.Count)
	}
	return fmt.Sprintf("%s (n=%d)", chartNumber(p.Value), p.Count)
}

type chartSeries struct {
	Name, Unit, Path, Peaks string
	Values                  []chartValue
	Low, High               float64
	Count, Column           int
}

type chartPlot struct {
	Title, Note, Unit           string
	Lines                       []*chartSeries
	Low, High                   float64
	Bars, HasData, SelectTarget bool
}

type chartEvent struct {
	Label, Start, End, Link string
	X, Width                float64
	at                      time.Time
}

type chartView struct {
	Range, Endpoint, Target, Start, End, Resolution string
	Radio, Focus, Raw                               bool
	Targets, Times                                  []string
	Series, Columns                                 []*chartSeries
	Plots                                           []*chartPlot
	Events                                          []chartEvent
	OmittedWindows                                  int
	from, to                                        time.Time
	step                                            time.Duration
	zone                                            *time.Location
}

func (a *App) chartFragment(w http.ResponseWriter, r *http.Request) {
	radio := strings.HasSuffix(r.URL.Path, "/radio-chart")
	view, err := a.chartData(r.Context(), time.Now(), r.URL.Query().Get("range"), r.URL.Query().Get("target"), radio)
	if err != nil {
		if r.Context().Err() == nil {
			a.logger.Error("chart query failed", "error", err)
			http.Error(w, "Chart data unavailable", http.StatusInternalServerError)
		}
		return
	}
	a.render(w, "charts.html", view)
}

func newChart(from, to time.Time, step time.Duration, zone *time.Location) *chartView {
	v := &chartView{from: from, to: to, step: step, zone: zone, Raw: step <= 15*time.Second}
	v.Start, v.End = v.label(from), v.label(to)
	v.Times = []string{v.Start}
	for at := from.Add(step); at.Before(to); at = at.Add(step) {
		v.Times = append(v.Times, v.label(at))
	}
	return v
}

func (v *chartView) label(t time.Time) string {
	if t.Nanosecond() != 0 {
		return t.In(v.zone).Format("Jan 02 15:04:05.000 MST")
	}
	return t.In(v.zone).Format("Jan 02 15:04:05 MST")
}

func (v chartView) Last() int { return len(v.Times) - 1 }

// Measure the time axis in inspection intervals, including a fractional tail.
func (v chartView) IntervalSpan() float64 {
	return max(1, float64(v.to.Sub(v.from))/float64(v.step))
}

func (v chartView) Cursor() float64 { return 500 + 500*float64(v.Last())/v.IntervalSpan() }

func (v *chartView) position(t time.Time) float64 {
	if v.from.Equal(v.to) {
		return 500
	}
	return min(1000, max(0, 1000*float64(t.Sub(v.from))/float64(v.to.Sub(v.from))))
}

func (v *chartView) bucket(t time.Time) int {
	// Timeline probes are paged by (time, id), so a selected row can tie
	// with the next page's first row. Time-only markers stay half-open.
	if v.Focus && t.Equal(v.to) {
		return v.Last()
	}
	if t.Before(v.from) || !t.Before(v.to) {
		return -1
	}
	return int(t.Sub(v.from) / v.step)
}

func (a *App) chartData(ctx context.Context, end time.Time, period, target string, radio bool) (chartView, error) {
	step, buckets, resolution := 5*time.Minute, 288, "5-minute intervals"
	switch period {
	case "1h":
		step, buckets, resolution = 15*time.Second, 240, "Individual readings · 15-second inspection intervals"
	case "6h":
		step, buckets, resolution = time.Minute, 360, "1-minute intervals"
	case "week":
		step, buckets, resolution = time.Hour, 168, "Hourly intervals"
	default:
		period = "24h"
	}
	v := newChart(end.Add(-step*time.Duration(buckets)), end, step, a.cfg.Timezone)
	v.Range, v.Resolution, v.Radio, v.Endpoint = period, resolution, radio, "history-charts"
	if radio {
		v.Endpoint = "radio-chart"
	}
	if err := a.readChart(ctx, v, target); err != nil {
		return chartView{}, err
	}
	v.draw()
	return *v, nil
}

func (a *App) readChart(ctx context.Context, v *chartView, target string) error {
	// Serialize large reads with reports, leaving the other SQLite connection for collection.
	if !v.Radio {
		slot := a.historyOwner().reportSlot
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !v.Radio {
		if err := v.networkHistory(ctx, tx, target, a.cfg.Diagnostics.WANSource); err != nil {
			return err
		}
		if err := v.chartEvents(ctx, tx); err != nil {
			return err
		}
	}
	if err := v.radioSeries(ctx, tx, a.deviceID()); err != nil {
		return err
	}
	return tx.Commit()
}

func (v *chartView) plot(title, unit, note string, names ...string) *chartPlot {
	p := &chartPlot{Title: title, Note: note, Unit: unit}
	v.Plots = append(v.Plots, p)
	for _, name := range names {
		v.line(p, name)
	}
	return p
}

func (v *chartView) line(plot *chartPlot, name string) *chartSeries {
	s := &chartSeries{Name: name, Unit: plot.Unit, Values: make([]chartValue, len(v.Times))}
	plot.Lines = append(plot.Lines, s)
	v.Series = append(v.Series, s)
	return s
}

func (v *chartView) measure(s *chartSeries, at time.Time, value float64) {
	i := v.bucket(at)
	if i < 0 {
		return
	}
	p := &s.Values[i]
	p.add(value, 1)
	if v.Raw {
		p.points = append(p.points, chartPoint{v.position(at), value})
		if len(p.points) > 1 {
			p.Label += "; "
		}
		p.Label += chartNumber(value) + " @ " + at.In(v.zone).Format("15:04:05.000")
	}
}

func (v *chartView) draw() {
	for _, plot := range v.Plots {
		plot.Low, plot.High = math.Inf(1), math.Inf(-1)
		for _, s := range plot.Lines {
			s.Low, s.High = math.Inf(1), math.Inf(-1)
			for _, p := range s.Values {
				if p.Count == 0 {
					continue
				}
				s.Count += p.Count
				s.Low, s.High = min(s.Low, p.Value), max(s.High, p.Value)
				if p.weight > 0 {
					s.Low = min(s.Low, p.Min)
					s.High = max(s.High, p.Peak)
				}
			}
			plot.Low, plot.High = min(plot.Low, s.Low), max(plot.High, s.High)
			if s.Count > 0 {
				v.Columns = append(v.Columns, s)
				s.Column = len(v.Columns)
			}
		}
		if math.IsInf(plot.Low, 1) {
			continue
		}
		plot.HasData = true
		switch plot.Unit {
		case "%":
			plot.Low, plot.High = 0, 100
		case "dB", "dBm":
			if plot.Low == plot.High {
				plot.Low--
				plot.High++
			}
		default:
			plot.Low, plot.High = 0, max(1, plot.High)
		}
		for n, s := range plot.Lines {
			plot.trace(s, n, 1000/v.IntervalSpan())
		}
	}
}

// A missing interval breaks the line. In the close-up view each measurement
// keeps its own timestamp, even if two checks fall in one inspection interval.
func (plot *chartPlot) trace(s *chartSeries, n int, intervalWidth float64) {
	var path, peaks strings.Builder
	y := func(x float64) float64 { return 96 - 92*(x-plot.Low)/(plot.High-plot.Low) }
	move := true
	point := func(x, value float64) {
		if move {
			fmt.Fprintf(&path, "M%.2f %.2fl0 .01 ", x, y(value))
		} else {
			fmt.Fprintf(&path, "L%.2f %.2f ", x, y(value))
		}
		move = false
	}
	for i, p := range s.Values {
		if p.Count == 0 {
			move = true
			continue
		}
		left := float64(i) * intervalWidth
		width := min(intervalWidth, 1000-left)
		x := left + width/2
		switch {
		case plot.Bars:
			x = left + (float64(n)+0.5)*width/float64(len(plot.Lines))
			fmt.Fprintf(&path, "M%.2f 97V%.2f ", x, y(p.Value))
		case len(p.points) > 0:
			for _, pt := range p.points {
				point(pt.x, pt.value)
			}
		default:
			point(x, p.Value)
			low := p.Value
			if plot.Unit == "dB" || plot.Unit == "dBm" {
				low = p.Min
			}
			if p.weight > 0 && p.Peak > low {
				fmt.Fprintf(&peaks, "M%.2f %.2fV%.2f ", x, y(low), y(p.Peak))
			}
		}
	}
	s.Path, s.Peaks = path.String(), peaks.String()
}

func (v *chartView) radioSeries(ctx context.Context, db queryDB, source string) error {
	strength := v.plot("Radio strength · "+source, "dBm", "", "RSRP").Lines[0]
	quality := v.plot("Radio quality · "+source, "dB", "", "SINR").Lines[0]
	rows, err := db.QueryContext(ctx, `SELECT created_at,rsrp,sinr FROM modem_samples WHERE source=? AND created_at>=? AND created_at<? ORDER BY created_at`, source, dbTime(v.from), dbTime(v.to))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var stamp string
		var rsrp, sinr sql.NullFloat64
		if err := rows.Scan(&stamp, &rsrp, &sinr); err != nil {
			return err
		}
		at, err := parseDBTime(stamp)
		if err != nil {
			return err
		}
		if rsrp.Valid {
			v.measure(strength, at, rsrp.Float64)
		}
		if sinr.Valid {
			v.measure(quality, at, sinr.Float64)
		}
	}
	return rows.Err()
}

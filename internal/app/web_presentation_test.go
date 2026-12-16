package app

import (
	"database/sql"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAvailabilityMissingVersusZero(t *testing.T) {
	a := newTestApp(t)
	for _, tc := range []struct {
		forced bool
		want   string
	}{{true, "-"}, {false, "0.0%"}} {
		s := Sample{ProbeType: "aggregate", CreatedAt: time.Now(), Severity: Error, details: &probeDetails{Forced: tc.forced}}
		if err := insertSample(t.Context(), a.db, s); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		a.summaryFragment(w, httptest.NewRequest("GET", "/ui/summary", nil))
		if !strings.Contains(w.Body.String(), "<strong>"+tc.want+"</strong><span>24h availability") {
			t.Fatal(w.Body.String())
		}
	}
}

func TestMissingUIValuesUseHyphens(t *testing.T) {
	if got := radioText(nil, "dBm", 0); got != "-" {
		t.Errorf("missing radio value = %q", got)
	}
	if got := nullRadio(sql.NullFloat64{}, "dBm", 0); got != "-" {
		t.Errorf("missing radio statistic = %q", got)
	}
	a := newTestApp(t)
	for _, tc := range []struct {
		template string
		data     map[string]any
		want     []string
	}{
		{"metrics.html", map[string]any{"Samples": []Sample{{ProbeType: "icmp-burst", Mbps: 100}}}, []string{`<td data-label="Speed">-</td>`, `<td data-label="TTFB">-</td>`, `<td data-label="Duration">-</td>`}},
		{"layers.html", map[string]any{"Layers": []dnsPathView{{Sample: &Sample{ProbeType: "icmp-burst"}}, {Sample: &Sample{ProbeType: "icmp-burst", Bytes: 2, StatusCode: 2}}}}, []string{"<strong>-</strong>", "<strong>0.0% loss</strong>"}},
		{"assets.html", map[string]any{"Assets": []assetPathView{{Sample: &Sample{ProbeType: "asset", details: &probeDetails{BodyRead: true}}}}}, []string{"<dt>TTFB</dt><dd>-</dd>", "<dt>Size</dt><dd>0 B</dd>"}},
		{"modem.html", map[string]any{"Configured": true, "Sample": &ModemSample{LTEPCI: "315", EARFCN: "1850"}}, []string{"<strong>315 / -</strong>", "<strong>1850 / -</strong>"}},
	} {
		t.Run(tc.template, func(t *testing.T) {
			w := httptest.NewRecorder()
			a.render(w, tc.template, tc.data)
			body := w.Body.String()
			if strings.Contains(body, "\u2014") {
				t.Error("rendered an em dash")
			}
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("missing %q in rendered template", want)
				}
			}
		})
	}
}

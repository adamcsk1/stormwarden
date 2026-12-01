package app

import (
	"database/sql"
	"net/http/httptest"
	"strings"
	"testing"
)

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
		{"metrics.html", map[string]any{"Samples": []Sample{{}}}, []string{`<td data-label="Speed">-</td>`}},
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

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFocusedPages(t *testing.T) {
	a := newTestApp(t)
	cookie := login(t, a)
	for _, tc := range []struct{ path, want, absent string }{
		{"/", "/ui/summary", "/ui/settings"},
		{"/diagnostics", "/ui/metrics", "/ui/exports"},
		{"/history", "/ui/exports", "/ui/settings"},
		{"/settings", "/ui/settings", "/ui/summary"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			w := httptest.NewRecorder()
			a.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("page not protected: %d", w.Code)
			}
			r.AddCookie(cookie)
			w = httptest.NewRecorder()
			a.Handler().ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(body, tc.want) || strings.Contains(body, tc.absent) || strings.Count(body, `aria-current="page"`) != 1 {
				t.Fatalf("wrong page composition: %d %s", w.Code, body)
			}
		})
	}
	r := httptest.NewRequest(http.MethodGet, "/unknown-page", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown page should not render overview: %d", w.Code)
	}
}

func TestActiveProblemsAndReportList(t *testing.T) {
	a := newTestApp(t)
	for _, severity := range []string{"warning", "critical"} {
		if _, err := a.db.Exec(`INSERT INTO incidents(started_at, severity, category, summary, evidence) VALUES (?, ?, ?, ?, '')`, dbTime(time.Now()), severity, severity, severity+" active problem"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.db.Exec(`INSERT INTO incidents(started_at, ended_at, severity, category, summary, evidence) VALUES (?, ?, 'error', 'test', 'recovered problem', '')`, dbTime(time.Now()), dbTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	cookie := login(t, a)
	for _, path := range []string{"/ui/incidents?active=1&page=5", "/ui/exports?list=1"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		body := w.Body.String()
		if w.Code != http.StatusOK {
			t.Fatal(body)
		}
		if strings.Contains(path, "incidents") {
			if strings.Contains(body, "recovered problem") || strings.Contains(body, `class="pagination"`) || strings.Index(body, "critical active problem") > strings.Index(body, "warning active problem") {
				t.Fatalf("active problems not filtered/ordered: %s", body)
			}
		} else if strings.Contains(body, "Report period") || strings.Contains(body, "type=\"date\"") {
			t.Fatal("report list refresh includes form")
		}
	}
	if err := insertSample(context.Background(), a.db, Sample{CreatedAt: time.Now().Add(-time.Hour), ProbeType: "aggregate", Target: "internet", Success: true, Severity: Info}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.summaryFragment(w, httptest.NewRequest(http.MethodGet, "/ui/summary", nil))
	if !strings.Contains(w.Body.String(), `data-stale-after="45"`) || !strings.Contains(w.Body.String(), "data-sampled-at") {
		t.Fatal("sample freshness metadata missing")
	}
}

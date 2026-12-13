package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestBrandedEmailBrowser(t *testing.T) {
	if os.Getenv("CHROME_BIN") == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a := newTestApp(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /email-preview/{kind}", func(w http.ResponseWriter, r *http.Request) {
		body := "Stormwarden on test-host\nSent: 2026-12-01 10:00:00 UTC\n\nProblem time was 2026-12-01 09:45:00 UTC.\n\nISSUES:\n- internet_outage: Independent DNS and TCP checks failed.\n- local_dns: Pi-hole did not respond.\nLong diagnostic identifier: " + strings.Repeat("1234567890", 24)
		var digest *mailDigest
		switch r.PathValue("kind") {
		case "Weekly summary":
			digest = &mailDigest{
				Period: "7 Dec 2026 – 13 Dec 2026", Status: "Attention needed at period end",
				Metrics: []digestMetric{{"🔎", "12", "New incidents"}, {"⏱", "6d 23h", "Longest incident"}, {"📌", "2", "Still open"}},
				Details: []digestDetail{{"🌐", "Internet connectivity", "External connectivity checks detected a disruption."}},
			}
			body = digest.text()
		case "Teltonika connection recovery":
			body = "Stormwarden on test-host\nSent: 2026-12-01 10:00:00 UTC\n\nOriginal attempt: 2026-12-01 09:45:00 UTC\nReason: 5g_fallback\nRequest: accepted\nObserved outcome: recovered"
		case "SMTP test":
			body = "Stormwarden on test-host\nSent: 2026-12-01 10:00:00 UTC\n\nSMTP test message. No network incident was triggered."
		}
		html, err := renderMailHTML("[stormwarden] "+r.PathValue("kind"), body, digest)
		if err != nil {
			http.Error(w, "render failed", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, strings.ReplaceAll(string(html), "cid:stormwarden-logo", "/static/icon-192.png"))
	})
	mux.HandleFunc("GET /email-preview", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><body><p id="browser-result">RUNNING</p><script>
(async () => {
  try {
    for (const kind of ['Network alert', 'Teltonika connection recovery', 'SMTP test', 'Weekly summary']) {
      for (const width of [360, 960]) {
        const frame = document.createElement('iframe');
        frame.width = width;
        frame.height = 900;
        const loaded = new Promise(resolve => frame.onload = resolve);
        frame.src = '/email-preview/' + encodeURIComponent(kind);
        document.body.append(frame);
        await loaded;
        const doc = frame.contentDocument;
        if (doc.documentElement.scrollWidth > frame.contentWindow.innerWidth + 1) throw new Error('Email overflows at width ' + width);
        if (!doc.querySelector('img').naturalWidth || !doc.querySelector('h1').textContent.includes(kind)) throw new Error('Missing email branding');
        const borderedCells = [...doc.querySelectorAll('td')].filter(cell => parseFloat(getComputedStyle(cell).borderLeftWidth) > 0);
        if (borderedCells.length) throw new Error('Email still has nested bordered cards');
        const logo = doc.querySelector('img');
        if (logo.width !== 26 || logo.closest('td').nextElementSibling.textContent.trim() !== 'Stormwarden') throw new Error('Missing compact wordmark');
        if (Math.abs(logo.getBoundingClientRect().left - doc.querySelector('h1').getBoundingClientRect().left) > 1) throw new Error('Wordmark and subject are not aligned');
        if (kind === 'Network alert' && !doc.body.textContent.includes('2026-12-01 09:45:00 UTC')) throw new Error('Original problem time missing');
        if (kind === 'Weekly summary') {
          for (const label of ['New incidents', 'Longest incident', 'Still open']) {
            const cell = [...doc.querySelectorAll('td')].find(td => td.lastElementChild?.textContent === label);
            if (!cell || cell.scrollWidth > cell.clientWidth + 1) throw new Error('Missing or overflowing digest card: ' + label);
          }
        }
        frame.remove();
      }
    }
    document.querySelector('#browser-result').textContent = 'PASS';
  } catch (error) { document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message; }
})();
</script></body></html>`)
	})
	mux.Handle("/", a.Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	runChromeTest(t, srv.URL+"/email-preview")
}

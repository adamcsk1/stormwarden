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
		html, err := renderMailHTML("[stormwarden] "+r.PathValue("kind"), "Stormwarden on test-host\n2026-11-30 10:00:00 UTC\n\nReason: 5g_fallback\nRequest: accepted\nObserved outcome: recovered\n\nOriginal notification details remain available in plain text.")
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
    for (const kind of ['Network alert', 'Teltonika connection recovery', 'SMTP test']) {
      for (const width of [390, 960]) {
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

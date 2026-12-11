package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestBrandAlignmentBrowser(t *testing.T) {
	if os.Getenv("CHROME_BIN") == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a := newTestApp(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /brand-test/{page}", func(w http.ResponseWriter, r *http.Request) {
		template := r.PathValue("page") + ".html"
		if template != "login.html" && template != "dashboard.html" {
			http.NotFound(w, r)
			return
		}
		result := httptest.NewRecorder()
		a.render(result, template, map[string]any{"CSRF": "test-csrf"})
		w.Header().Set("Content-Type", "text/html")
		// Test the real page layout without starting dashboard polling.
		_, _ = io.WriteString(w, strings.ReplaceAll(result.Body.String(), `<script src="/static/htmx.min.js" defer></script>`, ""))
	})
	mux.HandleFunc("GET /brand-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><body><p id="browser-result">RUNNING</p><script>
(async () => {
  try {
    for (const page of ['login', 'dashboard']) {
      for (const width of [360, 1280]) {
        const frame = document.createElement('iframe');
        frame.width = width;
        frame.height = 300;
        const loaded = new Promise(resolve => frame.onload = resolve);
        frame.src = '/brand-test/' + page;
        document.body.append(frame);
        await loaded;
        const doc = frame.contentDocument;
        const brand = doc.querySelector('.wordmark');
        const icon = brand.querySelector('img').getBoundingClientRect();
        const title = brand.querySelector('span').getBoundingClientRect();
        if (Math.abs(icon.top + icon.height / 2 - title.top - title.height / 2) > 1) {
          throw new Error(page + ' logo is not centered on its title at width ' + width);
        }
        if (icon.right > title.left) {
          throw new Error(page + ' brand rows overlap at width ' + width);
        }
        if (page === 'login' && (doc.querySelector('h1').textContent !== 'Sign in' ||
            doc.documentElement.scrollWidth > doc.documentElement.clientWidth ||
            doc.querySelector('button.primary').getBoundingClientRect().height < 44)) {
          throw new Error('Sign-in layout failed at width ' + width);
        }
        frame.remove();
      }
    }
    document.querySelector('#browser-result').textContent = 'PASS';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message;
  }
})();
</script></body></html>`)
	})
	mux.Handle("/", a.Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	runChromeTest(t, srv.URL+"/brand-test")
}

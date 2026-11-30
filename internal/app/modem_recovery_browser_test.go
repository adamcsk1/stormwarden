package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Set CHROME_BIN to run the bundled HTMX against a real, isolated headless browser.
func TestRecoverySettingsBrowser(t *testing.T) {
	chrome := os.Getenv("CHROME_BIN")
	if chrome == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a, router := recoveryTestApp(t)
	ctx := context.Background()
	if err := setSetting(ctx, a.db, recoverySettingsKey, `{"enabled":false,"cooldown_minutes":240}`); err != nil {
		t.Fatal(err)
	}
	signal := -80.0
	if err := insertModemSample(ctx, a.db, ModemSample{CreatedAt: time.Now(), RSRP: &signal}); err != nil {
		t.Fatal(err)
	}
	router.status.Store(`{"success":false}`)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /browser-test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><head><link rel="stylesheet" href="/static/app.css"></head><body><div id="root"></div><p id="browser-result">RUNNING</p><script src="/static/htmx.min.js"></script><script src="/browser-test.js"></script></body></html>`)
	})
	mux.HandleFunc("GET /browser-test.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, recoveryBrowserScript)
	})
	mux.HandleFunc("POST /browser-test/router-ok", func(w http.ResponseWriter, r *http.Request) {
		router.status.Store(recoveryLTE)
		if _, err := a.db.Exec(`CREATE TRIGGER reject_browser_save BEFORE UPDATE ON settings WHEN OLD.key='modem_recovery' BEGIN SELECT RAISE(ABORT,'test'); END`); err != nil {
			http.Error(w, "test setup failed", 500)
		}
	})
	mux.HandleFunc("POST /browser-test/storage-ok", func(w http.ResponseWriter, r *http.Request) {
		if _, err := a.db.Exec(`DROP TRIGGER reject_browser_save`); err != nil {
			http.Error(w, "test cleanup failed", 500)
		}
	})
	mux.Handle("/", a.Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	browserCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(browserCtx, chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions", "--user-data-dir="+filepath.Join(t.TempDir(), "chrome"), "--virtual-time-budget=15000", "--dump-dom", srv.URL+"/browser-test")
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), `id="browser-result">PASS</p>`) {
		text := string(output)
		if len(text) > 3000 {
			text = text[len(text)-3000:]
		}
		t.Fatalf("browser regression failed: %v\n%s", err, text)
	}
	settings, err := loadRecoverySettings(ctx, a.db)
	if err != nil || !settings.Enabled || settings.CooldownMinutes != 60 {
		t.Fatalf("browser save did not persist: %+v %v", settings, err)
	}
}

const recoveryBrowserScript = `
(async () => {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const send = async path => { const response = await fetch(path, {method: 'POST'}); assert(response.ok, 'Fixture setup failed'); };
  const submit = (selector = '#modem-recovery form', target = '#modem-recovery') => new Promise(resolve => {
    const listener = event => {
      if (!event.detail.target.matches(target)) return;
      document.removeEventListener('htmx:afterSettle', listener);
      resolve();
    };
    document.addEventListener('htmx:afterSettle', listener);
    document.querySelector(selector).requestSubmit();
  });
  const checkFailure = expected => {
    const card = document.querySelector('#modem-recovery');
    assert(card.querySelector('[role="alert"]').textContent.includes(expected), 'Save error is not visible');
    assert(card.querySelector('[name="enabled"]').checked, 'Draft checkbox was lost');
    assert(card.querySelector('[name="cooldown_minutes"]').value === '60', 'Draft cooldown was lost');
    assert(card.textContent.includes('Saved state: Disabled'), 'Draft was presented as saved');
    assert(!card.textContent.includes('Recovery settings saved.'), 'Failure claimed success');
  };
  try {
    const login = await fetch('/login', {method: 'POST', body: new URLSearchParams({password: 'correct-password'})});
    assert(login.ok, 'Login failed');
    const root = document.querySelector('#root');
    root.innerHTML = await (await fetch('/ui/settings')).text();
    htmx.process(root);
    for (const width of [320, 960]) {
      root.style.width = width + 'px';
      const checkbox = root.querySelector('#modem-recovery [name="enabled"]');
      const label = checkbox.closest('label');
      const text = document.createRange();
      const node = label.lastChild;
      const start = node.textContent.search(/\S/);
      text.setStart(node, start);
      text.setEnd(node, start + 1);
      const box = checkbox.getBoundingClientRect();
      const firstLetter = text.getBoundingClientRect();
      assert(Math.abs(box.left - label.getBoundingClientRect().left) < 1, 'Checkbox is not left-aligned at width ' + width);
      assert(firstLetter.left > box.right && box.top < firstLetter.bottom && box.bottom > firstLetter.top, 'Checkbox is not beside its label at width ' + width);
      const reference = getComputedStyle(root.querySelector('#modem-recovery section'));
      for (const id of ['network-info', 'probe-settings', 'network-changes', 'maintenance-actions']) {
        const card = root.querySelector('#' + id);
        assert(card, 'Missing settings card: ' + id);
        const style = getComputedStyle(card);
        assert(style.backgroundColor === reference.backgroundColor && style.borderTopWidth === reference.borderTopWidth && style.borderRadius === reference.borderRadius, 'Settings card styling differs: ' + id);
        assert(card.scrollWidth <= card.clientWidth + 1, 'Settings card overflows at width ' + width + ': ' + id);
      }
      const textarea = getComputedStyle(root.querySelector('[name="asset_targets"]'));
      const input = getComputedStyle(root.querySelector('[name="note"]'));
      assert(textarea.backgroundColor === input.backgroundColor && textarea.borderRadius === input.borderRadius && textarea.padding === input.padding && textarea.fontFamily === input.fontFamily, 'Textarea styling differs from other inputs');
    }
    root.style.width = '';
    assert(root.querySelector('#maintenance-actions [hx-post="/ui/clear-data"]').hasAttribute('hx-confirm'), 'Clear-data confirmation was lost');
    assert(root.querySelectorAll('#maintenance-actions [hx-post="/ui/force-probes"][hx-confirm]').length === 3, 'Force-probe confirmations were lost');
    await submit('#probe-settings form', '.settings-content');
    assert(root.textContent.includes('Settings updated.'), 'Probe settings did not save');
    const note = 'Test note \u2014 unchanged';
    root.querySelector('[name="note"]').value = note;
    await submit('#network-changes form', '.settings-content');
    assert(root.querySelector('#network-changes .evidence').textContent.includes(note), 'Network note was lost or changed');
    assert(root.querySelectorAll('.settings-card').length === 4, 'Card wrappers were lost after saving');
    document.querySelector('#modem-recovery [name="enabled"]').checked = true;
    document.querySelector('#modem-recovery [name="cooldown_minutes"]').value = '60';
    await submit();
    checkFailure('Could not verify');
    await send('/browser-test/router-ok');
    await submit();
    checkFailure('Could not save');
    await send('/browser-test/storage-ok');
    await submit();
    assert(document.querySelector('#modem-recovery').textContent.includes('Recovery settings saved.'), 'Success was not shown');
    assert(document.querySelector('#modem-recovery').textContent.includes('Saved state: Enabled'), 'Saved state did not change');
    document.querySelector('#browser-result').textContent = 'PASS';
  } catch (error) {
    document.querySelector('#browser-result').textContent = 'FAIL: ' + error.message;
  }
})();`

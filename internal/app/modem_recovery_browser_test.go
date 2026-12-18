package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// Set CHROME_BIN to exercise settings forms in an isolated browser.
func TestRecoverySettingsBrowser(t *testing.T) {
	chrome := os.Getenv("CHROME_BIN")
	if chrome == "" {
		t.Skip("CHROME_BIN is not set")
	}
	a, router := recoveryTestApp(t)
	installTestDevice(t, a, a.device.(*teltonikaClient).baseURL)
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
		_, _ = io.WriteString(w, `<!doctype html><html><head><link rel="stylesheet" href="/static/app.css"></head><body><div id="root"></div><p id="browser-result">RUNNING</p><script type="module" src="/browser-test.js"></script></body></html>`)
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
	runChromeTest(t, srv.URL+"/browser-test")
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
      document.removeEventListener('panel-complete', listener);
      resolve();
    };
    document.addEventListener('panel-complete', listener);
    const form = document.querySelector(selector);
    const button = form.querySelector('button[type=submit]');
    button.focus();
    form.requestSubmit(button);
  });
  const checkFailure = expected => {
    const card = document.querySelector('#modem-recovery');
    assert(card.querySelector('[data-save-error]').textContent.includes(expected), 'Save error is not visible');
    assert(document.activeElement === card.querySelector('button') && status.textContent.includes(expected), 'Save failure lost focus or feedback');
    assert(card.querySelector('[name="enabled"]').checked, 'Draft checkbox was lost');
    assert(card.querySelector('[name="cooldown_minutes"]').value === '60', 'Draft cooldown was lost');
    assert(card.textContent.includes('Saved state: Disabled'), 'Draft was presented as saved');
    assert(!card.textContent.includes('Recovery settings saved.'), 'Failure claimed success');
  };
  const status = document.createElement('div');
  status.id = 'action-status';
  status.setAttribute('role', 'status');
  document.body.prepend(status);
  try {
    const login = await fetch('/login', {method: 'POST', body: new URLSearchParams({password: 'correct-password'})});
    assert(login.ok, 'Login failed');
    const root = document.querySelector('#root');
    root.innerHTML = await (await fetch('/ui/settings')).text();
    const {mountPanels} = await import('/static/panels.js');
    mountPanels(root);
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
      for (const id of ['network-info', 'mqtt-connection', 'probe-settings', 'diagnostic-settings', 'network-changes', 'maintenance-actions', 'sim-failover']) {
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
    assert(root.querySelector('#maintenance-actions [action="/ui/clear-data"]').hasAttribute('data-confirm'), 'Clear-data confirmation was lost');
    assert(root.querySelectorAll('#maintenance-actions [action="/ui/force-probes"][data-confirm]').length === 3, 'Force-probe confirmations were lost');
    const recoveryDraft = root.querySelector('#modem-recovery [name="enabled"]');
    recoveryDraft.checked = true;
    root.querySelector('#modem-recovery [name="cooldown_minutes"]').value = '60';
    const noteDraft = root.querySelector('[name="note"]');
    noteDraft.value = 'unsaved note';
    const realFetch = window.fetch.bind(window);
    let releaseSave;
    const delayed = new Promise(resolve => { releaseSave = resolve; });
    window.fetch = async (...args) => {
      const response = await realFetch(...args);
      await delayed;
      return response;
    };
    const saving = submit('#probe-settings form', '#probe-settings');
    assert(root.querySelector('#probe-settings [name="profile"]').disabled, 'Submitted fields remain editable during save');
    assert(!noteDraft.disabled && !recoveryDraft.disabled, 'Independent cards locked by save');
    noteDraft.focus();
    releaseSave();
    window.fetch = realFetch;
    await saving;
    assert(document.activeElement === noteDraft, 'Delayed response stole focus from another card');
    assert(root.textContent.includes('Settings updated.'), 'Probe settings did not save');
    const forceButtons = [...root.querySelectorAll('.force-actions button')];
    window.confirm = () => true;
    let finishForce;
    let forceRequests = 0;
    window.fetch = () => {
      forceRequests++;
      return new Promise(resolve => { finishForce = () => resolve(new Response('Probe queued')); });
    };
    const force = submit('.force-actions form', '#force-status');
    assert(forceButtons.every(button => button.disabled), 'Competing probe actions still enabled');
    forceButtons[1].click();
    assert(forceRequests === 1 && !noteDraft.disabled, 'Probe action duplicated or unrelated card locked');
    finishForce();
    await force;
    window.fetch = realFetch;
    assert(forceButtons.every(button => !button.disabled), 'Probe actions stayed locked');
    assert(root.querySelector('[name="note"]') === noteDraft && noteDraft.value === 'unsaved note', 'Saving probes erased another form draft');
    assert(root.querySelector('#modem-recovery [name="enabled"]') === recoveryDraft && recoveryDraft.checked, 'Saving probes erased recovery draft');
    const profileDraft = root.querySelector('[name="profile"]');
    profileDraft.value = 'detailed';
    const note = 'Test note \u2014 unchanged';
    noteDraft.value = '';
    noteDraft.form.querySelector('button').click();
    assert(document.activeElement === noteDraft && noteDraft.ariaInvalid === 'true' && document.getElementById(noteDraft.getAttribute('aria-describedby'))?.textContent, 'Required note was not identified');
    root.querySelector('[name="note"]').value = note;
    await submit('#network-changes form', '#network-changes');
    assert(root.querySelector('#network-changes .evidence').textContent.includes(note), 'Network note was lost or changed');
    assert(document.activeElement === root.querySelector('#network-changes button') && status.textContent.includes('Network note saved'), 'Annotation lost focus or confirmation');
    assert(root.querySelector('[name="profile"]') === profileDraft && profileDraft.value === 'detailed', 'Saving note erased probe draft');
    assert(root.querySelector('#modem-recovery [name="enabled"]') === recoveryDraft && recoveryDraft.checked, 'Saving note erased recovery draft');
    const diagnostics = root.querySelector('#diagnostic-settings');
    const advanced = diagnostics.querySelector('form details');
    assert(!advanced.open && advanced.querySelectorAll('input[type=number]').length === 2, 'Expected two collapsed advanced controls');
    assert(diagnostics.querySelectorAll('fieldset input, fieldset select').length === 8, 'Missing standard settings');
    const publish = root.querySelector('#mqtt-settings [name=mqtt_diagnostics_enabled]');
    assert(!publish.closest('[data-poll]'), 'MQTT connection polling can erase a draft');
    publish.click();
    diagnostics.querySelector('[name=public_dns_tcp_enabled]').click();
    diagnostics.querySelector('[name=tcp_info_mode]').value = 'off';
    advanced.querySelector('summary').click();
    const pre = advanced.querySelector('[name=diag_pre_window]');
    pre.value = '301';
    assert(!pre.checkValidity(), 'Advanced window limit missing');
    advanced.open = false;
    diagnostics.querySelector('button').click();
    assert(advanced.open && document.activeElement === pre && pre.ariaInvalid === 'true', 'Invalid collapsed input stayed hidden');
    assert(pre.getAttribute('aria-describedby').includes('window-help') && document.getElementById(pre.getAttribute('aria-describedby').split(' ')[0]).textContent.includes('300'), 'Missing field error or original help');
    pre.value = '120';
    await submit('#diagnostic-settings form', '#diagnostic-settings');
    assert(status.textContent.includes('Network diagnostics saved') && root.querySelector('[name=diag_pre_window]').value === '120' && document.activeElement === root.querySelector('#diagnostic-settings button'), 'Diagnostic settings did not save with focus and feedback');
    assert(publish.isConnected && publish.checked, 'Diagnostic save lost MQTT draft');
    await submit('#mqtt-settings form', '#mqtt-settings');
    assert(status.textContent.includes('MQTT preferences saved') && root.querySelector('[name=mqtt_diagnostics_enabled]').checked && document.activeElement === root.querySelector('#mqtt-settings button'), 'MQTT preferences did not save with focus and feedback');
    assert(profileDraft.isConnected && profileDraft.value === 'detailed' && recoveryDraft.isConnected && recoveryDraft.checked, 'Independent drafts were lost');
    const saved = new DOMParser().parseFromString(await (await fetch('/ui/settings')).text(), 'text/html');
    assert(saved.querySelector('[name=public_dns_tcp_enabled]').checked && saved.querySelector('[name=tcp_info_mode]').value === 'off' && saved.querySelector('[name=mqtt_diagnostics_enabled]').checked, 'Saved forms overwrote one another');
    const pair = root.querySelector('[name=http_pair_enabled]');
    pair.click();
    assert(!root.querySelector('#diagnostic-settings .alert.success') && root.querySelector('#mqtt-settings .alert.success'), 'Editing diagnostics did not clear only its own confirmation');
    window.fetch = async () => new Response('Invalid probe URL', {status: 400});
    await submit('#diagnostic-settings form', '#diagnostic-settings');
    assert(pair.isConnected && pair.checked && root.querySelector('#diagnostic-settings .live-feedback').textContent.includes('Invalid probe URL'), 'Rejected diagnostic save lost the draft or error');
    window.fetch = async () => new Response(null, {status: 500});
    await submit('#mqtt-settings form', '#mqtt-settings');
    window.fetch = realFetch;
    assert(!root.querySelector('#mqtt-settings .alert.success') && root.querySelector('#mqtt-settings [name=mqtt_diagnostics_enabled]').checked, 'Failed MQTT resubmission still claimed success or lost its value');
    assert(root.querySelectorAll('.settings-card').length === 7, 'Card wrappers were lost after saving');
    const failover = root.querySelector('#sim-failover form');
    failover.elements.cooldown.value = '0';
    failover.elements.switch_back.checked = false;
    failover.querySelector('button').click();
    assert(document.activeElement === failover.elements.cooldown && failover.elements.cooldown.getClientRects().length && failover.elements.cooldown.ariaInvalid === 'true', 'Invalid retry cooldown was hidden');
    failover.elements.cooldown.value = '42';
    failover.elements.secondary.value = failover.elements.main.value;
    await submit('#sim-failover form', '#sim-save-status');
    assert(document.activeElement === failover.elements.secondary && failover.elements.secondary.ariaInvalid === 'true', 'Duplicate SIM selection lost its correction point');
    assert(!root.querySelector('#sim-failover [role=alert]') && failover.querySelector('.alert.error')?.textContent.includes('different'), 'SIM field error missing or announced twice');
    failover.elements.secondary.value = failover.elements.main.value === '1' ? '2' : '1';
    await submit('#sim-failover form', '#sim-failover');
    assert(status.textContent.includes('Failover settings saved') && root.querySelector('[name=cooldown]').value === '42', 'Cooldown not saved with retries off');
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

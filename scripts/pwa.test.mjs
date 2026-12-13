import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';

const workerURL = new URL('../internal/app/web/static/sw.js', import.meta.url);
const source = readFileSync(workerURL, 'utf8');

function worker({status = 200, base = '/'} = {}) {
  const handlers = {};
  const writes = [], deleted = [], network = [];
  const entries = new Map([[base + 'offline.html', new Response('offline')], [base + 'static/app.css', new Response('style')], [base + 'static/dashboard.js?v=test', new Response('script')]]);
  const cache = {addAll: async urls => writes.push(...urls), match: async key => {
    const url = new URL(key.url ?? key, 'https://example.test' + base);
    return entries.get(url.pathname + url.search);
  }};
  let fail = false, claimed = false, skipped = false;
  vm.runInNewContext(source.replaceAll('__CACHE_VERSION__', 'test').replaceAll('__PRECACHE_ASSETS__', JSON.stringify([...entries.keys()])), {
    URL,
    self: {registration: {scope: 'https://example.test' + base}, location: {origin: 'https://example.test'}, addEventListener: (name, handler) => handlers[name] = handler,
      clients: {claim: async () => { claimed = true; }}, skipWaiting: async () => { skipped = true; }},
    caches: {open: async () => cache, keys: async () => ['stormwarden-public-' + base + '|old', 'stormwarden-public-' + base + '|test', 'stormwarden-public-' + base + '-other/|test', 'stormwarden-public-/other/|old', 'another-app'], delete: async name => deleted.push(name)},
    fetch: async request => { network.push(request.url); if (fail) throw new Error('offline'); return new Response('network', {status}); }
  }, {filename: workerURL.href});
  return {handlers, writes, deleted, network, fail: () => { fail = true; }, claimed: () => claimed, skipped: () => skipped};
}

test('installation caches only allowlisted public files; activation preserves other applications', async () => {
  const w = worker();
  let pending;
  w.handlers.install({waitUntil: promise => pending = promise});
  await pending;
  assert.deepEqual(w.writes, ['/offline.html', '/static/app.css', '/static/dashboard.js?v=test']);
  w.handlers.activate({waitUntil: promise => pending = promise});
  await pending;
  assert.deepEqual(w.deleted, ['stormwarden-public-/|old']);
  assert.equal(w.claimed(), true);
  assert.equal(w.skipped(), false);
  w.handlers.message({data: {type: 'ACTIVATE_UPDATE'}, waitUntil: promise => pending = promise});
  await pending;
  assert.equal(w.skipped(), true);
});

test('private data, downloads, external requests and actions bypass worker caching', () => {
  const w = worker();
  for (const [path, method] of [['/ui/settings', 'GET'], ['/exports/1/download', 'GET'], ['/login', 'POST'], ['/ui/modem-recovery', 'POST'], ['/static/app.css?private=1', 'GET'], ['https://other.test/static/app.css', 'GET']]) {
    w.handlers.fetch({request: {url: new URL(path, 'https://example.test').href, method, mode: 'cors'}, respondWith: () => assert.fail('private request intercepted')});
  }
  assert.deepEqual(w.writes, []);
});

test('navigations use network; offline fallback never contains cached telemetry', async () => {
  const w = worker();
  let response;
  const event = {request: {url: 'https://example.test/', method: 'GET', mode: 'navigate'}, respondWith: promise => response = promise};
  w.handlers.fetch(event);
  assert.equal(await (await response).text(), 'network');
  w.fail();
  w.handlers.fetch(event);
  assert.equal(await (await response).text(), 'offline');
  assert.deepEqual(w.writes, []);
});

test('navigation server errors use unavailable page while client errors pass through', async () => {
  for (const status of [400, 401, 403, 404, 429, 500, 502, 503, 504]) {
    const w = worker({status});
    let response;
    w.handlers.fetch({request: {url: 'https://example.test/', method: 'GET', mode: 'navigate'}, respondWith: promise => response = promise});
    const result = await response;
    assert.equal(await result.text(), status >= 500 ? 'offline' : 'network', `status ${status}`);
    assert.equal(result.status, status >= 500 ? 200 : status);
    assert.deepEqual(w.writes, []);
  }
});

test('static files work offline without adding runtime responses to cache', async () => {
  const w = worker();
  w.fail();
  for (const [asset, body] of [['app.css', 'style'], ['dashboard.js?v=test', 'script']]) {
    let response;
    w.handlers.fetch({request: new Request('https://example.test/static/' + asset), respondWith: promise => response = promise});
    assert.equal(await (await response).text(), body);
  }
  assert.deepEqual(w.network, []);
  assert.deepEqual(w.writes, []);
});

const clientURL = new URL('../internal/app/web/static/pwa.js', import.meta.url);
const clientSource = readFileSync(clientURL, 'utf8');
function client({online = true, secure = true, base = '/', settings = false} = {}) {
  const events = {}, documentEvents = {}, workerEvents = {};
  const element = () => ({hidden: true, textContent: '', handlers: {}, addEventListener(name, handler) { this.handlers[name] = handler; }});
  const connection = element(), message = element(), update = element(), button = element();
  const tools = element();
  const elements = {'connection-status': connection, 'connection-message': message};
  if (settings) Object.assign(elements, {'pwa-update': update, 'pwa-update-button': button});
  const messages = [];
  const registrations = [];
  let reloads = 0;
  const registration = {waiting: {postMessage: message => messages.push(message)}, addEventListener() {}};
  vm.runInNewContext(clientSource, {
    window: {isSecureContext: secure, addEventListener: (name, handler) => events[name] = handler},
    document: {currentScript: {dataset: {baseHref: base}}, querySelector: () => tools, getElementById: id => elements[id], querySelectorAll: () => [], addEventListener: (name, handler) => documentEvents[name] = handler},
    navigator: {onLine: online, serviceWorker: {controller: {}, addEventListener: (name, handler) => workerEvents[name] = handler, register: async (url, options) => { registrations.push({url, scope: options.scope}); return registration; }}},
    location: {reload: () => reloads++}, Array
  }, {filename: clientURL.href});
  return {events, documentEvents, workerEvents, connection, message, update, button, tools, messages, registrations, reloads: () => reloads};
}

test('connection failures mark existing data as stale; restored connectivity still requires refresh', () => {
  const c = client({secure: false});
  assert.equal(c.tools.hidden, true);
  c.documentEvents['panel-error']({detail: {status: 0}});
  assert.equal(c.tools.hidden, false);
  assert.equal(c.connection.hidden, false);
  assert.match(c.message.textContent, /outdated/);
  c.events.online();
  assert.equal(c.connection.hidden, false);
  assert.match(c.message.textContent, /Reload/);
  c.events.pageshow({persisted: true});
  assert.equal(c.reloads(), 1);
});

test('canceled panel failures do not show outages; current failures and offline events still do', () => {
  for (const status of [0, 503]) {
    const c = client({secure: false});
    c.documentEvents['panel-error']({defaultPrevented: true, detail: {status}});
    assert.equal(c.connection.hidden, true);
    assert.equal(c.tools.hidden, true);
    c.documentEvents['panel-error']({defaultPrevented: false, detail: {status}});
    assert.equal(c.connection.hidden, false);
  }
  const c = client({secure: false});
  c.events.offline({defaultPrevented: false});
  assert.equal(c.connection.hidden, false);
});

test('prefixed installation preserves nested installation caches and keeps offline navigation inside its mount', async () => {
  for (const base of ['/', '/stormwarden/', '/apps/stormwarden/', '/stormwarden/-other/']) {
    const c = client({base});
    assert.deepEqual(c.registrations, [{url: base + 'sw.js', scope: base}]);
    const w = worker({base});
    let pending;
    w.handlers.install({waitUntil: promise => pending = promise});
    await pending;
    assert.deepEqual(w.writes, [base + 'offline.html', base + 'static/app.css', base + 'static/dashboard.js?v=test']);
    w.handlers.activate({waitUntil: promise => pending = promise});
    await pending;
    assert.deepEqual(w.deleted, ['stormwarden-public-' + base + '|old']);
    w.fail();
    w.handlers.fetch({request: {url: 'https://example.test' + base + 'ui/settings', method: 'GET', mode: 'navigate'}, respondWith: promise => pending = promise});
    assert.equal(await (await pending).text(), 'offline');
    if (base !== '/') {
      w.handlers.fetch({request: {url: 'https://example.test/other/', method: 'GET', mode: 'navigate'}, respondWith: () => assert.fail('navigation outside scope intercepted')});
    }
  }
});

test('panel server errors warn about stale data without treating client errors as outages', () => {
  for (const status of [400, 401, 403, 404, 429, 500, 502, 503, 504]) {
    const c = client({secure: false});
    c.documentEvents['panel-error']({detail: {status}});
    assert.equal(c.connection.hidden, status < 500, `status ${status}`);
    assert.equal(c.tools.hidden, status < 500, `status ${status}`);
    if (status >= 500) assert.match(c.message.textContent, /outdated/);
    assert.equal(c.reloads(), 0);
  }
});

test('browser installation stays native and update activation requires explicit consent', async () => {
  const overview = client();
  const c = client({settings: true});
  assert.equal(c.events.beforeinstallprompt, undefined);
  assert.equal(c.events.appinstalled, undefined);
  await Promise.resolve();
  overview.workerEvents.controllerchange();
  assert.equal(overview.tools.hidden, true);
  assert.equal(overview.reloads(), 0);
  assert.equal(c.tools.hidden, true);
  assert.equal(c.update.hidden, false);
  assert.equal(c.reloads(), 0);
  assert.equal(c.messages.length, 0);
  c.documentEvents.click({target: {closest: () => c.button}});
  assert.equal(c.messages[0].type, 'ACTIVATE_UPDATE');
  c.workerEvents.controllerchange();
  assert.equal(c.reloads(), 1);
});

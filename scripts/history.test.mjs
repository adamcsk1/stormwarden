import assert from 'node:assert/strict';
import {before, test} from 'node:test';
import {once} from 'node:events';
import {installDOM} from './test-dom.mjs';

// Both modules register listeners on the document once, as in the dashboard.
before(async t => {
  installDOM(t, '');
  Object.defineProperty(document, 'hidden', {value: false});
  await import('../internal/app/web/static/history.js');
});

test('refresh announces a queued comparison only after its result arrives', async t => {
  document.body.innerHTML = `<button id="refresh-view">Refresh</button><p id="action-status"></p>
    <div id="compare-panel" data-live data-events="refresh-view" data-source="/ui/compare?range=week">Previous</div>
    <div id="history-charts" data-initial data-load data-source="/ui/history-charts"></div>`;
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const chart = Promise.withResolvers();
  const compare = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', url => url.endsWith('/ui/history-charts') ? chart.promise : compare.promise);
  const read = loadPanel(document.querySelector('#history-charts'));
  document.dispatchEvent(new Event('visibilitychange'));
  document.querySelector('#refresh-view').click();
  chart.resolve(new Response('Chart'));
  await read;
  await new Promise(resolve => setImmediate(resolve));
  const status = document.querySelector('#action-status');
  assert.equal(status.textContent, '');
  compare.resolve(new Response('Updated week'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(document.querySelector('#compare-panel').textContent, 'Updated week');
  assert.equal(status.textContent, 'View refreshed.');
});

test('returning to the tab during a chart read queues one refresh of the selected comparison', async t => {
  document.body.innerHTML = `<div id="compare-panel" data-live data-events="refresh-view" data-source="/ui/compare?range=week">Previous</div>
    <div id="history-charts"><button data-source="/ui/history-charts?range=week" data-region="#history-charts">Week</button></div>`;
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const response = Promise.withResolvers();
  const fetch = t.mock.method(globalThis, 'fetch', url =>
    url.endsWith('/ui/compare?range=week') ? Promise.resolve(new Response('Updated')) : response.promise);
  const comparison = document.querySelector('#compare-panel');
  const read = loadPanel(document.querySelector('button'));
  assert.equal(document.querySelectorAll('#history-charts[aria-busy], #history-charts [aria-busy]').length, 1);
  document.dispatchEvent(new Event('visibilitychange'));
  document.dispatchEvent(new Event('visibilitychange'));
  const callsWhileBusy = fetch.mock.callCount();
  response.resolve(new Response('Weekly chart'));
  await read;
  if (comparison.hasAttribute('aria-busy')) await once(document, 'panel-complete');
  assert.equal(callsWhileBusy, 1);
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(comparison.textContent, 'Updated');
});

for (const [action, query] of [['week', 'range=week'], ['evidence', 'range=24h&evidence=1']]) {
  test(`manual ${action} comparison waits for charts and takes priority over refreshes`, async t => {
    document.body.innerHTML = `<div id="compare-panel" data-live data-events="refresh-view" data-source="/ui/compare?range=24h">
      <button id="day" data-region="#compare-panel" data-source="/ui/compare?range=24h">Day</button>
      <button id="week" data-region="#compare-panel" data-source="/ui/compare?range=week">Week</button>
      <button id="evidence" data-region="next" data-source="/ui/compare?range=24h&amp;evidence=1">Evidence</button><div id="detail"></div>
    </div><div id="history-charts" data-initial data-load data-source="/ui/history-charts"></div>`;
    const {loadPanel} = await import('../internal/app/web/static/panels.js');
    const chart = Promise.withResolvers();
    const selection = Promise.withResolvers();
    const fetch = t.mock.method(globalThis, 'fetch', url =>
      url.endsWith('/ui/history-charts') ? chart.promise : selection.promise);
    const comparison = document.querySelector('#compare-panel');
    const region = action === 'week' ? comparison : document.querySelector('#detail');
    const read = loadPanel(document.querySelector('#history-charts'));
    document.dispatchEvent(new Event('visibilitychange'));
    if (action === 'week') document.querySelector('#day').click();
    document.querySelector(`#${action}`).click();
    document.dispatchEvent(new Event('visibilitychange'));
    const callsWhileBusy = fetch.mock.callCount();
    chart.resolve(new Response('Chart'));
    await read;
    document.dispatchEvent(new Event('visibilitychange'));
    selection.resolve(new Response(action === 'week' ? '<div data-compare-range="week">week</div>' : 'evidence'));
    if (region.hasAttribute('aria-busy')) await once(document, 'panel-complete');
    assert.equal(callsWhileBusy, 1);
    assert.equal(fetch.mock.callCount(), 2);
    assert.ok(fetch.mock.calls[1].arguments[0].endsWith(`/ui/compare?${query}`));
    assert.equal(region.textContent, action);
    assert.ok(comparison.dataset.source.endsWith(action === 'week' ? 'range=week' : 'range=24h'));
  });
}

test('a queued evidence request survives replacement of its button by a comparison refresh', async t => {
  const markup = `<div data-compare-range="24h">
    <button data-region="next" data-source="/ui/compare?range=24h&amp;evidence=1">Evidence</button><div></div></div>`;
  document.body.innerHTML = `<div id="compare-panel" data-live data-source="/ui/compare?range=24h">${markup}</div>`;
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const fetch = t.mock.method(globalThis, 'fetch', async url => new Response(url.endsWith('evidence=1') ? 'Details' : markup));
  const refresh = loadPanel(document.querySelector('#compare-panel'));
  document.querySelector('button').click();
  assert.equal(fetch.mock.callCount(), 1);
  await refresh;
  const details = document.querySelector('button').nextElementSibling;
  if (details.hasAttribute('aria-busy')) await once(document, 'panel-complete');
  assert.equal(details.textContent, 'Details');
});

test('older incident pages pause live refresh; returning to page zero resumes it', () => {
  document.body.innerHTML = '<section data-incident-list><span data-history-page="1"></span></section>';
  const source = document.querySelector('section');
  function refresh() {
    const detail = {source, pause: ''};
    source.dispatchEvent(new CustomEvent('panel-request', {bubbles: true, detail}));
    return detail.pause;
  }
  assert.match(refresh(), /Older history is paused/);
  source.firstChild.dataset.historyPage = '0';
  assert.equal(refresh(), '');
});

test('collapsing an incident resumes live updates even with its interval table open', async t => {
  document.body.innerHTML = `<section data-live data-incident-list data-source="/ui/incidents">
    <details open><summary>Evidence and timeline</summary>
      <details open><summary>Interval data</summary></details>
    </details></section>`;
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const panel = document.querySelector('[data-incident-list]');
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response('Updated'));
  await loadPanel(panel);
  assert.equal(fetch.mock.callCount(), 0);
  panel.querySelector('details').open = false;
  await loadPanel(panel);
  assert.equal(panel.textContent, 'Updated');
});

test('simultaneous initial chart and comparison reads share the reporting slot', async t => {
  document.body.innerHTML = `<div id="history-charts" data-initial data-load data-source="/ui/history-charts"></div>
    <div id="compare-panel" data-live data-load data-source="/ui/compare"></div>`;
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const first = Promise.withResolvers();
  const fetch = t.mock.method(globalThis, 'fetch', url =>
    url.endsWith('/ui/compare') ? Promise.resolve(new Response('Comparison')) : first.promise);
  const charts = document.querySelector('#history-charts');
  const comparison = document.querySelector('#compare-panel');
  const read = loadPanel(charts);
  await loadPanel(comparison);
  assert.equal(fetch.mock.callCount(), 1);
  first.resolve(new Response(null, {status: 503}));
  await read;
  if (comparison.hasAttribute('aria-busy')) await once(document, 'panel-complete');
  assert.equal(comparison.textContent, 'Comparison');
  assert.equal(fetch.mock.callCount(), 2);
});

test('inspection stays local to the selected timeline and pinning keeps a reading during hover', () => {
  const chart = `<section class="trends">
    <div class="trend-inspect"><input type="range" min="0" max="1" value="1" data-interval-span="2"><span data-chart-time></span><button data-pin aria-pressed="false"></button></div>
    <b data-column="1"></b><b data-column="2"></b><svg data-plot><line class="trend-cursor"/></svg>
    <table><tbody><tr><th>01:00</th><td>0</td><td>—</td></tr><tr><th>01:01</th><td>8</td><td>3</td></tr></tbody></table>
    </section>`;
  document.body.innerHTML = chart + chart;
  const plot = document.querySelector('svg');
  plot.getBoundingClientRect = () => ({left: 100, width: 200});
  const move = x => plot.dispatchEvent(new window.MouseEvent('pointermove', {bubbles: true, clientX: x}));
  const values = () => [...document.querySelectorAll('b')].map(b => b.textContent);
  move(100);
  assert.deepEqual(values(), ['0', '—', '', '']);
  const pin = document.querySelector('[data-pin]');
  pin.click();
  move(300);
  assert.equal(document.querySelector('input').getAttribute('aria-valuetext'), '01:00');
  pin.click();
  move(300);
  assert.deepEqual(values(), ['8', '3', '', '']);
  assert.equal(document.querySelector('line').getAttribute('x1'), '750');
  const slider = document.querySelector('input');
  slider.value = 0;
  slider.dispatchEvent(new Event('input', {bubbles: true}));
  assert.equal(slider.getAttribute('aria-valuetext'), '01:00');

  // A 25-second page has a 15-second interval and a 10-second tail.
  slider.dataset.intervalSpan = String(25 / 15);
  move(210);
  assert.equal(slider.value, '0');
  move(220);
  assert.equal(slider.value, '1');
  assert.equal(document.querySelector('line').getAttribute('x1'), '800');
});

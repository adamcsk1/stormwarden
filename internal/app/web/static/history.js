import {loadPanel} from './panels.js';

// Charts and comparisons share one reporting slot, including the nested evidence view.
const queued = new WeakMap();
const reportPanels = '#history-charts, #compare-panel';
const busyReport = '#history-charts[aria-busy], #compare-panel[aria-busy], #compare-panel [aria-busy]';

// History selections survive live refreshes without teaching the request layer about pages.
document.addEventListener('panel-request', event => {
  const {source, options} = event.detail;
  const panel = event.target.closest('#compare-panel') ?? event.target;
  if (panel.matches(reportPanels)) {
    const active = document.querySelector(busyReport);
    const previous = queued.get(panel);
    if (active && !event.target.hasAttribute('aria-busy')) {
      event.preventDefault();
      // Refreshes must not replace a queued selection or an in-flight evidence view.
      if (source === panel && (panel.contains(active) || (previous && previous.source !== panel))) return;
      if (source === panel && previous && !options.refresh) return;
      previous?.deferred?.resolve();
      if (options.refresh) event.detail.deferred = Promise.withResolvers();
      queued.set(panel, event.detail);
    } else if (source !== panel) {
      previous?.deferred?.resolve();
      queued.delete(panel);
    }
  }
  if (!source.matches('[data-incident-list]')) return;
  if (source.querySelector('[data-history-page]:not([data-history-page="0"])')) {
    event.detail.pause = 'Older history is paused. Choose Newer to return to live incidents.';
  }
});

document.addEventListener('panel-render', event => {
  const {fragment, url} = event.detail;
  if (event.target.id === 'compare-panel' && fragment.content.querySelector('[data-compare-range]')) {
    event.target.dataset.source = url;
    // A refresh replaces the evidence button. Only replay it for the same period.
    const evidence = fragment.content.querySelector('[data-region="next"]');
    const next = queued.get(event.target);
    if (evidence && next?.source.dataset.source === evidence.dataset.source) next.source = evidence;
  }
});

// The accessible table is also the readout for the linked plots. Inspecting
// an interval needs neither a second copy of the values nor a server request.
function inspect(charts, index) {
  const slider = charts.querySelector('input[type="range"]');
  const row = charts.querySelector('tbody')?.rows[index];
  if (!row) return;
  const time = row.cells[0].textContent;
  slider.value = index;
  slider.setAttribute('aria-valuetext', time);
  charts.querySelector('[data-chart-time]').textContent = time;
  const width = 1000 / Number(slider.dataset.intervalSpan);
  const start = index * width;
  const x = start + Math.min(width, 1000 - start) / 2;
  for (const cursor of charts.querySelectorAll('.trend-cursor')) {
    cursor.setAttribute('x1', x);
    cursor.setAttribute('x2', x);
  }
  for (const value of charts.querySelectorAll('[data-column]')) {
    value.textContent = row.cells[value.dataset.column].textContent;
  }
}

document.addEventListener('input', event => {
  if (event.target.matches('.trend-inspect input')) {
    inspect(event.target.closest('.trends'), event.target.valueAsNumber);
  }
});

function inspectPoint(event) {
  const plot = event.target.closest('[data-plot]');
  if (!plot) return;
  const charts = plot.closest('.trends');
  const pin = charts.querySelector('[data-pin]');
  if (!pin) return;
  const slider = charts.querySelector('input[type="range"]');
  if (event.type === 'pointermove' && (pin.ariaPressed === 'true' || slider === document.activeElement)) return;
  const {left, width} = plot.getBoundingClientRect();
  const last = Number(slider.max);
  const index = Math.floor((event.clientX - left) * Number(slider.dataset.intervalSpan) / width);
  const bounded = Math.min(last, Math.max(0, index));
  if (bounded !== slider.valueAsNumber) inspect(charts, bounded);
  if (event.type === 'click') pin.ariaPressed = 'true';
}

document.addEventListener('pointermove', event => {
  if (event.pointerType !== 'touch') inspectPoint(event);
});
document.addEventListener('click', event => {
  if (event.target.matches('[data-chart-back]')) {
    const active = document.querySelector('#history-charts [data-open-marker][aria-current]');
    active.closest('details').open = true;
    active.focus();
    return;
  }
  const pin = event.target.closest('[data-pin]');
  if (pin) pin.ariaPressed = String(pin.ariaPressed !== 'true');
  const marker = event.target.closest('[data-marker]');
  if (marker) {
    const button = marker.closest('.trends').querySelector(`[data-open-marker="${marker.dataset.marker}"]`);
    button.closest('details').open = true;
    button.focus({preventScroll: true});
    button.click();
  } else {
    inspectPoint(event);
  }
});

document.addEventListener('panel-complete', event => {
  const {source, target, success} = event.detail;
  if (target?.id === 'history-charts' || target?.closest('#compare-panel')) {
    for (const panel of document.querySelectorAll(reportPanels)) {
      const next = queued.get(panel);
      if (next && !document.querySelector(busyReport)) {
        queued.delete(panel);
        const read = loadPanel(next.source, next.options);
        next.deferred?.resolve(read);
      }
    }
  }
  if (success && target?.matches('.timeline-slot')) {
    if (source.hasAttribute('data-open-marker')) {
      document.querySelector('#history-charts [data-open-marker][aria-current]')?.removeAttribute('aria-current');
      source.setAttribute('aria-current', 'true');
      document.querySelector('[data-chart-back]').hidden = false;
    }
    const heading = target.querySelector('h3');
    if (document.activeElement === source) heading?.focus();
    else if (document.activeElement === heading) heading.scrollIntoView({block: 'nearest'});
  }
});

// History selections survive live refreshes without teaching the request layer about pages.
document.addEventListener('panel-request', event => {
  const {source} = event.detail;
  if (!source.matches('[data-incident-list]')) return;
  if (source.querySelector('[data-history-page]:not([data-history-page="0"])')) {
    event.detail.pause = 'Older history is paused. Choose Newer to return to live incidents.';
  }
});

document.addEventListener('panel-render', event => {
  const {fragment, url} = event.detail;
  if (event.target.id === 'compare-panel' && fragment.content.querySelector('[data-compare-range]')) {
    event.target.dataset.source = url;
  }
});

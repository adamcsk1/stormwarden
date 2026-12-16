import {JSDOM} from 'jsdom';

export function installDOM(t, html) {
  const {window} = new JSDOM(html, {url: 'https://example.test/'});
  const originals = new Map();
  function expose(name, value) {
    originals.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    Object.defineProperty(globalThis, name, {value, configurable: true, writable: true});
  }
  for (const name of ['window', 'document', 'location', 'history', 'CustomEvent', 'Event', 'DOMParser', 'FormData', 'AbortController', 'AbortSignal']) {
    expose(name, window[name]);
  }
  // jsdom has no layout engine. Chrome tests exercise viewport and scroll geometry.
  class Observer { observe() {} disconnect() {} }
  expose('IntersectionObserver', Observer);
  expose('ResizeObserver', Observer);
  // jsdom lacks CSS.escape. Test focus keys use simple identifiers.
  expose('CSS', {escape: String});
  window.HTMLElement.prototype.scrollIntoView = () => {};
  window.scrollTo = () => {};
  t.mock.method(globalThis, 'setInterval', () => 0);
  t.after(() => {
    window.close();
    for (const [name, descriptor] of originals) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  });
  return window;
}

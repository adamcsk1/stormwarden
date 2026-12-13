import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDOM} from './test-dom.mjs';

test('a pending SIM command cancels polling and disables both slot buttons', async t => {
  installDOM(t, `<section id="sim-control">
    <button name="slot">1</button><button name="slot">2</button><div id="sim-time"></div>
    <div tabindex="-1" aria-busy="true" id="sim-command"><p data-sim-pending>Switching</p></div>
    <div id="sim-message"><p data-sim-observation>Switching</p></div>
  </section>`);
  await import('../internal/app/web/static/sim-controls.js');
  const command = document.querySelector('#sim-command');
  const timer = document.querySelector('#sim-time');
  const canceled = [];
  command.dispatchEvent(new CustomEvent('panel-request', {bubbles: true, detail: {cancelRead: panel => canceled.push(panel)}}));
  assert.deepEqual(canceled, [timer]);
  const poll = () => timer.dispatchEvent(new CustomEvent('panel-request', {bubbles: true, cancelable: true}));
  assert.equal(poll(), false);
  const slots = [...document.querySelectorAll('button')];
  slots[1].focus();
  document.dispatchEvent(new CustomEvent('panel-complete', {detail: {success: true, target: command}}));
  assert.ok(slots.every(button => button.disabled));
  assert.equal(document.activeElement, command);
  assert.equal(document.querySelector('[data-sim-observation]'), null);
  command.removeAttribute('aria-busy');
  assert.equal(poll(), true);
});

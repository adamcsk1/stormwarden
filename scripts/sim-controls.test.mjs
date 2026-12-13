import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDOM} from './test-dom.mjs';

test('refresh keeps focus on a usable SIM slot and moves it before disabling the slot', async t => {
  installDOM(t, '<section id="sim-control"><button name="slot" id="slot">SIM</button><div tabindex="-1" id="sim-command"></div><div id="sim-time"></div></section>');
  await import('../internal/app/web/static/sim-controls.js');
  const slot = document.querySelector('button');
  slot.focus();
  for (const disabled of [false, true]) {
    const fragment = document.createElement('template');
    fragment.innerHTML = `<button name="slot" data-sim-part id="slot" ${disabled ? 'disabled' : ''}>Updated SIM</button>`;
    document.querySelector('#sim-time').dispatchEvent(new CustomEvent('panel-render', {bubbles: true, detail: {fragment}}));
    assert.equal(slot.disabled, disabled);
    assert.equal(slot.textContent, 'Updated SIM');
    assert.equal(document.activeElement, disabled ? document.querySelector('#sim-command') : slot);
  }
});

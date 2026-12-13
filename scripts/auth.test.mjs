import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDOM} from './test-dom.mjs';

test('auth submits once, restores failed forms, and replaces location on success', async t => {
  const window = installDOM(t, '<form data-auth-form><button>Sign in</button></form><p data-auth-status></p>');
  const redirected = Promise.withResolvers();
  globalThis.location = {replace: redirected.resolve};
  await import('../internal/app/web/static/auth.js');
  const form = document.querySelector('form');
  const button = form.querySelector('button');
  const submit = () => form.dispatchEvent(new window.SubmitEvent('submit', {bubbles: true, cancelable: true, submitter: button}));
  let reply;
  const fetch = t.mock.method(globalThis, 'fetch', () => reply.promise);
  for (const [failure, message] of [[429, /Too many attempts/], [0, /Connection unavailable/]]) {
    reply = Promise.withResolvers();
    const before = fetch.mock.callCount();
    assert.equal(submit(), false, 'first attempt must cancel native submission');
    assert.equal(submit(), false, 'duplicate attempt must also cancel native submission');
    assert.equal(fetch.mock.callCount(), before + 1);
    assert.equal(button.disabled, true);
    if (failure) reply.resolve(new Response(null, {status: failure}));
    else reply.reject(new Error('offline'));
    await reply.promise.catch(() => {});
    assert.match(document.querySelector('p').textContent, message);
    assert.equal(button.disabled, false);
    assert.equal(button.textContent, 'Sign in');
  }
  reply = Promise.withResolvers();
  submit();
  reply.resolve(new Response(null, {status: 204, headers: {Location: '/overview'}}));
  assert.equal(await redirected.promise, '/overview');
});

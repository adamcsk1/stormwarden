// Start a fresh document at the authentication boundary so no private view survives logout.
document.addEventListener('submit', async event => {
  const form = event.target;
  if (!form.matches('[data-auth-form]')) return;
  event.preventDefault();
  if (form.hasAttribute('aria-busy')) return;
  form.setAttribute('aria-busy', 'true');
  const button = event.submitter || form.querySelector('button');
  const restore = button === document.activeElement;
  const previous = button.textContent;
  button.disabled = true;
  button.textContent = form.id === 'signout' ? 'Signing out…' : 'Signing in…';
  const note = document.querySelector('[data-auth-status]');
  note.textContent = '';
  try {
    const response = await fetch(form.action, {method: 'POST', body: new URLSearchParams(new FormData(form)),
      headers: {Accept: 'application/json'}, signal: AbortSignal.timeout(30000)});
    const destination = response.headers.get('Location');
    if (response.status === 204 && destination) { location.replace(destination); return; }
    if (response.redirected) { location.replace(response.url); return; }
    note.textContent = response.status === 429 ? 'Too many attempts. Try again shortly.' : 'Request failed. Please try again.';
  } catch {
    note.textContent = 'Connection unavailable. Please try again.';
  }
  button.disabled = false;
  button.textContent = previous;
  form.removeAttribute('aria-busy');
  if (restore && document.activeElement === document.body) button.focus();
});

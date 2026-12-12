function disableSlot(button, disabled) {
  if (disabled && button === document.activeElement) document.querySelector('#sim-command')?.focus();
  button.disabled = disabled;
}

function updateSIMParts(fragment) {
  for (const part of fragment.content.querySelectorAll('[data-sim-part]')) {
    const old = document.getElementById(part.id);
    part.remove();
    part.removeAttribute('data-sim-part');
    if (!old || !old.closest('#sim-control')) continue;
    const message = part.querySelector('[data-sim-observation]');
    if (message && message.textContent === document.querySelector('#sim-command p')?.textContent) message.remove();
    if (part.matches('button[name="slot"]')) {
      if (old.textContent !== part.textContent) old.textContent = part.textContent;
      disableSlot(old, part.disabled);
      if (!part.disabled) document.querySelector('#sim-command [data-clear-when-ready]')?.remove();
    } else if (!old.isEqualNode(part)) old.replaceWith(part);
  }
}

function updateSIMCommand(region) {
  if (region.id === 'sim-command') {
    const observation = document.querySelector('#sim-message [data-sim-observation]');
    if (observation?.textContent === region.querySelector('p')?.textContent) observation?.remove();
    if (region.querySelector('[data-sim-pending]')) {
      document.querySelectorAll('#sim-control button[name="slot"]').forEach(button => disableSlot(button, true));
    }
  }
}

document.addEventListener('panel-request', event => {
  const region = event.target;
  const control = region.closest('#sim-control');
  if (!control) return;
  if (region.id === 'sim-time' && control.querySelector('#sim-command[aria-busy="true"]')) event.preventDefault();
  if (region.id === 'sim-command') event.detail.cancelRead(control.querySelector('#sim-time'));
});

document.addEventListener('panel-render', event => {
  if (event.target.id === 'sim-time') updateSIMParts(event.detail.fragment);
});

document.addEventListener('panel-complete', event => {
  if (event.detail.success && event.detail.target?.id === 'sim-command') updateSIMCommand(event.detail.target);
});

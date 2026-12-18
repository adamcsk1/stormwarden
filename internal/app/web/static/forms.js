// This outlet survives card replacement and is never inside a busy region.
export function announce(text) {
  if (text) document.getElementById('action-status')?.replaceChildren(text);
}

function clearError(field) {
  const id = field.dataset.fieldError;
  if (!id) return;
  document.getElementById(id)?.remove();
  const help = field.getAttribute('aria-describedby')?.split(' ').filter(token => token !== id);
  if (help?.length) field.setAttribute('aria-describedby', help.join(' '));
  else field.removeAttribute('aria-describedby');
  field.removeAttribute('aria-errormessage');
  field.removeAttribute('aria-invalid');
  delete field.dataset.fieldError;
}

function revealControl(control, focus) {
  for (let parent = control.parentElement; parent; parent = parent.parentElement) {
    if (parent.matches('details')) parent.open = true;
  }
  if (focus) control.focus();
}

function fieldError(field, message, focus) {
  const note = document.createElement('p');
  note.id = `${field.form.dataset.region.slice(1)}-${field.name}-error`;
  note.className = 'alert error';
  // Chrome copies date descriptions to each internal spin button.
  if (field.type === 'date') {
    note.setAttribute('aria-live', 'polite');
    field.setAttribute('aria-errormessage', note.id);
  } else {
    field.setAttribute('aria-describedby', `${note.id} ${field.getAttribute('aria-describedby') || ''}`.trim());
  }
  note.textContent = message;
  (field.closest('label') || field).after(note);
  field.dataset.fieldError = note.id;
  field.setAttribute('aria-invalid', 'true');
  const alreadyFocused = document.activeElement === field;
  revealControl(field, focus);
  if (!focus || alreadyFocused) announce(message);
}

document.addEventListener('invalid', event => {
  const field = event.target;
  const form = field.form;
  if (!form?.dataset.region) return;
  event.preventDefault();
  if (field !== form.querySelector('input:invalid, select:invalid, textarea:invalid')) return;
  form.querySelectorAll('[data-field-error]').forEach(clearError);
  fieldError(field, field.validationMessage, true);
}, true);

document.addEventListener('input', event => {
  const form = event.target.closest('form');
  if (!form) return;
  form.dataset.unsaved = '';
  if (!form.dataset.region) return;
  clearError(event.target);
  document.querySelector(form.dataset.region)?.querySelector('.alert.success')?.remove();
});

// Disabling a submitter can blur it synchronously. A later focus move belongs to the user.
export function trackSubmission(source, region, submitter) {
  let origin = source.contains(document.activeElement) ? document.activeElement :
    document.activeElement === document.body ? submitter : null;
  const moved = () => { origin = null; };
  document.addEventListener('focusin', moved, {once: true});
  source.querySelectorAll('[data-field-error]').forEach(clearError);
  region.querySelector('.alert.success')?.remove();
  region.querySelector('[data-save-error]')?.remove();
  return (changed, fieldName, message) => {
    document.removeEventListener('focusin', moved);
    if (!changed?.isConnected) return;
    const removed = !source.isConnected && changed.dataset.focusAfterDelete;
    const form = source.isConnected ? source : !removed && changed.querySelector(`form[data-region="${CSS.escape(source.dataset.region)}"]`);
    const error = changed.querySelector('[data-save-error]');
    if (error && form) form.dataset.unsaved = '';
    message ||= (error || changed.querySelector('.alert.success'))?.textContent;
    const field = fieldName && form && form.elements.namedItem(fieldName);
    if (field && message) {
      error?.remove();
      fieldError(field, message, origin);
      return;
    }
    if (origin) {
      const control = removed ? document.getElementById(removed) : origin.isConnected ? origin :
        origin.name ? form?.elements.namedItem(origin.name) : form?.querySelector('button[type="submit"]');
      if (control) revealControl(control, true);
    }
    announce(message);
  };
}

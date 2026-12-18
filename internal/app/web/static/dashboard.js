import './auth.js';
import './history.js';
import './sim-controls.js';
import {mountPanels} from './panels.js';
import {startRouter} from './router.js';

// Navigation can wrap at large text sizes, including after a viewport resize.
const bar = document.querySelector('.app-bar');
if (bar) {
  const reserveSpace = () => {
    const height = getComputedStyle(bar).position === 'sticky' ? bar.offsetHeight : 0;
    document.documentElement.style.setProperty('--bar-height', `${height}px`);
  };
  new ResizeObserver(reserveSpace).observe(bar);
  window.addEventListener('resize', reserveSpace);
  reserveSpace();
}

// Chrome can leave a newly focused multiline field partly below a short viewport.
document.addEventListener('focusin', event => {
  if (event.target.matches('textarea')) event.target.scrollIntoView({block: 'nearest'});
});

mountPanels();
startRouter();

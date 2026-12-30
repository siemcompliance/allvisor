// Runs before the first paint, so that the page does not flash in the wrong theme.
let t = null; try { t = localStorage.getItem('theme'); } catch { /* storage blocked */ }
document.documentElement.dataset.theme = t === 'light' ? 'light' : 'dark';

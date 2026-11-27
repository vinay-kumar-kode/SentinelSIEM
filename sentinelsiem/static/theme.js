// Applies the saved light/dark choice before first paint (no flash).
// Loaded as a file, not inline, because the Content-Security-Policy blocks inline scripts.
(function () {
  try {
    var t = localStorage.getItem('sentinel-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) { /* storage blocked: follow the OS setting */ }
})();

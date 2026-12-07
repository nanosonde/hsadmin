// hsadmin: follows the system's light or dark mode when the settings
// say so (<html data-theme-auto>). Loaded in <head> without defer, so the
// page is drawn in the right colours from the start; a file because the
// Content-Security-Policy forbids inline scripts.
(function () {
  'use strict';
  var root = document.documentElement;
  if (!root.hasAttribute('data-theme-auto') || !window.matchMedia) return;
  var dark = window.matchMedia('(prefers-color-scheme: dark)');
  function apply() { root.setAttribute('data-bs-theme', dark.matches ? 'dark' : 'light'); }
  apply();
  if (dark.addEventListener) dark.addEventListener('change', apply);
})();

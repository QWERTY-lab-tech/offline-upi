'use strict';
(function () {
  var pref = 'd';
  try {
    var saved = localStorage.getItem('airupi_theme_pref');
    if (saved === 'l' || saved === 'd' || saved === 's') {
      pref = saved;
    } else {
      var legacy = localStorage.getItem('airupi_theme');
      if (legacy === 'l' || legacy === 'd') pref = legacy;
    }
  } catch (_) {}

  var resolved = pref;
  if (pref === 's') {
    try {
      resolved = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'd' : 'l';
    } catch (_) {
      resolved = 'd';
    }
  }

  document.documentElement.dataset.themePref = pref;
  document.documentElement.dataset.t = resolved;
  var meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute('content', resolved === 'd' ? '#080808' : '#f6f6f4');
  }
})();

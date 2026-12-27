/* Simple tab switching (the tabs shown are already filtered by role). */
(function () {
  var root = document.querySelector('[data-tabs]');
  if (!root) { return; }
  var tabs   = Array.prototype.slice.call(root.querySelectorAll('.tab'));
  var panels = Array.prototype.slice.call(root.querySelectorAll('[data-panel]'));

  function activate(name) {
    tabs.forEach(function (t) { t.classList.toggle('on', t.getAttribute('data-tab') === name); });
    panels.forEach(function (p) { p.classList.toggle('panel-hidden', p.getAttribute('data-panel') !== name); });
  }
  tabs.forEach(function (t) {
    t.addEventListener('click', function () { activate(t.getAttribute('data-tab')); });
  });
})();

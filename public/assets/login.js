/* Minimal OTP ergonomics: auto-advance, backspace and paste (progressive enhancement). */
(function () {
  var box = document.querySelector('[data-otp]');
  if (!box) { return; }
  var inputs = Array.prototype.slice.call(box.querySelectorAll('input'));
  inputs.forEach(function (el, i) {
    el.addEventListener('input', function () {
      el.value = el.value.replace(/\D/g, '').slice(0, 1);
      if (el.value && inputs[i + 1]) { inputs[i + 1].focus(); }
    });
    el.addEventListener('keydown', function (e) {
      if (e.key === 'Backspace' && !el.value && inputs[i - 1]) { inputs[i - 1].focus(); }
    });
    el.addEventListener('paste', function (e) {
      var text = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '');
      if (!text) { return; }
      e.preventDefault();
      inputs.forEach(function (box, j) { box.value = text[j] || ''; });
      if (inputs[text.length]) { inputs[text.length].focus(); }
    });
  });
  if (inputs[0]) { inputs[0].focus(); }

  /* client-side countdown matching the server TTL */
  var timer = document.getElementById('otpTimer');
  if (timer) {
    var ttl = parseInt(timer.getAttribute('data-ttl'), 10) || 0; // 0 means expired
    (function tick() {
      var m = String(Math.floor(ttl / 60)).padStart(2, '0');
      var s = String(ttl % 60).padStart(2, '0');
      timer.textContent = m + ':' + s;
      if (ttl-- > 0) { setTimeout(tick, 1000); }
    })();
  }
})();

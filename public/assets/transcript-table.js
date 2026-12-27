/* Review OCR grade candidates before using them as course results. */
window.DocVerifyTranscript = (function () {
  function create(panel, courses) {
    var body = panel.querySelector('tbody');
    var message = panel.querySelector('[data-table-status]');
    var lastGenerated = '';
    var autoMeta = new Map();
    var keys = ['subject', 'year', 'grade', 'semester', 'score'];

    function addRow(row) {
      var tr = document.createElement('tr');
      keys.forEach(function (key) {
        var td = document.createElement('td');
        var input = document.createElement('input');
        input.type = 'text';
        input.value = row[key] || '';
        input.dataset.key = key;
        input.setAttribute('aria-label', key);
        td.appendChild(input);
        tr.appendChild(td);
      });
      var td = document.createElement('td');
      var remove = document.createElement('button');
      remove.type = 'button';
      remove.textContent = 'Remove';
      remove.addEventListener('click', function () { tr.remove(); update(false); });
      td.appendChild(remove);
      tr.appendChild(td);
      body.appendChild(tr);
    }

    function update(force) {
      var lines = [];
      body.querySelectorAll('tr').forEach(function (tr) {
        var values = keys.map(function (key) {
          return tr.querySelector('[data-key="' + key + '"]').value.trim();
        });
        if (values[0] && values[4]) lines.push(values.join(' | '));
      });
      var next = lines.join('\n');
      if (force || !courses.value || courses.value === lastGenerated) {
        courses.value = next;
        lastGenerated = next;
      }
      message.textContent = lines.length + ' grade entries. Review subject, year, grade, semester and score.';
    }

    function clear() {
      body.replaceChildren();
      if (courses.value === lastGenerated) courses.value = '';
      lastGenerated = '';
      autoMeta.forEach(function (value, field) { if (field.value === value) field.value = ''; });
      autoMeta.clear();
      message.textContent = '';
    }

    function show(rows, text, warning) {
      clear();
      rows.forEach(addRow);
      update(false);
      if (warning) message.textContent = warning;
      var dateLabels = {
        'admission_date_original': /(?:date of admission|admission date)\s*[:=]?\s*(\d{1,2}\/\d{1,2}\/\d{4}\s*(?:E\.?\s*C\.?)?)/i,
        'leaving_date_original': /(?:date of leaving|leaving date)\s*[:=]?\s*(\d{1,2}\/\d{1,2}\/\d{4}\s*(?:E\.?\s*C\.?)?)/i
      };
      Object.keys(dateLabels).forEach(function (key) {
        var match = text.match(dateLabels[key]);
        var field = panel.querySelector('[data-meta="' + key + '"]');
        if (match && field && !field.value) {
          field.value = match[1].trim();
          autoMeta.set(field, field.value);
        }
      });
    }

    body.addEventListener('input', function () { update(false); });
    panel.querySelector('[data-add-row]').addEventListener('click', function () { addRow({}); });
    panel.querySelector('[data-use-rows]').addEventListener('click', function () { update(true); });
    return { clear: clear, show: show };
  }
  return { create: create };
})();

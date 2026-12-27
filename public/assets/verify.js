(function () {
  var form = document.getElementById('verifyForm');
  var catalogue = JSON.parse(form.getAttribute('data-catalogue'));
  var initial = { domain: form.getAttribute('data-domain'), type: form.getAttribute('data-type') };

  var domainSel = document.getElementById('domain');
  var typeSel   = document.getElementById('doctype');
  var fieldBox  = document.getElementById('docFields');
  var allFields = Array.prototype.slice.call(fieldBox.querySelectorAll('[data-field]'));

  /* Rebuild the document-type options for the selected domain. */
  function fillTypes() {
    var domain = domainSel.value;
    var keep = typeSel.value;
    typeSel.innerHTML = '';
    Object.keys(catalogue).forEach(function (name) {
      if (catalogue[name].domain !== domain) { return; }
      var opt = document.createElement('option');
      opt.value = name;
      opt.textContent = name;
      if (name === keep || (!keep && name === initial.type)) { opt.selected = true; }
      typeSel.appendChild(opt);
    });
    if (!typeSel.value && typeSel.options.length) { typeSel.selectedIndex = 0; }
    syncFields();
  }

  /* Show only the fields required for the chosen type (FR16). */
  function syncFields() {
    var entry = catalogue[typeSel.value];
    var required = entry ? entry.fields : [];
    allFields.forEach(function (box) {
      var shown = required.indexOf(box.getAttribute('data-field')) !== -1;
      box.style.display = shown ? '' : 'none';
      // Disabled inputs are not submitted, so hidden fields are never sent.
      box.querySelectorAll('input, select, textarea').forEach(function (input) { input.disabled = !shown; });
    });
    if (ocrFields && ocrText.value) applyOcrFields();
    syncTranscriptPanel();
  }

  domainSel.addEventListener('change', fillTypes);
  typeSel.addEventListener('change', function () {
    syncFields();
    if (typeSel.value !== 'Transcript') lastOcrTranscript = false;
    if (typeSel.value === 'Transcript' && file && file.files[0] && !lastOcrTranscript) {
      file.dispatchEvent(new Event('change'));
    }
  });

  /* File-name feedback. */
  var file = document.getElementById('file');
  var fileName = document.getElementById('fileName');
  var ocrPanel = document.getElementById('ocrPanel');
  var ocrText = document.getElementById('ocrText');
  var ocrStatus = document.getElementById('ocrStatus');
  var ocrRequest = null;
  var transcriptPanel = document.getElementById('transcriptPanel');
  var transcriptReady = false;
  var lastOcrTranscript = false;
  var transcript = window.DocVerifyTranscript ? window.DocVerifyTranscript.create(transcriptPanel, document.getElementById('f-courses')) : null;
  function syncTranscriptPanel() {
    var visible = typeSel.value === 'Transcript';
    transcriptPanel.hidden = !visible;
    transcriptPanel.querySelectorAll('[data-meta]').forEach(function (field) { field.disabled = !visible; });
  }
  var ocrFields = window.DocVerifyOcrFields ? window.DocVerifyOcrFields.create(document.getElementById('verifyForm')) : null;
  function applyOcrFields() {
    var entry = catalogue[typeSel.value];
    return ocrFields ? ocrFields.apply(ocrText.value, entry ? entry.fields : []) : 0;
  }
  ocrText.addEventListener('input', function () {
    var count = applyOcrFields();
    ocrStatus.textContent = count + ' matching fields filled. Review all values.';
  });
  if (file) {
    file.addEventListener('change', async function () {
      if (ocrRequest) ocrRequest.abort();
      ocrRequest = null;
      if (ocrFields) ocrFields.reset();
      if (transcript) transcript.clear();
      transcriptReady = false;
      lastOcrTranscript = typeSel.value === 'Transcript';
      fileName.textContent = file.files && file.files[0] ? file.files[0].name : '';
      ocrText.value = '';
      var selected = file.files && file.files[0];
      ocrPanel.hidden = !selected || !/\.(png|jpe?g)$/i.test(selected.name);
      if (ocrPanel.hidden) return;
      ocrStatus.textContent = 'Extracting text…';
      var data = new FormData();
      data.append('file', selected);
      data.append('_token', document.querySelector('#verifyForm [name="_token"]').value);
      data.append('transcript', lastOcrTranscript ? '1' : '0');
      var request = new AbortController();
      ocrRequest = request;
      try {
        var response = await fetch(form.getAttribute('data-ocr-url'), {
          method: 'POST', body: data, signal: request.signal, credentials: 'same-origin'
        });
        var result = await response.json();
        if (ocrRequest !== request) return;
        if (!response.ok) throw new Error(result.error || 'Text extraction failed.');
        ocrText.value = result.text || '';
        var count = applyOcrFields();
        if (lastOcrTranscript && typeSel.value === 'Transcript' && transcript) {
          transcript.show(result.transcript_rows || [], result.text || '', result.table_warning || '');
          transcriptReady = true;
        }
        ocrStatus.textContent = result.text ? count + ' matching fields filled. Review all values.' : 'No text was detected.';
      } catch (error) {
        if (error.name !== 'AbortError' && ocrRequest === request) {
          ocrStatus.textContent = error.message || 'Text extraction failed.';
        }
      }
    });
  }

  /* Drag and drop onto the upload box. */
  var dropBox = form.querySelector('.upload');
  if (file && dropBox) {
    dropBox.addEventListener('dragover', function (event) { event.preventDefault(); });
    dropBox.addEventListener('drop', function (event) {
      event.preventDefault();
      if (!event.dataTransfer.files.length) return;
      var one = new DataTransfer();
      one.items.add(event.dataTransfer.files[0]);
      file.files = one.files;
      file.dispatchEvent(new Event('change'));
    });
  }

  fillTypes();
})();

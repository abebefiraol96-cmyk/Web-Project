/* Fill only fields with explicitly labelled OCR values. */
window.DocVerifyOcrFields = (function () {
  var labels = {
    holder_name: ['holder name', 'student name', 'candidate name', 'full name', 'name', 'ስም', 'የተማሪ ስም'],
    institution: ['institution', 'issuing institution', 'school', 'school name', 'university', 'የትምህርት ቤት ስም'],
    document_reference: ['document reference', 'reference number', 'reference no', 'certificate number', 'certificate no', 'ማስረጃ ቁጥር'],
    document_number: ['document number', 'document no', 'passport number', 'passport no'],
    issue_date: ['issue date', 'date of issue', 'issued on'],
    expiry_date: ['expiry date', 'date of expiry', 'expiration date'],
    result: ['result', 'examination result', 'exam result', 'total score', 'ውጤት'],
    programme: ['programme', 'program', 'programme name', 'program name'],
    nationality: ['nationality'],
    date_of_birth: ['date of birth', 'birth date'],
    sex: ['sex', 'gender'],
    issuing_authority: ['issuing authority'],
    employer: ['employer', 'employer name'],
    job_title: ['job title', 'position'],
    department: ['department'],
    start_date: ['start date'],
    reference_number: ['employment reference number'],
    bank_name: ['bank name'],
    account_number: ['account number'],
    period_start: ['period start'],
    period_end: ['period end'],
    amount: ['amount'],
    currency: ['currency'],
    gross_income: ['gross income'],
    net_income: ['net income']
  };

  function normalise(label) {
    return label.toLowerCase().normalize('NFKC').replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  }

  var lookup = Object.create(null);
  Object.keys(labels).forEach(function (key) {
    labels[key].forEach(function (label) { lookup[normalise(label)] = key; });
  });

  function parse(text) {
    var values = Object.create(null);
    var conflicts = Object.create(null);
    var lines = text.split(/\r?\n/).map(function (line) { return line.trim(); }).filter(Boolean);
    lines.forEach(function (line, index) {
      var match = line.match(/^(.{1,80}?)\s*[:：=]\s*(.*)$/u);
      if (!match) return;
      var key = lookup[normalise(match[1])];
      if (!key) return;
      var value = match[2].trim();
      if (!value && lines[index + 1] && !lines[index + 1].match(/[:：=]/u) && !lookup[normalise(lines[index + 1])]) {
        value = lines[index + 1];
      }
      if (!value || value.length > 250) return;
      if (values[key] && values[key] !== value) conflicts[key] = true;
      values[key] = value;
    });
    if (!values.institution) {
      var headings = lines.filter(function (line) {
        return /^[\p{L}\p{M} .'-]{3,80}\b(?:secondary|high|primary) school$/iu.test(line);
      });
      if (headings.length === 1) values.institution = headings[0];
    }
    Object.keys(conflicts).forEach(function (key) { delete values[key]; });
    return values;
  }

  function create(form) {
    var automatic = new Map();
    var edited = new WeakSet();
    form.addEventListener('input', function (event) {
      if (event.target.matches('#docFields input, #docFields select, #docFields textarea, #reference')) {
        edited.add(event.target);
        automatic.delete(event.target);
      }
    });

    function reset() {
      automatic.forEach(function (value, field) {
        if (field.value === value) field.value = '';
      });
      automatic.clear();
    }

    function apply(text, required) {
      var values = parse(text);
      var targets = Object.create(null);
      required.forEach(function (key) {
        var field = document.getElementById('f-' + key);
        var value = values[key];
        if (key === 'reference_number' && !value) value = values.document_reference;
        if (field && value) targets[key] = { field: field, value: value };
      });
      var ref = document.getElementById('reference');
      var refValue = required.indexOf('document_reference') !== -1 ? values.document_reference :
        required.indexOf('document_number') !== -1 ? values.document_number :
        required.indexOf('reference_number') !== -1 ? (values.reference_number || values.document_reference) : '';
      if (ref && refValue) targets.reference = { field: ref, value: refValue };

      automatic.forEach(function (value, field) {
        if (field.value !== value) {
          edited.add(field);
          automatic.delete(field);
        } else if (!Object.keys(targets).some(function (key) { return targets[key].field === field; })) {
          field.value = '';
          automatic.delete(field);
        }
      });

      var count = 0;
      Object.keys(targets).forEach(function (key) {
        var field = targets[key].field;
        var value = targets[key].value;
        if (edited.has(field) || (field.value && !automatic.has(field))) return;
        if (field.type === 'date' && !/^\d{4}-\d{2}-\d{2}$/.test(value)) return;
        if (field.tagName === 'SELECT') {
          value = ({ male: 'M', female: 'F', m: 'M', f: 'F' })[value.toLowerCase()] || '';
          if (!value) return;
        }
        field.value = value;
        if (field.value) {
          automatic.set(field, field.value);
          count++;
        } else {
          automatic.delete(field);
        }
      });
      return count;
    }
    return { reset: reset, apply: apply };
  }
  return { create: create };
})();

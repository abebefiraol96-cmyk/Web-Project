<?php
declare(strict_types=1);

/**
 * Home page — public landing page (UC landing / FR15 entry point).
 * Mirrors the marketing skeleton while staying inside the PHP shell so the
 * navigation reflects the signed-in user's role.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\View;

View::open('Home', 'home');
?>

<section class="hero">
  <div class="wrap grid">
    <div>
      <span class="eyebrow">Software Requirements v1.0 · Four Domains</span>
      <h1>Online Document <span class="grad-text">Verification &amp; Authentication</span></h1>
      <p class="lead">
        Verify any document — securely. Match submitted information
        against trusted institutional records <em>and</em> check an uploaded file
        against the issuer's signed record.
      </p>

      <div class="cta">
        <a href="<?= e(url('verify.php')) ?>" class="btn btn-primary">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 21-4.3-4.3"/><circle cx="11" cy="11" r="7"/></svg>
          Verify a document
        </a>
        <a href="#how" class="btn btn-ghost">See how it works</a>
      </div>

      <div class="trust">
        <div><b>4</b><span>Document domains</span></div>
        <div><b>2FA</b><span>Secure login</span></div>
      </div>
    </div>

    <div class="verify-card" role="img" aria-label="Sample verification result">
      <span class="floating-chip chip-a">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M20 6 9 17l-5-5"/></svg>
        Signature valid
      </span>
      <span class="floating-chip chip-b">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5Z"/></svg>
        Hash intact
      </span>

      <div class="bar"><i></i><i></i><i></i><em>verification-report.pdf</em></div>

      <div class="doc-row"><span class="doc-ico">PDF</span><div><b>AU-2026-00417</b><small>Degree Certificate · Assosa University</small></div></div>
      <div class="doc-row"><span class="doc-ico">PDF</span><div><b>ET-P1234567</b><small>Passport · Immigration &amp; Citizenship</small></div></div>
      <div class="doc-row"><span class="doc-ico">PDF</span><div><b>EMP-2026-00311</b><small>Employment Letter · Tech Corp</small></div></div>
    </div>
  </div>
</section>

<!-- ============ STATS ============ -->
<section class="wrap">
  <div class="stats">
    <div class="stat"><b>13</b><span>Supported document types</span></div>
    <div class="stat"><b>50</b><span>Concurrent users</span></div>
    <div class="stat"><b>SHA-256</b><span>Integrity hashing</span></div>
    <div class="stat"><b>RBAC</b><span>Role-based access</span></div>
  </div>
</section>

<!-- ============ DOMAINS (FR14 / FR40) ============ -->
<section class="section" id="domains">
  <div class="wrap">
    <div class="section-head">
      <span class="eyebrow">Verification Domains</span>
      <h2>One platform, <span class="grad-text">four trusted domains</span></h2>
      <p>Every domain follows the same two-part approach: confirm the information is correct against trusted records, and check the file against the issuer's signed record.</p>
    </div>

    <div class="cards">
      <?php
      $descriptions = [
          'EDUCATIONAL' => ['Educational', 'degree', 'Certificates, diplomas, degrees, transcripts and mark sheets from registered educational issuers.'],
          'IDENTITY'    => ['Identity', 'identity', 'Passports, national identity cards and driver\'s licences from registered government issuers.'],
          'EMPLOYMENT'  => ['Employment', 'employment', 'Work-experience or employment letters and employment certificates from registered employers.'],
          'FINANCIAL'   => ['Financial', 'financial', 'Bank statements and income documents such as pay slips and income or tax certificates from registered banks or employers.'],
      ];
      foreach ((array) config('domains', []) as $key => $types):
          [$heading, $slug, $copy] = $descriptions[$key] ?? [ucfirst(strtolower($key)), strtolower($key), ''];
          ?>
        <article class="card">
          <div class="ico" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M22 10 12 5 2 10l10 5 10-5Z"/><path d="M6 12v5c0 1.7 2.7 3 6 3s6-1.3 6-3v-5"/>
            </svg>
          </div>
          <h3><?= e($heading) ?></h3>
          <p><?= e($copy) ?></p>
          <ul>
            <?php foreach ($types as $type): ?>
              <li><?= e($type) ?></li>
            <?php endforeach; ?>
          </ul>
        </article>
      <?php endforeach; ?>
    </div>
  </div>
</section>

<!-- ============ HOW IT WORKS (FR20-FR29 / UC03-UC05) ============ -->
<section class="section" id="how">
  <div class="wrap">
    <div class="section-head">
      <span class="eyebrow">Workflow</span>
      <h2>How verification <span class="grad-text">works</span></h2>
      <p>From submission to a downloadable proof of result — a transparent, auditable five-step flow.</p>
    </div>

    <div class="steps">
      <div class="step"><span class="num"></span><h4>Submit</h4><p>Enter the document reference, and upload a PDF, JPG or PNG to check the file itself.</p></div>
      <div class="step"><span class="num"></span><h4>Fill in</h4><p>Enter the required fields. For images, text reading can fill some of them for you to check.</p></div>
      <div class="step"><span class="num"></span><h4>Compare</h4><p>Submitted fields are matched field-by-field against trusted institutional records.</p></div>
      <div class="step"><span class="num"></span><h4>Authenticate</h4><p>The issuer's signature and the file hash are checked when a signed record is available.</p></div>
      <div class="step"><span class="num"></span><h4>Report</h4><p>A colour-coded verdict with a pass/fail table and a downloadable PDF report.</p></div>
    </div>
  </div>
</section>

<!-- ============ SECURITY (S1-S8) ============ -->
<section class="section" id="security">
  <div class="wrap">
    <div class="section-head">
      <span class="eyebrow">Trust &amp; Safety</span>
      <h2>Security by <span class="grad-text">design</span></h2>
      <p>Access is protected and key actions are recorded in an audit log.</p>
    </div>

    <div class="sec-grid">
      <div class="sec">
        <svg viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>
        <div><b>HTTPS</b><p>Issuer servers are contacted over HTTPS by default. Browser encryption depends on how this site is hosted.</p></div>
      </div>
      <div class="sec">
        <svg viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5Z"/><path d="m9 12 2 2 4-4"/></svg>
        <div><b>Salted password hashes</b><p>Passwords stored only as salted hashes via bcrypt.</p></div>
      </div>
      <div class="sec">
        <svg viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg>
        <div><b>Two-factor login</b><p>Username + password + email one-time password (OTP).</p></div>
      </div>
      <div class="sec">
        <svg viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h16M4 18h10"/></svg>
        <div><b>Audit trail</b><p>Sign-ins, verifications, reviews and admin actions are logged.</p></div>
      </div>
      <div class="sec">
        <svg viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v18M5 8l7-5 7 5M5 16l7 5 7-5"/></svg>
        <div><b>Signature verification</b><p>RSA/ECDSA signatures validated against the signer's public key.</p></div>
      </div>
      <div class="sec">
        <svg viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16v10H4z"/><path d="M8 11h8"/></svg>
        <div><b>Protected files</b><p>Uploads are stored outside the web root and deleted after checking.</p></div>
      </div>
    </div>
  </div>
</section>

<!-- ============ CTA ============ -->
<section class="section u-padding-top-0">
  <div class="wrap">
    <div class="cta-band">
      <h2>Stop trusting paper. Start <span class="grad-text">verifying</span>.</h2>
      <p>Confirm that any educational, identity, employment or financial document matches the issuer's record.</p>
      <div class="cta">
        <a href="<?= e(url('register.php')) ?>" class="btn btn-primary">Create an account</a>
        <a href="<?= e(url('login.php')) ?>" class="btn btn-ghost">Sign in</a>
      </div>
    </div>
  </div>
</section>

<?php
View::close();

<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\View;

View::open('Privacy', '');
?>
<div class="wrap page-head">
  <div class="crumbs"><a href="<?= e(url('index.php')) ?>">Home</a><span>/</span>Privacy</div>
  <h1>Privacy <span class="grad-text">notice</span></h1>
  <p class="sub">What this installation stores, and what a verification result is allowed to mean.</p>
</div>

<section class="section u-padding-top-28px">
  <div class="wrap u-max-width-760px">
    <div class="box">
      <h3>Who operates this copy</h3>
      <p>This installation is operated by the organisation that hosts it. A result is authoritative only for institutions that have registered a signing certificate here and signed their own records. Sample rows that have not been signed are a demonstration registry.</p>
      <h3>Data the system stores</h3>
      <p>Account data: name, email, username and a bcrypt password hash. Verification data: the reference you submit, the fields you type, the verdict, and the uploaded file (held only while it is checked). Text read from an uploaded image is saved with your request for manual review. An audit log records the action, the account and the IP address.</p>
      <h3>What a green result means</h3>
      <p>VERIFIED means the submitted fields match an issuer-signed record and, when a file was uploaded, that file’s signature and hash check passed. It does not mean a government registry was consulted, and it does not replace the issuing authority.</p>
      <h3>Retention</h3>
      <p>Uploaded files are deleted as soon as they have been checked. Verification requests stay in the database; the application has no delete function. Sign-in codes expire after five minutes. Deactivating an account stops sign-in; it does not by itself erase past requests.</p>
    </div>
  </div>
</section>
<?php
View::close();

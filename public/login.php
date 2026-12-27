<?php
declare(strict_types=1);

/**
 * Sign-in with two-factor authentication (UC01, FR7, FR8, FR10).
 *
 * Step 1  credentials  -> Auth::attempt() validates username/email + password
 *                         (brute-force limited) and issues an email OTP.
 * Step 2  challenge    -> Auth::verifyChallenge() checks the 6-digit OTP
 *                         (single use, 5-minute TTL, 3 attempts) and opens
 *                         the session with a regenerated id.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Auth;
use DocVerify\Core\Security;
use DocVerify\Core\View;

if (Auth::check()) {
    redirect('dashboard.php');
}

$action = (string) ($_POST['action'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    Security::requireCsrf($_POST['_token'] ?? null);

    switch ($action) {
        case 'credentials':
            $result = Auth::attempt((string) ($_POST['login'] ?? ''), (string) ($_POST['password'] ?? ''));
            if (!$result['ok']) {
                keep_old(['login' => (string) ($_POST['login'] ?? '')]);
                flash('error', (string) $result['error']);
                redirect('login.php');
            }
            if (\DocVerify\Core\Otp::isLocked((int) $result['user']['user_id'], 'login')) {
                flash('error', 'Too many wrong codes. Please try again later.');
                redirect('login.php');
            }
            if (Auth::beginChallenge($result['user'])) {
                flash('info', 'We emailed you a 6-digit one-time password.');
            } else {
                flash('error', 'We could not send the code. Please use "Resend OTP" to try again.');
            }
            redirect('login.php');
            // no break (redirect exits)

        case 'verify':
            $code = implode('', array_map(
                static fn ($v) => preg_replace('/\D/', '', (string) $v),
                (array) ($_POST['otp'] ?? [])
            ));
            $result = Auth::verifyChallenge($code);
            if (!$result['ok']) {
                flash('error', (string) $result['error']);
                redirect('login.php');
            }
            flash('info', 'Welcome back, ' . Auth::name() . '.');
            redirect('dashboard.php');

        case 'resend':
            $result = Auth::resendChallenge();
            flash($result['ok'] ? 'info' : 'error', $result['ok'] ? 'A new code is on its way.' : (string) $result['error']);
            redirect('login.php');

        case 'cancel':
            Auth::cancelChallenge();
            redirect('login.php');
    }
}

$otpStep   = Auth::pendingUserId() !== null;
$loginVal  = (string) old('login');
clear_old();

View::open('Sign in', '');
?>
<section class="auth-wrap">
  <div class="auth-card">
    <div class="head">
      <span class="eyebrow">Secure access</span>
      <h1>Sign in to DocVerify</h1>
      <p>Two-factor authentication — password plus a one-time code sent to your email.</p>
    </div>

    <?php if ($otpStep && !empty($_SESSION["demo_mail"])): ?><p><strong><?= e(strtok($_SESSION["demo_mail"], "\r\n")) ?></strong></p><?php endif; ?>
    <div class="stepper">
      <div class="s<?= $otpStep ? '' : ' on' ?>"><i>1</i> Credentials</div>
      <div class="s<?= $otpStep ? ' on' : '' ?>"><i>2</i> Verify OTP</div>
    </div>

    <?php if (!$otpStep): ?>
      <!-- STEP 1 — credentials -->
      <form method="post" action="<?= e(url('login.php')) ?>" novalidate>
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="credentials">

        <div class="field">
          <label for="login">Username or email</label>
          <input id="login" name="login" type="text" placeholder="e.g. employer01"
                 value="<?= e($loginVal) ?>" autocomplete="username" required>
        </div>
        <div class="field">
          <label for="password">Password</label>
          <input id="password" name="password" type="password" placeholder="••••••••" autocomplete="current-password" required>
          <div class="hint">Passwords are verified against a salted hash — never stored in plain text.</div>
        </div>

        <button type="submit" class="btn btn-primary btn-block">
          Continue
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>
        </button>
      </form>

    <?php else: ?>
      <!-- STEP 2 — one-time password -->
      <div class="note u-margin-bottom-22px">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg>
        <?php if ($_SESSION['pending_login']['sent'] ?? true):
            // Time left on the code already sent, so a page reload does not restart the countdown.
            $left = max(0, (int) config('security.otp_ttl', 300)
                - (time() - (int) ($_SESSION['pending_login']['last_sent'] ?? time())));
        ?>
        <span>We sent a 6-digit code to your registered email. It expires in
          <span class="otp-timer" id="otpTimer" data-ttl="<?= $left ?>"><?= sprintf('%02d:%02d', intdiv($left, 60), $left % 60) ?></span>.</span>
        <?php else: ?>
        <span>The code has not been sent yet.</span>
        <?php endif; ?>
      </div>

      <form method="post" action="<?= e(url('login.php')) ?>" novalidate>
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="verify">

        <div class="field">
          <label>One-time password</label>
          <div class="otp" data-otp>
            <?php for ($i = 0; $i < (int) config('security.otp_length', 6); $i++): ?>
              <input type="text" name="otp[]" inputmode="numeric" maxlength="1" pattern="\d" autocomplete="one-time-code" aria-label="Digit <?= $i + 1 ?>">
            <?php endfor; ?>
          </div>
        </div>

        <button type="submit" class="btn btn-primary btn-block">Verify &amp; sign in</button>
      </form>

      <form class="u-display-inline" method="post" action="<?= e(url('login.php')) ?>">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="cancel">
        <button type="submit" class="btn btn-ghost btn-block u-margin-top-12px">Back to credentials</button>
      </form>

      <div class="auth-foot">
        Didn't get the code?
        <form class="u-display-inline" method="post" action="<?= e(url('login.php')) ?>">
          <?= csrf_field() ?>
          <input type="hidden" name="action" value="resend">
          <button type="submit" class="link-btn">Resend OTP</button>
        </form>
      </div>
    <?php endif; ?>

    <div class="auth-foot">No account yet? <a href="<?= e(url('register.php')) ?>">Create one</a></div>
  </div>
</section>

<script src="<?= e(url('assets/login.js')) ?>"></script>
<?php
View::close();

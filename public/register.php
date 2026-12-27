<?php
declare(strict_types=1);

/**
 * Registration (FR2, FR3, FR4).
 *
 *  - full name, email, username, password + confirmation and role,
 *  - unique email and username (checked against the live database),
 *  - password strength rules and a salted bcrypt hash (Security::hashPassword),
 *  - on success the account is created and the user is asked to sign in.
 *
 * Uses the Post/Redirect/Get pattern so a refresh never re-submits the form.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Audit;
use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Core\Security;
use DocVerify\Core\Validator;
use DocVerify\Core\View;

if (Auth::check()) {
    redirect('dashboard.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    Security::requireCsrf($_POST['_token'] ?? null);

    $existing = [
        'emails'    => array_map(static fn ($r) => strtolower((string) $r['email']),    (array) Database::all('SELECT email    FROM users')),
        'usernames' => array_map(static fn ($r) => strtolower((string) $r['username']), (array) Database::all('SELECT username FROM users')),
    ];

    $errors = Validator::registration($_POST, $existing);

    if ($errors) {
        $_SESSION['_reg_errors'] = $errors;
        // Never keep passwords in the session.
        $_SESSION['_reg_old']    = array_diff_key($_POST, ['password' => 1, 'confirm' => 1, '_token' => 1]);
        flash('error', 'Please correct the highlighted fields and try again.');
        redirect('register.php');
    }

    $roleId = (int) Database::value(
        'SELECT role_id FROM roles WHERE role_name = :r',
        [':r' => (string) $_POST['role']]
    );

    $userId = Database::insert(
        'INSERT INTO users (full_name, email, username, password_hash, role_id, status)
         VALUES (:name, :email, :username, :hash, :role, :status)',
        [
            ':name'     => trim((string) $_POST['full_name']),
            ':email'    => trim((string) $_POST['email']),
            ':username' => trim((string) $_POST['username']),
            ':hash'     => Security::hashPassword((string) $_POST['password']),
            ':role'     => $roleId,
            ':status'   => 'active',
        ]
    );

    Audit::log($userId, 'Account registered', 'user', (string) $userId);

    flash('info', 'Your account has been created. Please sign in.');
    redirect('login.php');
}

/* ---- render (values/errors survive a failed post via the session) ------- */
$errors    = $_SESSION['_reg_errors'] ?? [];
$submitted = $_SESSION['_reg_old'] ?? [];
unset($_SESSION['_reg_errors'], $_SESSION['_reg_old']);

View::open('Create account', '');
?>
<section class="auth-wrap">
  <div class="auth-card">
    <div class="head">
      <span class="eyebrow">Get started</span>
      <h1>Create your account</h1>
      <p>Register with your full name, email, username and password, and choose your role.</p>
    </div>

    <form id="registerForm" method="post" action="<?= e(url('register.php')) ?>" novalidate>
      <?= csrf_field() ?>

      <div class="field<?= isset($errors['full_name']) ? ' is-error' : '' ?>">
        <label for="full_name">Full name</label>
        <input id="full_name" name="full_name" type="text" placeholder="e.g. Abebe Kebede"
               value="<?= e((string) ($submitted['full_name'] ?? '')) ?>" autocomplete="name">
        <?php if (isset($errors['full_name'])): ?><div class="field-error"><?= e($errors['full_name']) ?></div><?php endif; ?>
      </div>

      <div class="field<?= isset($errors['email']) ? ' is-error' : '' ?>">
        <label for="email">Email address</label>
        <input id="email" name="email" type="email" placeholder="you@example.com"
               value="<?= e((string) ($submitted['email'] ?? '')) ?>" autocomplete="email">
        <div class="hint">Used to deliver your one-time passwords.</div>
        <?php if (isset($errors['email'])): ?><div class="field-error"><?= e($errors['email']) ?></div><?php endif; ?>
      </div>

      <div class="field<?= isset($errors['username']) ? ' is-error' : '' ?>">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" placeholder="Choose a unique username"
               value="<?= e((string) ($submitted['username'] ?? '')) ?>" autocomplete="username">
        <?php if (isset($errors['username'])): ?><div class="field-error"><?= e($errors['username']) ?></div><?php endif; ?>
      </div>

      <div class="grid-2">
        <div class="field<?= isset($errors['password']) ? ' is-error' : '' ?>">
          <label for="password">Password</label>
          <input id="password" name="password" type="password" placeholder="••••••••" autocomplete="new-password">
          <?php if (isset($errors['password'])): ?><div class="field-error"><?= e($errors['password']) ?></div><?php endif; ?>
        </div>
        <div class="field<?= isset($errors['confirm']) ? ' is-error' : '' ?>">
          <label for="confirm">Confirm password</label>
          <input id="confirm" name="confirm" type="password" placeholder="••••••••" autocomplete="new-password">
          <?php if (isset($errors['confirm'])): ?><div class="field-error"><?= e($errors['confirm']) ?></div><?php endif; ?>
        </div>
      </div>
      <div class="hint u-margin-8px-0-16px">At least 8 characters with a letter and a number.</div>

      <div class="field<?= isset($errors['role']) ? ' is-error' : '' ?>">
        <label for="role">Role</label>
        <select id="role" name="role">
          <?php
          $roleLabels = [
              'Applicant'     => 'Applicant / Student',
              'Verifier'      => 'Verifier (Employer)',
              'Officer'       => 'Institution Officer',
              'Administrator' => 'Administrator',
          ];
          $selected = (string) ($submitted['role'] ?? 'Applicant');
          foreach ((array) config('public_roles', []) as $roleName):
              ?>
            <option value="<?= e($roleName) ?>"<?= $selected === $roleName ? ' selected' : '' ?>>
              <?= e($roleLabels[$roleName] ?? $roleName) ?>
            </option>
          <?php endforeach; ?>
        </select>
        <?php if (isset($errors['role'])): ?><div class="field-error"><?= e($errors['role']) ?></div><?php endif; ?>
      </div>

      <button type="submit" class="btn btn-primary btn-block">Create account</button>
    </form>

    <div class="auth-foot">Already registered? <a href="<?= e(url('login.php')) ?>">Sign in</a></div>
  </div>
</section>
<?php
View::close();

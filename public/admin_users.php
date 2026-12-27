<?php
declare(strict_types=1);

/**
 * User & role administration (FR5, FR6, FR36).
 *
 * Administrators can activate/deactivate accounts and change a user's role.
 * Every change is written to the audit trail.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Audit;
use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Core\Security;
use DocVerify\Core\View;

Auth::requireRole('Administrator');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    Security::requireCsrf($_POST['_token'] ?? null);

    $action = (string) ($_POST['action'] ?? '');
    $userId = (int) ($_POST['user_id'] ?? 0);
    $target = $userId > 0
        ? Database::one('SELECT u.*, r.role_name FROM users u JOIN roles r ON r.role_id = u.role_id WHERE u.user_id = :id', [':id' => $userId])
        : null;

    if ($target === null) {
        flash('error', 'That user does not exist.');
        redirect('admin_users.php');
    }

    if ($action === 'set_status') {
        $status = (string) ($_POST['status'] ?? '');
        if (!in_array($status, ['active', 'inactive'], true)) {
            flash('error', 'Invalid status.');
        } elseif ($userId === Auth::id() && $status === 'inactive') {
            flash('error', 'You cannot deactivate your own account.');
        } else {
            Database::exec('UPDATE users SET status = :s WHERE user_id = :id', [':s' => $status, ':id' => $userId]);
            Audit::log(Auth::id(), "Set account {$target['username']} to {$status}", 'user', (string) $userId);
            flash('info', "Account {$target['username']} is now {$status}.");
        }
    } elseif ($action === 'set_role') {
        $roleName = (string) ($_POST['role'] ?? '');
        $roleId   = (int) Database::value('SELECT role_id FROM roles WHERE role_name = :r', [':r' => $roleName]);
        if ($roleId === 0) {
            flash('error', 'Invalid role.');
        } elseif ($userId === Auth::id()) {
            flash('error', 'You cannot change your own role.');
        } else {
            Database::exec('UPDATE users SET role_id = :r WHERE user_id = :id', [':r' => $roleId, ':id' => $userId]);
            Audit::log(Auth::id(), "Changed role of {$target['username']} to {$roleName}", 'user', (string) $userId);
            flash('info', "{$target['username']} is now a {$roleName}.");
        }
    }

    redirect('admin_users.php');
}

$users = Database::all(
    'SELECT u.user_id, u.full_name, u.username, u.email, u.status, r.role_name
       FROM users u JOIN roles r ON r.role_id = u.role_id
      ORDER BY u.full_name'
);
$roles = array_keys((array) config('roles', []));

View::open('Users & roles', 'admin');
?>
<div class="wrap page-head">
  <div class="crumbs"><a href="<?= e(url('index.php')) ?>">Home</a><span>/</span><a href="<?= e(url('dashboard.php')) ?>">Dashboard</a><span>/</span>Users</div>
  <h1>Users &amp; <span class="grad-text">roles</span></h1>
  <p class="sub">Activate or deactivate accounts and assign roles. Every change is audited.</p>
</div>

<section class="section u-padding-top-44px">
  <div class="wrap">
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr><th>Name</th><th>Username</th><th>Email</th><th>Role</th><th class="r">Status</th><th class="r">Actions</th></tr>
        </thead>
        <tbody>
          <?php foreach ($users as $u): ?>
            <tr>
              <td><?= e((string) $u['full_name']) ?></td>
              <td><?= e((string) $u['username']) ?></td>
              <td><?= e((string) $u['email']) ?></td>
              <td>
                <?php if ((int) $u['user_id'] === Auth::id()): ?>
                  <?= e((string) $u['role_name']) ?> (you)
                <?php else: ?>
                <form method="post" action="<?= e(url('admin_users.php')) ?>" class="row-actions">
                  <?= csrf_field() ?>
                  <input type="hidden" name="action" value="set_role">
                  <input type="hidden" name="user_id" value="<?= (int) $u['user_id'] ?>">
                  <select name="role">
                    <?php foreach ($roles as $roleName): ?>
                      <option value="<?= e($roleName) ?>"<?= $u['role_name'] === $roleName ? ' selected' : '' ?>><?= e($roleName) ?></option>
                    <?php endforeach; ?>
                  </select>
                  <button type="submit" class="btn btn-sm">Set</button>
                </form>
                <?php endif; ?>
              </td>
              <td class="r"><?= e((string) $u['status']) ?></td>
              <td class="r">
                <?php if ((int) $u['user_id'] === Auth::id()): ?>
                  —
                <?php else: ?>
                <form method="post" action="<?= e(url('admin_users.php')) ?>" class="row-actions">
                  <?= csrf_field() ?>
                  <input type="hidden" name="action" value="set_status">
                  <input type="hidden" name="user_id" value="<?= (int) $u['user_id'] ?>">
                  <input type="hidden" name="status" value="<?= $u['status'] === 'active' ? 'inactive' : 'active' ?>">
                  <button type="submit" class="btn btn-sm <?= $u['status'] === 'active' ? 'bad' : 'ok' ?>">
                    <?= $u['status'] === 'active' ? 'Deactivate' : 'Activate' ?>
                  </button>
                </form>
                <?php endif; ?>
              </td>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>
</section>
<?php
View::close();

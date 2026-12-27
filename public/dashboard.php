<?php
declare(strict_types=1);

/**
 * Role-based dashboard (FR5, FR30-FR36).
 *
 * Tabs are shown according to the signed-in user's role:
 *   Applicant / Verifier      -> Overview, Verification history
 *   Officer                   -> + Pending cases (record status management)
 *   Administrator             -> + Users & roles, Audit log
 *
 * Officers and administrators can review pending verification requests.
 * Issuer records are maintained on their respective issuer systems.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Audit;
use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Core\Security;
use DocVerify\Core\View;

Auth::requireLogin('login.php');

$role   = Auth::role();
$seeAll = Auth::hasRole(['Officer', 'Administrator']);

/* ---- KPI counters (scoped to the user unless officer/admin) ------------ */
$scope = $seeAll ? '' : ' AND requester_user_id = :uid';
$args  = $seeAll ? [] : [':uid' => Auth::id()];

$count = static function (string $where) use ($scope, $args): int {
    return (int) Database::value('SELECT COUNT(*) FROM verification_requests WHERE 1=1' . $scope . $where, $args);
};
$kpis = [
    'Total verifications' => ['value' => $count(''), 'kind' => 'info'],
    'Verified'            => ['value' => $count(" AND overall_status = 'VERIFIED'"), 'kind' => 'ok'],
    'Invalid'             => ['value' => $count(" AND overall_status = 'INVALID'"), 'kind' => 'bad'],
    'Needs attention'     => ['value' => $count(" AND overall_status IN ('PENDING','UNABLE TO VERIFY','REVOKED','SUPERSEDED')"), 'kind' => 'warn'],
];

/* ---- recent verifications (overview) ----------------------------------- */
$recent = Database::all(
    'SELECT vr.request_id, vr.document_reference, vr.overall_status, vr.request_date,
            vr.document_type AS type_name, vr.domain
       FROM verification_requests vr
      WHERE 1=1' . $scope . '
      ORDER BY vr.request_date DESC LIMIT 6',
    $args
);

/* ---- history (search + status filter) ---------------------------------- */
$q        = trim((string) ($_GET['q'] ?? ''));
$status   = trim((string) ($_GET['status'] ?? ''));
$where    = '';
$hArgs    = $args;
if ($status !== '') {
    $where .= ' AND vr.overall_status = :status';
    $hArgs[':status'] = $status;
}
if ($q !== '') {
    $where .= ' AND (vr.document_reference LIKE :q1 OR vr.document_type LIKE :q2 OR vr.issuer_name LIKE :q3)';
    $like = '%' . $q . '%';
    $hArgs[':q1'] = $like;
    $hArgs[':q2'] = $like;
    $hArgs[':q3'] = $like;
}
$history = Database::all(
    'SELECT vr.request_id, vr.document_reference, vr.overall_status, vr.purpose, vr.request_date,
            vr.document_type AS type_name, vr.domain, vr.issuer_name AS institution, vr.source_host
       FROM verification_requests vr
      WHERE 1=1' . $scope . $where . '
      ORDER BY vr.request_date DESC LIMIT 200',
    $hArgs
);

/* ---- cases awaiting a verification outcome --------------------------- */
$pending = [];
if (Auth::hasRole(['Officer', 'Administrator'])) {
    $pending = Database::all(
        "SELECT vr.request_id, vr.document_reference AS reference, vr.issuer_name AS organization,
                JSON_UNQUOTE(JSON_EXTRACT(vr.submitted_fields, '$.holder_name')) AS holder,
                vr.overall_status AS status
           FROM verification_requests vr
           LEFT JOIN document_reviews dr ON dr.request_id = vr.request_id
          WHERE vr.overall_status IN ('PENDING','UNABLE TO VERIFY')
            AND (dr.decision IS NULL OR dr.decision NOT IN ('MATCHES','DIFFERENCES'))
          ORDER BY vr.request_date DESC LIMIT 200"
    );
}

/* ---- users & audit (administrator only) -------------------------------- */
$users = [];
$audit = [];
if (Auth::hasRole('Administrator')) {
    $users = Database::all(
        'SELECT u.user_id, u.full_name, u.username, u.email, u.status, r.role_name
           FROM users u JOIN roles r ON r.role_id = u.role_id
          ORDER BY u.full_name'
    );
    $audit = Database::all(
        'SELECT a.log_id, a.action, a.entity_type, a.entity_id, a.ip_address, a.created_at, u.username
           FROM audit_logs a LEFT JOIN users u ON u.user_id = a.user_id
          ORDER BY a.log_id DESC LIMIT 100'
    );
}

$tabs = [
    'overview' => ['Overview',                   true],
    'history'  => ['Verification history',       true],
    'pending'  => ['Pending cases',              Auth::hasRole(['Officer', 'Administrator'])],
    'users'    => ['Users & roles',              Auth::hasRole('Administrator')],
    'audit'    => ['Audit log',                  Auth::hasRole('Administrator')],
];

View::open('Dashboard', 'dashboard');
?>
<div class="wrap page-head">
  <div class="crumbs"><a href="<?= e(url('index.php')) ?>">Home</a><span>/</span>Dashboard</div>
  <h1>Verification <span class="grad-text">dashboard</span></h1>
  <p class="sub">Role-based workspace — the tabs below reflect your role: <b><?= e($role) ?></b>.</p>
  <p class="signed-in u-margin-top-10px">Signed in as <b><?= e(Auth::name()) ?></b> · <?= e($role) ?></p>
</div>

<section class="section u-padding-top-44px">
  <div class="wrap">
    <div class="kpis u-margin-bottom-40px">
      <?php foreach ($kpis as $label => $kpi): ?>
        <div class="kpi <?= e($kpi['kind']) ?>"><span><?= e($label) ?></span><b><?= (int) $kpi['value'] ?></b></div>
      <?php endforeach; ?>
    </div>

    <div data-tabs>
      <div class="tabs" role="tablist">
        <?php $first = true; foreach ($tabs as $key => [$label, $allowed]): if (!$allowed) continue; ?>
          <button class="tab<?= $first ? ' on' : '' ?>" data-tab="<?= e($key) ?>" type="button"><?= e($label) ?></button>
          <?php $first = false; ?>
        <?php endforeach; ?>
      </div>

      <!-- OVERVIEW -->
      <div data-panel="overview">
        <div class="detail-grid u-margin-top-0">
          <div class="box">
            <h3>Recent verifications</h3>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Reference</th><th>Domain</th><th class="r">Status</th></tr></thead>
                <tbody>
                  <?php if (!$recent): ?>
                    <tr><td colspan="3" class="empty">No verifications yet.</td></tr>
                  <?php else: foreach ($recent as $r): ?>
                    <tr>
                      <td><a href="<?= e(url('result.php?id=' . (int) $r['request_id'])) ?>"><?= e($r['document_reference'] ?: '(file only)') ?></a></td>
                      <td><?= e((string) ($r['domain'] ?? '—')) ?></td>
                      <td class="r"><?= View::statusBadge((string) $r['overall_status']) ?></td>
                    </tr>
                  <?php endforeach; endif; ?>
                </tbody>
              </table>
            </div>
          </div>
          <div class="box">
            <h3>Quick actions</h3>
            <div class="tips">
              <a class="tip" href="<?= e(url('verify.php')) ?>"><div><b>New verification</b><p>Submit a document for verification.</p></div></a>
              <a class="tip" href="<?= e(url('export_csv.php')) ?>"><div><b>Export history (CSV)</b><p>Download the records you can see.</p></div></a>
            </div>
          </div>
        </div>
      </div>

      <!-- HISTORY -->
      <div data-panel="history" class="panel-hidden">
        <form class="filters" method="get" action="<?= e(url('dashboard.php')) ?>">
          <input type="search" name="q" value="<?= e($q) ?>" placeholder="Search by reference, type or institution…">
          <select name="status">
            <?php
            $statuses = ['', 'VERIFIED', 'PENDING', 'INVALID', 'UNABLE TO VERIFY', 'REVOKED', 'SUPERSEDED'];
            foreach ($statuses as $s):
                $label = $s === '' ? 'All statuses' : ucfirst(strtolower($s));
                ?>
              <option value="<?= e($s) ?>"<?= $status === $s ? ' selected' : '' ?>><?= e($label) ?></option>
            <?php endforeach; ?>
          </select>
          <button type="submit" class="btn btn-ghost btn-sm">Filter</button>
        </form>

        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Reference</th><th>Document type</th><th>Domain</th><th>Source server</th><th>Purpose</th><th class="r">Status</th></tr></thead>
            <tbody>
              <?php if (!$history): ?>
                <tr><td colspan="6" class="empty">No matching records.</td></tr>
              <?php else: foreach ($history as $h): ?>
                <tr>
                  <td><a href="<?= e(url('result.php?id=' . (int) $h['request_id'])) ?>"><?= e($h['document_reference'] ?: '(file only)') ?></a></td>
                  <td><?= e((string) ($h['type_name'] ?? '—')) ?></td>
                  <td><?= e((string) ($h['domain'] ?? '—')) ?></td>
                  <td><?= e((string) ($h['source_host'] ?? '—')) ?></td>
                  <td><?= e((string) ($h['purpose'] ?? '—')) ?></td>
                  <td class="r"><?= View::statusBadge((string) $h['overall_status']) ?></td>
                </tr>
              <?php endforeach; endif; ?>
            </tbody>
          </table>
        </div>
      </div>

      <?php if (Auth::hasRole(['Officer', 'Administrator'])): ?>
      <!-- PENDING CASES -->
      <div data-panel="pending" class="panel-hidden">
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Reference</th><th>Holder</th><th>Issuing organization</th><th class="r">Status</th></tr></thead>
            <tbody>
              <?php if (!$pending): ?>
                <tr><td colspan="4" class="empty">No cases need attention.</td></tr>
              <?php else: foreach ($pending as $p): ?>
                <tr>
                  <td><a href="<?= e(url('result.php?id=' . (int) $p['request_id'])) ?>"><?= e((string) ($p['reference'] ?? '(file only)')) ?></a></td>
                  <td><?= e((string) ($p['holder'] ?? '')) ?></td>
                  <td><?= e((string) ($p['organization'] ?? '')) ?></td>
                  <td class="r"><?= View::statusBadge((string) $p['status']) ?></td>
                </tr>
              <?php endforeach; endif; ?>
            </tbody>
          </table>
        </div>
      </div>
      <?php endif; ?>

      <?php if (Auth::hasRole('Administrator')): ?>
      <!-- USERS & ROLES -->
      <div data-panel="users" class="panel-hidden">
        <div class="toolbar">
          <span class="grow"></span>
          <a href="<?= e(url('admin_users.php')) ?>" class="btn btn-primary btn-sm">Manage users</a>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Name</th><th>Username</th><th>Role</th><th class="r">Status</th></tr></thead>
            <tbody>
              <?php foreach ($users as $u): ?>
                <tr>
                  <td><?= e((string) $u['full_name']) ?></td>
                  <td><?= e((string) $u['username']) ?></td>
                  <td><?= e((string) $u['role_name']) ?></td>
                  <td class="r"><?= e((string) $u['status']) ?></td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
      </div>

      <!-- AUDIT -->
      <div data-panel="audit" class="panel-hidden">
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Time</th><th>User</th><th>Action</th><th class="r">IP address</th></tr></thead>
            <tbody>
              <?php if (!$audit): ?>
                <tr><td colspan="4" class="empty">The audit log is empty.</td></tr>
              <?php else: foreach ($audit as $a): ?>
                <tr>
                  <td><?= e(date('d M Y H:i', (int) strtotime((string) $a['created_at']))) ?></td>
                  <td><?= e((string) ($a['username'] ?? 'system')) ?></td>
                  <td><?= e((string) $a['action']) ?></td>
                  <td class="r"><?= e((string) ($a['ip_address'] ?? '—')) ?></td>
                </tr>
              <?php endforeach; endif; ?>
            </tbody>
          </table>
        </div>
      </div>
      <?php endif; ?>
    </div>
  </div>
</section>

<script src="<?= e(url('assets/dashboard.js')) ?>"></script>
<?php
View::close();

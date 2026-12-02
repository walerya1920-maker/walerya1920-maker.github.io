<?php
/* Parametric Interior — вход команды.
   PIN хранятся только в виде хэшей в закрытой папке рядом с сайтом (вне публичной директории). */
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function out(array $a, int $code = 200): void { http_response_code($code); echo json_encode($a, JSON_UNESCAPED_UNICODE); exit; }

if ($_SERVER['REQUEST_METHOD'] !== 'POST') out(['ok' => false, 'err' => 'POST only'], 405);
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowed = ['https://int.parametricpro.kz', 'https://www.int.parametricpro.kz'];
if ($origin !== '' && !in_array($origin, $allowed, true) && !preg_match('#^http://(localhost|127\.0\.0\.1)(:\d+)?$#', $origin)) out(['ok' => false, 'err' => 'Доступ запрещён'], 403);

$in = json_decode((string)file_get_contents('php://input'), true);
if (!is_array($in)) out(['ok' => false, 'err' => 'Неверный запрос'], 400);
$a = (string)($in['a'] ?? '');

$dir = getenv('PI_TEAM_DIR') ?: dirname(__DIR__, 2) . '/private/pi-team';
if (!is_dir($dir) && !@mkdir($dir, 0700, true)) out(['ok' => false, 'err' => 'Хранилище недоступно'], 500);
$file = $dir . '/team.json';
$lock = fopen($dir . '/team.lock', 'c');
flock($lock, LOCK_EX);

$now = time();
$D = is_file($file) ? json_decode((string)file_get_contents($file), true) : null;
if (!is_array($D) || empty($D['users'])) {
  $D = ['users' => [
    ['id' => 'owner', 'role' => 'owner', 'first' => 'Валерия', 'title' => 'владелец', 'contracts' => true, 'hash' => password_hash('0000', PASSWORD_DEFAULT), 'must' => true],
    ['id' => 'a1', 'role' => 'admin', 'first' => '', 'title' => '', 'contracts' => false, 'hash' => null, 'must' => true],
    ['id' => 's1', 'role' => 'smm', 'first' => '', 'title' => '', 'contracts' => false, 'hash' => null, 'must' => true],
    ['id' => 'w1', 'role' => 'staff', 'first' => '', 'title' => '', 'contracts' => false, 'hash' => null, 'must' => true],
  ], 'sessions' => [], 'fails' => []];
}
foreach ($D['sessions'] as $k => $s) if (($s['exp'] ?? 0) < $now) unset($D['sessions'][$k]);
foreach ($D['fails'] as $k => $f) if ($now - ($f['t'] ?? 0) > 900) unset($D['fails'][$k]);

function store(array $D, string $file): void {
  $tmp = $file . '.tmp';
  file_put_contents($tmp, json_encode($D, JSON_UNESCAPED_UNICODE));
  @chmod($tmp, 0600);
  rename($tmp, $file);
}
function pub(array $u): array {
  return ['id' => $u['id'], 'role' => $u['role'], 'first' => $u['first'] ?? '', 'title' => $u['title'] ?? '', 'contracts' => !empty($u['contracts']), 'hasPin' => !empty($u['hash'])];
}
function all(array $D): array { return array_map('pub', $D['users']); }
function idx(array $D, string $id): int { foreach ($D['users'] as $i => $u) if ($u['id'] === $id) return $i; return -1; }
function okPin($p): bool { return is_string($p) && preg_match('/^\d{4,6}$/', $p) === 1; }
function clean($s, int $max = 60): string { return mb_substr(trim(preg_replace('/\s+/u', ' ', (string)$s)), 0, $max); }
function pinTaken(array $D, string $role, string $pin, string $exceptId): bool {
  foreach ($D['users'] as $u) {
    if ($u['id'] === $exceptId || empty($u['hash'])) continue;
    $same = $u['role'] === $role || (in_array($u['role'], ['smm', 'manager'], true) && in_array($role, ['smm', 'manager'], true));
    if ($same && password_verify($pin, $u['hash'])) return true;
  }
  return false;
}
function killSessions(array &$D, string $uid, string $keep = ''): void {
  foreach ($D['sessions'] as $k => $s) if ($s['uid'] === $uid && $k !== $keep) unset($D['sessions'][$k]);
}

$ipKey = 'ip:' . hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '') . '|pi');

if ($a === 'login') {
  $role = (string)($in['role'] ?? '');
  $pin = $in['pin'] ?? '';
  if (!in_array($role, ['owner', 'admin', 'smm', 'staff'], true) || !okPin($pin)) out(['ok' => false, 'err' => 'Неверный PIN для этой роли. Проверьте код и выбранную роль.']);
  $rKey = 'role:' . $role;
  if (($D['fails'][$ipKey]['n'] ?? 0) >= 8 || ($D['fails'][$rKey]['n'] ?? 0) >= 30) out(['ok' => false, 'err' => 'Слишком много неверных попыток. Подождите 15 минут.'], 429);
  $hit = -1;
  foreach ($D['users'] as $i => $u) {
    $roleOk = $u['role'] === $role || ($role === 'smm' && $u['role'] === 'manager');
    if ($roleOk && !empty($u['hash']) && password_verify($pin, $u['hash'])) { $hit = $i; break; }
  }
  if ($hit < 0) {
    foreach ([$ipKey, $rKey] as $k) $D['fails'][$k] = ['n' => ($D['fails'][$k]['n'] ?? 0) + 1, 't' => $now];
    store($D, $file);
    out(['ok' => false, 'err' => 'Неверный PIN для этой роли. Проверьте код и выбранную роль.']);
  }
  unset($D['fails'][$ipKey]);
  $token = bin2hex(random_bytes(24));
  $D['sessions'][hash('sha256', $token)] = ['uid' => $D['users'][$hit]['id'], 'exp' => $now + 30 * 86400];
  store($D, $file);
  out(['ok' => true, 'token' => $token, 'user' => pub($D['users'][$hit]), 'must' => !empty($D['users'][$hit]['must']), 'users' => all($D)]);
}

/* дальше — только с действующим входом */
$tk = (string)($in['token'] ?? '');
$sk = hash('sha256', $tk);
$sess = $tk !== '' ? ($D['sessions'][$sk] ?? null) : null;
$mi = $sess ? idx($D, $sess['uid']) : -1;
if ($mi < 0) out(['ok' => false, 'auth' => false, 'err' => 'Войдите заново'], 401);
$me = $D['users'][$mi];
$boss = in_array($me['role'], ['owner', 'admin'], true);

switch ($a) {
  case 'me':
    out(['ok' => true, 'user' => pub($me), 'must' => !empty($me['must']), 'users' => all($D)]);

  case 'logout':
    unset($D['sessions'][$sk]);
    store($D, $file);
    out(['ok' => true]);

  case 'setpin':
    $pin = $in['pin'] ?? '';
    if (!okPin($pin)) out(['ok' => false, 'err' => 'PIN — от 4 до 6 цифр']);
    if ($pin === '0000' || preg_match('/^(\d)\1+$/', $pin)) out(['ok' => false, 'err' => 'Слишком простой PIN, выберите другой']);
    if (pinTaken($D, $me['role'], $pin, $me['id'])) out(['ok' => false, 'err' => 'Такой PIN уже занят, выберите другой']);
    $D['users'][$mi]['hash'] = password_hash($pin, PASSWORD_DEFAULT);
    $D['users'][$mi]['must'] = false;
    killSessions($D, $me['id'], $sk);
    store($D, $file);
    out(['ok' => true]);

  case 'profile':
    $D['users'][$mi]['first'] = clean($in['first'] ?? '');
    $D['users'][$mi]['title'] = clean($in['title'] ?? '');
    store($D, $file);
    out(['ok' => true, 'users' => all($D)]);

  case 'save':
    if (!$boss) out(['ok' => false, 'err' => 'Нет доступа'], 403);
    $u = is_array($in['user'] ?? null) ? $in['user'] : [];
    $id = (string)($u['id'] ?? '');
    if (!preg_match('/^[A-Za-z0-9_-]{2,24}$/', $id)) out(['ok' => false, 'err' => 'Неверный сотрудник']);
    $i = idx($D, $id);
    $pin = $in['pin'] ?? null;
    if ($pin !== null && $pin !== '' && !okPin($pin)) out(['ok' => false, 'err' => 'PIN — от 4 до 6 цифр']);
    if ($i < 0) {
      $role = (string)($u['role'] ?? '');
      if (!in_array($role, ['admin', 'smm', 'staff'], true)) out(['ok' => false, 'err' => 'Неверная роль']);
      if (!okPin($pin)) out(['ok' => false, 'err' => 'Укажите PIN из 4–6 цифр']);
      $D['users'][] = ['id' => $id, 'role' => $role, 'first' => clean($u['first'] ?? ''), 'title' => clean($u['title'] ?? ''), 'contracts' => false, 'hash' => null, 'must' => true];
      $i = count($D['users']) - 1;
    } else {
      $t = $D['users'][$i];
      if ($t['role'] === 'owner' && $me['role'] !== 'owner') out(['ok' => false, 'err' => 'Нет доступа'], 403);
      if (array_key_exists('contracts', $u) && $t['role'] !== 'owner') {
        if ($me['role'] !== 'owner') out(['ok' => false, 'err' => 'Доступ к договорам выдаёт владелец'], 403);
        $D['users'][$i]['contracts'] = !empty($u['contracts']);
      }
      if (array_key_exists('first', $u)) $D['users'][$i]['first'] = clean($u['first']);
      if (array_key_exists('title', $u)) $D['users'][$i]['title'] = clean($u['title']);
    }
    if (okPin($pin)) {
      $t = $D['users'][$i];
      if (pinTaken($D, $t['role'], $pin, $t['id'])) out(['ok' => false, 'err' => 'Такой PIN уже занят, выберите другой']);
      $D['users'][$i]['hash'] = password_hash($pin, PASSWORD_DEFAULT);
      $D['users'][$i]['must'] = $t['id'] !== $me['id'];
      killSessions($D, $t['id'], $t['id'] === $me['id'] ? $sk : '');
    }
    store($D, $file);
    out(['ok' => true, 'users' => all($D)]);

  case 'del':
    if (!$boss) out(['ok' => false, 'err' => 'Нет доступа'], 403);
    $i = idx($D, (string)($in['id'] ?? ''));
    if ($i < 0) out(['ok' => true, 'users' => all($D)]);
    if ($D['users'][$i]['role'] === 'owner' || $D['users'][$i]['id'] === $me['id']) out(['ok' => false, 'err' => 'Этого пользователя удалить нельзя']);
    killSessions($D, $D['users'][$i]['id']);
    array_splice($D['users'], $i, 1);
    store($D, $file);
    out(['ok' => true, 'users' => all($D)]);
}
out(['ok' => false, 'err' => 'Неизвестное действие'], 400);

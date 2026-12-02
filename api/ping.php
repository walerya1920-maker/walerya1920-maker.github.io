<?php
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
$home = dirname(__DIR__, 2);
echo json_encode([
  'ok' => true,
  'php' => PHP_VERSION,
  'docroot_parent_writable' => is_writable(dirname(__DIR__, 2)),
  'parent' => basename($home),
  'ext' => ['sodium' => function_exists('sodium_crypto_pwhash_str'), 'password_hash' => function_exists('password_hash')],
]);

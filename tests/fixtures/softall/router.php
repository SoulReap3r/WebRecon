<?php $p = $_SERVER['REQUEST_URI']; $path = parse_url($p, PHP_URL_PATH);
$file = __DIR__ . $path; if ($path !== '/' && is_file($file)) return false;
if (is_dir($file) && is_file($file . '/index.php')) { include $file . '/index.php'; return true; }
include __DIR__ . '/index.php';

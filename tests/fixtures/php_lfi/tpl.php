<?php $n = $_GET['name'] ?? '';
if (preg_match('/^\{\{(\d+)\*(\d+)\}\}$/', $n, $m)) { $n = (string)((int)$m[1] * (int)$m[2]); } else { $n = htmlspecialchars($n); }
echo "<h2>Hello $n</h2>";

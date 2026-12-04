<?php $a = (int)($_GET['a'] ?? 0); $b = (int)($_GET['b'] ?? 0); $c = (int)($_GET['c'] ?? 0);
echo "<h2>Report</h2><p>Totals: " . ($a + $b + $c) . "</p>";

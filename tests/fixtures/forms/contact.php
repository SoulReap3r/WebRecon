<?php include 'header.php'; $n = $_POST['name'] ?? '';
if (preg_match('/^\{\{(\d+)\*(\d+)\}\}$/', $n, $m)) { $n = (string)((int)$m[1] * (int)$m[2]); } else { $n = htmlspecialchars($n); }
if ($n !== '') echo "<p>Thanks, $n</p>"; ?>
<form method="post"><input type="text" name="name"><textarea name="message"></textarea><input type="submit" value="Send"></form>

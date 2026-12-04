<?php include 'header.php'; $h = $_POST['host'] ?? '';
if ($h !== '') echo "<pre>PING " . htmlspecialchars($h) . " (unreachable)</pre>"; ?>
<form method="post" action="tools.php"><input type="text" name="host" placeholder="host to ping"><input type="submit" value="Ping"></form>

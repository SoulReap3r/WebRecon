<!doctype html><html><body><h1>Fixture: cmdi_sim</h1><a href="status.php?x=1">status</a>
<?php $h = $_POST['host'] ?? '';
if ($h !== '') { $out = "PING " . htmlspecialchars($h);
  if (preg_match('/;\s*echo\s+(\S+)/', $h, $m)) { $out .= "\n" . str_replace('$()', '', $m[1]); }   // simulated: what a shell would print
  echo "<pre>$out</pre>"; } ?>
<form method="post"><input type="text" name="host"><input type="submit" value="Ping"></form></body></html>

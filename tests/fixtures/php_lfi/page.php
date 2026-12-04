<?php $f = $_GET['file'] ?? 'home'; echo "<h2>page</h2><pre>"; @include("/usr/share/" . $f); echo "</pre>";

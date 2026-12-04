<?php $id = $_GET['id'] ?? '';
if (strpos($id, "'") !== false) { http_response_code(500); echo "<h1>Server Error</h1>"; exit; }
echo "<h2>Record " . htmlspecialchars($id) . "</h2>";

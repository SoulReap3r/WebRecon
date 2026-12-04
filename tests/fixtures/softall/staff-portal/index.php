<h1>Staff portal</h1><form method="post" action="/staff-portal/"><input type="text" name="username"><input type="password" name="password"><input type="submit"></form>
<?php $u = $_POST['username'] ?? ''; if (strpos($u, "'") !== false) echo "<p>Warning: mysql_fetch_array() expects parameter 1</p>"; ?>

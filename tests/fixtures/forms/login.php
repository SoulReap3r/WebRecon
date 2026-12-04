<?php include 'header.php'; $u = $_POST['username'] ?? '';
if (strpos($u, "'") !== false) echo "<p>You have an error in your SQL syntax; check the manual</p>";
elseif ($u !== '') echo "<p>Login failed</p>"; ?>
<form method="post" action="login.php"><input type="text" name="username"><input type="password" name="password"><input type="submit" value="Login"></form>

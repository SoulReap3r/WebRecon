<?php $id = (int)($_GET['id'] ?? 1); ?>
<!doctype html><html><body><h1>Fixture: repeat</h1><p>Record <?php echo $id; ?> of 12. Nothing here is vulnerable.</p>
<?php for ($i = 1; $i <= 12; $i++) echo "<a href=\"/index.php?id=$i\">record $i</a> "; ?>
</body></html>

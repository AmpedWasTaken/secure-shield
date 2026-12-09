<?php
declare(strict_types=1);
require __DIR__ . '/src/SafeDatabase.php';
$pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$pdo->exec('CREATE TABLE customers (name TEXT)');
$db = new SecureShield\SafeDatabase($pdo, [
    'insert' => ['sql' => 'INSERT INTO customers (name) VALUES (?)', 'parameterCount' => 1],
    'find' => ['sql' => 'SELECT name FROM customers WHERE name = ?', 'parameterCount' => 1],
]);
$name = "O'Connor";
$db->execute('insert', [$name]);
if ($db->execute('find', [$name])->fetchColumn() !== $name) {
    throw new RuntimeException('Parameter binding failed');
}
try {
    $db->execute('missing', []);
    throw new RuntimeException('Unregistered statement accepted');
} catch (InvalidArgumentException $expected) {}

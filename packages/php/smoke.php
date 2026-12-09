<?php
declare(strict_types=1);
require __DIR__ . '/src/Shield.php';
$shield = new SecureShield\Shield($argv[1]);
$cases = [
    [['q' => 'hello'], null],
    [['q' => '<script>alert(1)</script>'], 'XSS'],
    [['q' => "' OR 1=1 -- "], 'SQL_INJECTION'],
    [['q' => str_repeat('a', 8193)], 'INSPECTION_LIMIT_EXCEEDED'],
    [['constructor' => 'hello'], 'UNSAFE_OBJECT_KEY'],
];
foreach ($cases as [$fields, $expected]) {
    if ($shield->inspect($fields) !== $expected) {
        throw new RuntimeException('Unexpected inspection result');
    }
}

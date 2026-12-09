<?php
declare(strict_types=1);

namespace SecureShield;

final class SafeDatabase
{
    /** @var array<string, array{sql: string, parameterCount: int}> */
    private array $statements = [];

    /** Register static developer-owned SQL containing positional placeholders only. */
    public function __construct(private \PDO $pdo, array $statements)
    {
        if ($pdo->getAttribute(\PDO::ATTR_ERRMODE) !== \PDO::ERRMODE_EXCEPTION) {
            throw new \InvalidArgumentException('PDO exception mode is required');
        }
        foreach ($statements as $name => $statement) {
            if (!is_string($name) || $name === '' || !is_array($statement) ||
                !is_string($statement['sql'] ?? null) || trim($statement['sql']) === '' ||
                !is_int($statement['parameterCount'] ?? null) || $statement['parameterCount'] < 0) {
                throw new \InvalidArgumentException('Invalid registered statement');
            }
            $this->statements[$name] = [
                'sql' => $statement['sql'],
                'parameterCount' => $statement['parameterCount'],
            ];
        }
    }

    public function execute(string $name, array $values): \PDOStatement
    {
        $statement = $this->statements[$name] ?? null;
        if ($statement === null) throw new \InvalidArgumentException('Unregistered SQL statement');
        if (!array_is_list($values) || count($values) !== $statement['parameterCount']) {
            throw new \InvalidArgumentException('Invalid SQL parameters');
        }
        foreach ($values as $value) {
            if (!is_null($value) && !is_string($value) && !is_int($value) && !is_bool($value)) {
                throw new \InvalidArgumentException('Invalid SQL parameter type');
            }
        }
        $query = $this->pdo->prepare($statement['sql']);
        if ($query === false) throw new \RuntimeException('SQL prepare failed');
        foreach ($values as $index => $value) {
            $type = match (true) {
                is_null($value) => \PDO::PARAM_NULL,
                is_bool($value) => \PDO::PARAM_BOOL,
                is_int($value) => \PDO::PARAM_INT,
                default => \PDO::PARAM_STR,
            };
            if (!$query->bindValue($index + 1, $value, $type)) {
                throw new \RuntimeException('SQL binding failed');
            }
        }
        if (!$query->execute()) throw new \RuntimeException('SQL execution failed');
        return $query;
    }
}

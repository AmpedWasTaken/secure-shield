<?php
declare(strict_types=1);

namespace SecureShield;

final class Shield
{
    private \FFI $engine;

    public function __construct(string $libraryPath)
    {
        if (!str_starts_with($libraryPath, '/') || !is_file($libraryPath)) {
            throw new \InvalidArgumentException('An absolute local library path is required');
        }
        $this->engine = \FFI::cdef(
            'int shield_sqli(const char *input, size_t length); int shield_xss(const char *input, size_t length);',
            $libraryPath
        );
        if ($this->detect('hello') !== null) {
            throw new \RuntimeException('Injection engine startup check failed');
        }
    }

    private function detect(string $value): ?string
    {
        $length = strlen($value);
        foreach (['shield_xss' => 'XSS', 'shield_sqli' => 'SQL_INJECTION'] as $method => $category) {
            $result = $this->engine->$method($value, $length);
            if ($result === 1) return $category;
            if ($result !== 0) throw new \RuntimeException('Injection engine failed');
        }
        return null;
    }

    /**
     * Inspect already parsed request fields. Returns a category, never raw values.
     * Call before application handlers and reject non-null results.
     * Parser/body limits and unsupported media types must be enforced upstream.
     */
    public function inspect(array $fields): ?string
    {
        $nodes = 0;
        $bytes = 0;
        return $this->walk($fields, 0, $nodes, $bytes);
    }

    private function walk(mixed $value, int $depth, int &$nodes, int &$bytes): ?string
    {
        if (++$nodes > 2048 || $depth > 16) return 'INSPECTION_LIMIT_EXCEEDED';
        if (is_string($value)) {
            $length = strlen($value);
            $bytes += $length;
            if ($length > 8192 || $bytes > 65536) return 'INSPECTION_LIMIT_EXCEEDED';
            return $this->detect($value);
        }
        if (is_array($value)) {
            foreach ($value as $key => $child) {
                if (is_string($key)) {
                    if (in_array($key, ['__proto__', 'constructor', 'prototype'], true)) return 'UNSAFE_OBJECT_KEY';
                    $finding = $this->walk($key, $depth + 1, $nodes, $bytes);
                    if ($finding !== null) return $finding;
                }
                $finding = $this->walk($child, $depth + 1, $nodes, $bytes);
                if ($finding !== null) return $finding;
            }
        } elseif (!is_null($value) && !is_int($value) && !is_float($value) && !is_bool($value)) {
            return 'INVALID_REQUEST';
        }
        return null;
    }
}

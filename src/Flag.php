<?php
declare(strict_types=1);

/**
 * Dynamic flag storage.
 *
 * The flag is never hardcoded in the repository. It is generated with
 * random_bytes() on first use and persisted outside the public web root
 * (storage/flag.txt). Rotate it at any time with: php scripts/reset.php
 */
final class Flag
{
    public static function path(): string
    {
        return FLAG_PATH;
    }

    public static function get(): string
    {
        if (is_file(FLAG_PATH)) {
            $value = trim((string) file_get_contents(FLAG_PATH));
            if ($value !== '') {
                return $value;
            }
        }

        return self::rotate();
    }

    public static function rotate(): string
    {
        $flag = sprintf('FLAG{%s_%s}', LAB_SLUG, bin2hex(random_bytes(16)));

        if (!is_dir(STORAGE_DIR)) {
            mkdir(STORAGE_DIR, 0775, true);
        }

        file_put_contents(FLAG_PATH, $flag . PHP_EOL, LOCK_EX);
        @chmod(FLAG_PATH, 0640);

        return $flag;
    }

    public static function verify(string $candidate): bool
    {
        $candidate = trim($candidate);

        return $candidate !== '' && hash_equals(self::get(), $candidate);
    }
}

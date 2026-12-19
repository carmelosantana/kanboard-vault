<?php

namespace Kanboard\Plugin\Vault\Crypto;

use SodiumException;
use ValueError;

/** Versioned X-Wing KEM plus XChaCha20-Poly1305 envelope for one recipient. */
final class XWingEnvelope
{
    private const HEADER = 'vault/xwing/v1';
    public const HEADER_BYTES = 14;

    public static function seal(#[\SensitiveParameter] string $plain, string $publicKey, string|int ...$context): string
    {
        self::requireRuntime();
        if (strlen($publicKey) !== SODIUM_CRYPTO_KEM_PUBLICKEYBYTES) {
            throw new CryptoException('xwing: bad public key');
        }
        $shared = $key = '';
        try {
            [$kemCt, $shared] = sodium_crypto_kem_enc($publicKey);
            $key = self::key($shared, $context);
            $box = Aead::seal($plain, $key, self::ad($kemCt, $context));
            return self::HEADER.$kemCt.$box['nonce'].$box['ct'];
        } catch (SodiumException|ValueError) {
            throw new CryptoException('xwing: seal failed');
        } finally {
            self::wipe($shared);
            self::wipe($key);
        }
    }

    public static function open(string $sealed, #[\SensitiveParameter] string $secretKey, string|int ...$context): string
    {
        self::requireRuntime();
        $kemBytes = SODIUM_CRYPTO_KEM_CIPHERTEXTBYTES;
        $nonceBytes = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if (strlen($secretKey) !== SODIUM_CRYPTO_KEM_SECRETKEYBYTES
            || strlen($sealed) < self::HEADER_BYTES + $kemBytes + $nonceBytes + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES
            || ! hash_equals(self::HEADER, substr($sealed, 0, self::HEADER_BYTES))) {
            throw new CryptoException('xwing: malformed envelope');
        }
        $kemCt = substr($sealed, self::HEADER_BYTES, $kemBytes);
        $nonce = substr($sealed, self::HEADER_BYTES + $kemBytes, $nonceBytes);
        $ct = substr($sealed, self::HEADER_BYTES + $kemBytes + $nonceBytes);
        $shared = $key = '';
        try {
            $shared = sodium_crypto_kem_dec($kemCt, $secretKey);
            $key = self::key($shared, $context);
            return Aead::open($nonce, $ct, $key, self::ad($kemCt, $context));
        } catch (SodiumException|ValueError) {
            throw new CryptoException('xwing: cannot open');
        } finally {
            self::wipe($shared);
            self::wipe($key);
        }
    }

    private static function key(#[\SensitiveParameter] string $shared, array $context): string
    {
        return sodium_crypto_generichash(Encoding::enc('xwing-kek', ...$context), $shared, 32);
    }

    private static function ad(string $kemCt, array $context): string
    {
        return Encoding::enc('xwing-envelope', self::HEADER, $kemCt, ...$context);
    }

    private static function requireRuntime(): void
    {
        if (! function_exists('sodium_crypto_kem_enc') || ! function_exists('sodium_crypto_kem_dec')) {
            throw new CryptoException('xwing: unavailable');
        }
    }

    private static function wipe(#[\SensitiveParameter] string &$secret): void
    {
        if ($secret !== '') {
            sodium_memzero($secret);
        }
    }
}

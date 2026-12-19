<?php

namespace Kanboard\Plugin\Vault\Crypto;

use SodiumException;
use ValueError;

/** Principal keys are 32-byte X-Wing seeds with a 1216-byte public key. */
final class KeyAlg
{
    /** @return array{string,string} Secret seed, public key. */
    public static function generate(): array
    {
        self::requireRuntime();
        $pair = sodium_crypto_kem_keypair();
        try {
            return [sodium_crypto_kem_secretkey($pair), sodium_crypto_kem_publickey($pair)];
        } finally {
            sodium_memzero($pair);
        }
    }

    public static function matches(#[\SensitiveParameter] string $secret, string $public): bool
    {
        if (! self::available() || strlen($secret) !== SODIUM_CRYPTO_KEM_SECRETKEYBYTES
            || strlen($public) !== SODIUM_CRYPTO_KEM_PUBLICKEYBYTES) {
            return false;
        }
        $pair = '';
        try {
            $pair = sodium_crypto_kem_seed_keypair($secret);
            return hash_equals($public, sodium_crypto_kem_publickey($pair));
        } catch (SodiumException|ValueError) {
            return false;
        } finally {
            if ($pair !== '') {
                sodium_memzero($pair);
            }
        }
    }

    public static function publicFromSecret(#[\SensitiveParameter] string $secret): string
    {
        self::requireRuntime();
        if (strlen($secret) !== SODIUM_CRYPTO_KEM_SECRETKEYBYTES) {
            throw new CryptoException('principal: bad secret key');
        }
        $pair = sodium_crypto_kem_seed_keypair($secret);
        try {
            return sodium_crypto_kem_publickey($pair);
        } finally {
            sodium_memzero($pair);
        }
    }

    /** The envelope opener takes the X-Wing seed itself. */
    public static function openKey(#[\SensitiveParameter] string $secret, string $public): string
    {
        if (! self::matches($secret, $public)) {
            throw new CryptoException('principal: key mismatch');
        }
        return $secret;
    }

    public static function available(): bool
    {
        return function_exists('sodium_crypto_kem_keypair')
            && function_exists('sodium_crypto_kem_seed_keypair')
            && function_exists('sodium_crypto_kem_enc')
            && function_exists('sodium_crypto_kem_dec');
    }

    private static function requireRuntime(): void
    {
        if (! self::available()) {
            throw new CryptoException('xwing: unavailable');
        }
    }
}

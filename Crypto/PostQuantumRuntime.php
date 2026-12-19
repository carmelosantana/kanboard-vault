<?php

namespace Kanboard\Plugin\Vault\Crypto;

/** Runtime guard for the pinned X-Wing KEM shape used by Vault. */
final class PostQuantumRuntime
{
    public static function available(): bool
    {
        return function_exists('sodium_crypto_kem_keypair')
            && function_exists('sodium_crypto_kem_seed_keypair')
            && function_exists('sodium_crypto_kem_enc')
            && function_exists('sodium_crypto_kem_dec')
            && function_exists('sodium_crypto_pwhash')
            && defined('SODIUM_CRYPTO_KEM_SECRETKEYBYTES')
            && defined('SODIUM_CRYPTO_KEM_PUBLICKEYBYTES')
            && defined('SODIUM_CRYPTO_KEM_CIPHERTEXTBYTES')
            && SODIUM_CRYPTO_KEM_SECRETKEYBYTES === 32
            && SODIUM_CRYPTO_KEM_PUBLICKEYBYTES === 1216
            && SODIUM_CRYPTO_KEM_CIPHERTEXTBYTES === 1120;
    }
}

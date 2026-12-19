<?php

namespace Kanboard\Plugin\Vault\Crypto;

/** The PHP/libsodium API needed by a future X-Wing recipient format. */
final class PostQuantumRuntime
{
    public static function available(): bool
    {
        return function_exists('sodium_crypto_kem_keypair')
            && function_exists('sodium_crypto_kem_seed_keypair')
            && function_exists('sodium_crypto_kem_enc')
            && function_exists('sodium_crypto_kem_dec')
            && defined('SODIUM_CRYPTO_KEM_PUBLICKEYBYTES')
            && defined('SODIUM_CRYPTO_KEM_CIPHERTEXTBYTES');
    }
}

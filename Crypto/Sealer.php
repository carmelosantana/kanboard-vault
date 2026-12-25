<?php

namespace Kanboard\Plugin\Vault\Crypto;

/** X-Wing envelopes for object keys and the server's field-MAC key. */
final class Sealer
{
    public const DEK_BYTES = 32;
    public const FIELD_MAC_KEY_BYTES = 32;

    public static function sealDek(#[\SensitiveParameter] string $dek, string $objectType, int $objectId, int $keyEpoch, int $principalId, string $pk): string
    {
        if (strlen($dek) !== self::DEK_BYTES) {
            throw new CryptoException('dek: bad length');
        }
        return XWingEnvelope::seal($dek, $pk, 'dek', $objectType, $objectId, $keyEpoch, $principalId);
    }

    public static function openDek(string $sealed, #[\SensitiveParameter] string $sk, string $objectType, int $objectId, int $keyEpoch, int $principalId): string
    {
        $dek = XWingEnvelope::open($sealed, $sk, 'dek', $objectType, $objectId, $keyEpoch, $principalId);
        if (strlen($dek) !== self::DEK_BYTES) {
            sodium_memzero($dek);
            throw new CryptoException('dek: bad length');
        }
        return $dek;
    }

    // For a paired device: its own label, so a device id can never stand in for a principal id.
    public static function sealDeviceDek(#[\SensitiveParameter] string $dek, string $objectType, int $objectId, int $keyEpoch, int $deviceId, string $pk): string
    {
        if (strlen($dek) !== self::DEK_BYTES) {
            throw new CryptoException('dek: bad length');
        }
        return XWingEnvelope::seal($dek, $pk, 'devdek', $objectType, $objectId, $keyEpoch, $deviceId);
    }

    public static function sealFieldMacKey(#[\SensitiveParameter] string $key, int $principalId, string $pk): string
    {
        if (strlen($key) !== self::FIELD_MAC_KEY_BYTES) {
            throw new CryptoException('fieldmac: bad length');
        }
        return XWingEnvelope::seal($key, $pk, 'fieldmac', $principalId);
    }

    public static function openFieldMacKey(string $sealed, #[\SensitiveParameter] string $sk, int $principalId): string
    {
        $key = XWingEnvelope::open($sealed, $sk, 'fieldmac', $principalId);
        if (strlen($key) !== self::FIELD_MAC_KEY_BYTES) {
            sodium_memzero($key);
            throw new CryptoException('fieldmac: bad length');
        }
        return $key;
    }
}

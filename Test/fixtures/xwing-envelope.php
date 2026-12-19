<?php

// Run with PHP 8.6 linked against libsodium 1.0.22 or newer.
require_once __DIR__.'/../../Crypto/CryptoException.php';
require_once __DIR__.'/../../Crypto/Encoding.php';
require_once __DIR__.'/../../Crypto/Aead.php';
require_once __DIR__.'/../../Crypto/PostQuantumRuntime.php';
$envelopeFile = __DIR__.'/../../Crypto/XWingEnvelope.php';
if (is_file($envelopeFile)) {
    require_once $envelopeFile;
}
if (! class_exists('Kanboard\\Plugin\\Vault\\Crypto\\XWingEnvelope')) {
    throw new RuntimeException('expected X-Wing envelope implementation');
}
$keyAlgFile = __DIR__.'/../../Crypto/KeyAlg.php';
if (is_file($keyAlgFile)) {
    require_once $keyAlgFile;
}
if (! class_exists('Kanboard\\Plugin\\Vault\\Crypto\\KeyAlg')) {
    throw new RuntimeException('expected versioned principal-key implementation');
}

use Kanboard\Plugin\Vault\Crypto\CryptoException;
use Kanboard\Plugin\Vault\Crypto\XWingEnvelope;
use Kanboard\Plugin\Vault\Crypto\KeyAlg;

if (! function_exists('sodium_crypto_kem_keypair')) {
    throw new RuntimeException('X-Wing runtime unavailable');
}

function expectRejected(callable $open): void
{
    try {
        $open();
    } catch (CryptoException) {
        return;
    }
    throw new RuntimeException('tampered envelope opened');
}

$pair = sodium_crypto_kem_keypair();
$pk = sodium_crypto_kem_publickey($pair);
$sk = sodium_crypto_kem_secretkey($pair);
if (! KeyAlg::matches($sk, $pk)) {
    throw new RuntimeException('X-Wing principal key failed validation');
}
[$freshSk, $freshPk] = KeyAlg::generate();
if (strlen($freshSk) !== 32 || strlen($freshPk) !== 1216 || ! KeyAlg::matches($freshSk, $freshPk)) {
    throw new RuntimeException('capable runtime did not default to X-Wing');
}
if (KeyAlg::publicFromSecret($freshSk) !== $freshPk) {
    throw new RuntimeException('X-Wing public key derivation mismatch');
}
$secret = random_bytes(32);
$other = sodium_crypto_kem_secretkey(sodium_crypto_kem_keypair());
$context = ['dek', 'entry', 42, 3, 7];
$sealed = XWingEnvelope::seal($secret, $pk, ...$context);
if (XWingEnvelope::open($sealed, $sk, ...$context) !== $secret) {
    throw new RuntimeException('X-Wing round trip failed');
}
expectRejected(fn () => XWingEnvelope::open($sealed, $other, ...$context));
expectRejected(fn () => XWingEnvelope::open($sealed, $sk, 'dek', 'entry', 43, 3, 7));
expectRejected(fn () => XWingEnvelope::open($sealed, $sk, 'fieldmac', 'entry', 42, 3, 7));
expectRejected(fn () => XWingEnvelope::open(substr($sealed, 0, -1), $sk, ...$context));
foreach ([0, XWingEnvelope::HEADER_BYTES, strlen($sealed) - 1] as $offset) {
    $changed = $sealed;
    $changed[$offset] = chr(ord($changed[$offset]) ^ 1);
    expectRejected(fn () => XWingEnvelope::open($changed, $sk, ...$context));
}
echo "X-Wing envelope: PASS\n";

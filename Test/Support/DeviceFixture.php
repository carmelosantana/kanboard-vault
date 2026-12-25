<?php

use Kanboard\Plugin\Vault\Crypto\Aead;
use Kanboard\Plugin\Vault\Crypto\Kdf;
use Kanboard\Plugin\Vault\Crypto\KeyAlg;
use Kanboard\Plugin\Vault\Crypto\XWingEnvelope;
use Kanboard\Plugin\Vault\Model\DeviceVault;
use Kanboard\Plugin\Vault\Model\ObjectStore;
use Kanboard\Plugin\Vault\Model\PrincipalModel;
use Kanboard\Plugin\Vault\Model\VaultSettings;
use Kanboard\Plugin\Vault\Test\Support\Fixtures;

// The device's side for the device tests: its own key pair and token, and opening what Vault answers with nothing but
// those. Needs ServiceFixture.
trait DeviceFixture
{
    protected function devices(): DeviceVault
    {
        return new DeviceVault($this->container, $this->clock());
    }

    protected function bobSk(): string
    {
        if ($this->row('SELECT 1 FROM vault_principals WHERE user_id = ?', [$this->bob]) === null) {
            $this->principals()->enrolHuman($this->bob, Fixtures::BOB_PASSPHRASE);
        }
        return $this->skFor($this->bob, Fixtures::BOB_PASSPHRASE);
    }

    // What the app does with a pairing code. $over replaces what it sends.
    /** @return array{id:int, sk:string, token:string, header:string, key_hash:string, fingerprint:string} */
    protected function claim(string $code, array $over = [], string $ip = self::IP): array
    {
        [$sk, $pk] = KeyAlg::generate();
        $token = sodium_bin2base64(random_bytes(32), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $send = $over + ['code' => $code, 'name' => 'Studio laptop', 'public_key' => base64_encode($pk), 'token_hash' => bin2hex(sodium_crypto_generichash($token, '', 32))];
        $r = $this->devices()->claim($send['code'], $send['name'], $send['public_key'], $send['token_hash'], $ip);
        return ['id' => $r['device_id'], 'sk' => $sk, 'token' => $token, 'header' => $r['device_id'].'.'.$token,
            'key_hash' => bin2hex(sodium_crypto_generichash($pk, '', 32)), 'fingerprint' => $r['fingerprint']];
    }

    protected function approve(array $d, array $groups): void
    {
        $this->devices()->approve($this->alice, $d['id'], $d['key_hash'], $groups, $this->aliceSk());
    }

    /** @param array<int,string> $groups group id => read or write */
    protected function pair(array $groups): array
    {
        $d = $this->claim($this->devices()->startPairing($this->alice)['code']);
        $this->approve($d, $groups);
        return $d;
    }

    protected function pairBob(array $groups): array
    {
        $sk = $this->bobSk();
        $d = $this->claim($this->devices()->startPairing($this->bob)['code']);
        $this->devices()->approve($this->bob, $d['id'], $d['key_hash'], $groups, $sk);
        return $d;
    }

    // One object as the device gets it, opened with the device's key alone.
    protected function openAs(array $d, string $type, array $o, ?int $ownerId = null): array
    {
        $dek = XWingEnvelope::open(base64_decode($o['sealed_dek'], true), $d['sk'], 'devdek', $type, $o['id'], $o['key_epoch'], $d['id']);
        $json = Aead::open(base64_decode($o['nonce'], true), base64_decode($o['ciphertext'], true), $dek, ObjectStore::ad($type, $o['id'], $ownerId ?? $o['owner_id'], $o['key_epoch']));
        return json_decode($json, true, 16, JSON_THROW_ON_ERROR);
    }

    // alice's keys change under the same passphrase; the first half alone, or the whole of it.
    protected function startRotationForAlice(): string
    {
        $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $raw = ($this->argon())(Fixtures::PASSPHRASE, $salt, Kdf::DEFAULT_OPS, Kdf::DEFAULT_MEM);
        return $this->rotation()->start($this->alice, $this->aliceSk(), [[
            'method' => 'passphrase', 'kek' => Kdf::kek($raw, 'passphrase'), 'kdf_salt' => $salt, 'kdf_ops' => Kdf::DEFAULT_OPS, 'kdf_mem' => Kdf::DEFAULT_MEM,
        ]]);
    }

    protected function rotateAlice(): void
    {
        $sk1 = $this->aliceSk();
        $this->rotation()->complete($this->alice, $sk1, $this->startRotationForAlice());
    }

    protected function recoverAlice(): void
    {
        $this->settings()->set(VaultSettings::POLICY, VaultSettings::POLICY_CODE, self::ADMIN);
        $code = $this->recovery()->createCode($this->alice, $this->aliceSk());
        $this->recovery()->useCode($this->alice, $code, 'four other words entirely', self::IP);
    }

    protected function all(string $sql): array
    {
        return $this->pdo()->query($sql)->fetchAll(\PDO::FETCH_ASSOC);
    }
}

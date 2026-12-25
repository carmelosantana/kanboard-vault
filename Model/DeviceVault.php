<?php
namespace Kanboard\Plugin\Vault\Model;

use Closure;
use Kanboard\Core\Base;
use Kanboard\Plugin\Vault\Crypto\CryptoException;
use Kanboard\Plugin\Vault\Crypto\Sealer;

// Paired devices: PowerBank Keys on a person's computer, keeping chosen groups in step with their vault while the vault
// itself stays locked.
//
//   Pairing     the person, unlocked, gets a one-use code (startPairing); the app sends it with its public key and the hash
//               of a token it made (claim); both show the same fingerprint, and the person approves that key for groups
//               they own (approve). Only then is any object key sealed to it.
//   Reading     manifest and entries answer ciphertext and the DEK sealed to the device. Vault opens nothing.
//   Writing     create, update, delete and createGroup take plaintext, as the browser's own forms do, and seal it to
//               everyone who may read the object. Vault can check the shape of what it stores, and no broken ciphertext can
//               get in to block a key rotation.
//   Ending      revoke works while the vault is locked. A device keeps what it already downloaded.
//
// Every call checks the device again inside its lock: active, Devices on, its owner an active person with a vault. A
// device acts as its owner, but only in groups it was given, and never shares, renames, moves or deletes a group.
class DeviceVault extends Base
{
    public const CODE_TTL = 600;
    public const PENDING_TTL = 900;
    public const REVOKED_TTL = 90 * 86400;
    public const TOMBSTONE_TTL = 400 * 86400;
    public const MAX_PENDING = 3;
    public const MAX_ACTIVE = 20;
    public const MAX_BATCH = 100;
    public const DELETE_BURST = 50;
    private const MAX_ANSWER = 4194304;
    private const PURPOSE = 'device_pair';
    private const TOKEN = '/^[A-Za-z0-9_-]{43}$/D';
    private const HASH = '/^[0-9a-f]{64}$/D';
    private const UUID = '/^(?!0{32})[0-9a-f]{32}$/D';
    // [burst, an hour]
    private const LIMITS = ['manifest' => [30, 120], 'read' => [20000, 20000], 'write' => [5000, 1000], 'delete' => [self::DELETE_BURST, 20]];

    private Closure $clock;

    public function __construct($container, ?callable $clock = null)
    {
        parent::__construct($container);
        $this->clock = Closure::fromCallable($clock ?? time(...));
    }

    public static function of($container): self
    {
        return isset($container['vaultDevices']) ? $container['vaultDevices'] : new self($container);
    }

    public static function bucket(int $deviceId, string $what): string
    {
        return 'dev:'.$deviceId.':'.$what;
    }

    public function enabled(): bool
    {
        return (int) (new VaultSettings($this->container))->get('vault_devices_enabled') === 1;
    }

    // For the person

    /** @return array{code:string, expires_at:int} */
    public function startPairing(int $userId): array
    {
        $code = self::b64u(random_bytes(32));
        $expires = $this->now() + self::CODE_TTL;
        $this->lock()->exclusive(function () use ($userId, $code, $expires): void {
            $this->requireOn();
            $db = $this->vdb();
            if (! $this->isPerson($db, $userId)) {
                throw new VaultException('not_enrolled');
            }
            // One code at a time: a new one replaces the last.
            $db->execute('DELETE FROM vault_challenges WHERE user_id = ? AND purpose = ?', [$userId, self::PURPOSE]);
            $db->insert('vault_challenges', ['user_id' => $userId, 'purpose' => self::PURPOSE, 'challenge_hash' => self::hash($code), 'expires_at' => $expires]);
        });
        return ['code' => $code, 'expires_at' => $expires];
    }

    /** @return list<array<string,mixed>> newest first; a device nobody approved in time is left out */
    public function mine(int $ownerId): array
    {
        return $this->lock()->shared(function () use ($ownerId): array {
            $db = $this->vdb();
            $out = [];
            foreach ($db->fetchAll('SELECT * FROM vault_devices WHERE owner_id = ? ORDER BY id DESC', [$ownerId]) as $d) {
                if ($d['state'] === 'pending' && $this->pendingEnded($d)) {
                    continue;
                }
                $pk = (string) base64_decode((string) $d['public_key'], true);
                $out[] = [
                    'id' => (int) $d['id'],
                    'name' => (string) $d['name'],
                    'state' => (string) $d['state'],
                    'fingerprint' => self::fingerprint($pk),
                    'key_hash' => self::hash($pk),
                    'created_at' => (int) $d['created_at'],
                    'last_seen_at' => $d['last_seen_at'] === null ? null : (int) $d['last_seen_at'],
                    'revoked_at' => $d['revoked_at'] === null ? null : (int) $d['revoked_at'],
                    'groups' => $this->given($db, (int) $d['id']),
                ];
            }
            return $out;
        });
    }

    // The person's groups that somebody else can read as well.
    /** @return list<int> */
    public function sharedGroups(int $ownerId): array
    {
        return $this->lock()->shared(function () use ($ownerId): array {
            $rows = $this->vdb()->fetchAll('SELECT * FROM vault_groups WHERE owner_id = ? ORDER BY id', [$ownerId]);
            $shared = array_filter($rows, fn (array $g): bool => count($this->resolver()->effective('group', (int) $g['id'], $this->now(), $g)) > 1);
            return array_values(array_map(static fn (array $g): int => (int) $g['id'], $shared));
        });
    }

    // $keyHash is the hash of the key whose fingerprint the person compared, so the key approved is the key shown.
    /** @param array<int,string> $groups group id => 'read' or 'write' */
    public function approve(int $ownerId, int $deviceId, string $keyHash, array $groups, #[\SensitiveParameter] string $ownerSk): void
    {
        $this->lock()->exclusive(function () use ($ownerId, $deviceId, $keyHash, $groups, $ownerSk): void {
            $this->requireOn();
            $db = $this->vdb();
            $d = $db->fetchOne("SELECT * FROM vault_devices WHERE id = ? AND owner_id = ? AND state = 'pending'", [$deviceId, $ownerId]);
            if ($d === null || $this->pendingEnded($d)) {
                throw new VaultException('not_found');
            }
            if (! hash_equals(self::hash((string) base64_decode((string) $d['public_key'], true)), $keyHash)) {
                throw new VaultException('device_changed');
            }
            if ($this->countIn($db, $ownerId, 'active') >= self::MAX_ACTIVE) {
                throw new VaultException('device_limit');
            }
            $db->execute("UPDATE vault_devices SET state = 'active', approved_at = ? WHERE id = ?", [$this->now(), $deviceId]);
            $this->giveGroups($db, $ownerId, $deviceId, $groups, $ownerSk);
            $this->audit('device_add', ['actor_user_id' => $ownerId, 'device_id' => $deviceId]);
        });
        Notifier::of($this->container)->devicePaired($ownerId);
    }

    /** @param array<int,string> $groups */
    public function setGroups(int $ownerId, int $deviceId, array $groups, #[\SensitiveParameter] string $ownerSk): void
    {
        $this->lock()->exclusive(function () use ($ownerId, $deviceId, $groups, $ownerSk): void {
            $this->requireOn();
            $db = $this->vdb();
            if ($db->fetchOne("SELECT id FROM vault_devices WHERE id = ? AND owner_id = ? AND state = 'active'", [$deviceId, $ownerId]) === null) {
                throw new VaultException('not_found');
            }
            $this->giveGroups($db, $ownerId, $deviceId, $groups, $ownerSk);
            $this->audit('device_change', ['actor_user_id' => $ownerId, 'device_id' => $deviceId]);
        });
    }

    // Also turns down a pending device. With the owner's sk everything the device could read gets a new key now; without
    // it, at the owner's next unlock. Works while Devices is off.
    public function revoke(int $ownerId, int $deviceId, #[\SensitiveParameter] ?string $ownerSk): void
    {
        $this->lock()->exclusive(function () use ($ownerId, $deviceId, $ownerSk): void {
            $db = $this->vdb();
            if ($db->fetchOne("SELECT id FROM vault_devices WHERE id = ? AND owner_id = ? AND state <> 'revoked'", [$deviceId, $ownerId]) === null) {
                throw new VaultException('not_found');
            }
            $objects = (new DeviceKeys($this->container, $this->clock))->revoke($db, $deviceId, ['actor_user_id' => $ownerId]);
            if ($ownerSk === null) {
                return;
            }
            $rekeyer = $this->rekeyer();
            foreach ($objects as [$type, $id]) {
                $rekeyer->processQueued($db, $type, $id, $ownerId, $ownerSk); // one that can't be re-keyed stays queued
            }
        });
    }

    // For the app

    /** @return array{device_id:int, fingerprint:string, expires_at:int} */
    public function claim(#[\SensitiveParameter] string $code, string $name, string $publicKey, string $tokenHash, string $ip): array
    {
        $this->requireOn();
        if (! $this->limiter()->consume('devpair:ip:'.self::ipKey($ip), 10, 10 / 600)) {
            throw new VaultException('rate_limited');
        }
        $name = trim($name);
        $pk = base64_decode($publicKey, true);
        if ($name === '' || preg_match('/^[^\p{C}]{1,100}$/uD', $name) !== 1 || preg_match(self::HASH, $tokenHash) !== 1
            || $pk === false || strlen($pk) !== SODIUM_CRYPTO_KEM_PUBLICKEYBYTES) {
            throw new VaultException('payload_invalid');
        }
        try {
            Sealer::sealDeviceDek(random_bytes(Sealer::DEK_BYTES), 'entry', 0, 0, 0, $pk);
        } catch (CryptoException) {
            throw new VaultException('payload_invalid');
        }
        $now = $this->now();
        $id = $this->lock()->exclusive(function () use ($code, $name, $pk, $tokenHash, $now): int {
            $this->requireOn();
            $db = $this->vdb();
            $c = $db->fetchOne('SELECT id, user_id FROM vault_challenges WHERE purpose = ? AND challenge_hash = ? AND expires_at > ?', [self::PURPOSE, self::hash($code), $now]);
            if ($c === null || ! $this->isPerson($db, (int) $c['user_id'])) {
                throw new VaultException('bad_code');
            }
            $ownerId = (int) $c['user_id'];
            if ($this->countIn($db, $ownerId, 'pending') >= self::MAX_PENDING || $this->countIn($db, $ownerId, 'active') >= self::MAX_ACTIVE) {
                throw new VaultException('device_limit');
            }
            $db->execute('DELETE FROM vault_challenges WHERE id = ?', [(int) $c['id']]);
            return $db->insert('vault_devices', [
                'owner_id' => $ownerId,
                'name' => $name,
                'public_key' => base64_encode($pk),
                'token_hash' => $tokenHash,
                'state' => 'pending',
                'created_at' => $now,
            ]);
        });
        return ['device_id' => $id, 'fingerprint' => self::fingerprint($pk), 'expires_at' => $now + self::PENDING_TTL];
    }

    // The device named by the X-Kanboard-Vault-Device header: "<id>.<token>".
    public function authenticate(#[\SensitiveParameter] string $header, string $ip): int
    {
        $this->requireOn();
        [$id, $token] = explode('.', $header, 2) + ['', ''];
        $id = ctype_digit($id) && strlen($id) < 10 ? (int) $id : 0;
        $d = $id === 0 ? null : $this->vdb()->fetchOne('SELECT * FROM vault_devices WHERE id = ?', [$id]);
        // Unknown ids share one bucket per address, so guessing ids adds no rows.
        $bucket = self::bucket($d === null ? 0 : $id, 'token:'.self::ipKey($ip));
        if ($this->limiter()->backoffSeconds($bucket) > 0) {
            throw new VaultException('rate_limited');
        }
        if ($d === null || preg_match(self::TOKEN, $token) !== 1 || ! hash_equals((string) $d['token_hash'], self::hash($token))) {
            $this->lock()->exclusive(function () use ($bucket, $d, $id, $ip): void {
                $this->limiter()->recordFailure($bucket);
                if ($d !== null && $d['state'] !== 'revoked') {
                    $this->audit('bad_device_token', ['actor_kind' => 'public', 'via' => 'api', 'target_user_id' => $this->liveUser((int) $d['owner_id']), 'device_id' => $id,
                        'ip_trunc' => (new ClientIp($this->container))->truncate($ip) ?: null]);
                }
            });
            throw new VaultException('bad_device');
        }
        if ($d['state'] === 'pending' && ! $this->pendingEnded($d) && $this->isPerson($this->vdb(), (int) $d['owner_id'])) {
            throw new VaultException('device_pending');
        }
        $this->lock()->exclusive(function () use ($id): void {
            $db = $this->vdb();
            $this->device($db, $id);
            $db->execute('UPDATE vault_devices SET last_seen_at = ? WHERE id = ? AND (last_seen_at IS NULL OR last_seen_at < ?)', [$this->now(), $id, $this->now() - 60]);
        });
        return $id;
    }

    // Everything the device may read, without entry contents: complete and consistent, under one shared lock. The cursor
    // is a hash of the answer, so no write path can forget to move it.
    /** @return array<string,mixed> */
    public function manifest(int $deviceId, ?string $cursor): array
    {
        $this->spend($deviceId, 'manifest');
        return $this->lock()->shared(function () use ($deviceId, $cursor): array {
            $db = $this->vdb();
            $d = $this->device($db, $deviceId);
            $ownerId = (int) $d['owner_id'];
            $may = [];
            foreach ($this->given($db, $deviceId) as $groupId => $permission) {
                foreach (array_merge(...$this->resolver()->subtreeLevels($groupId)) as $id) {
                    $may[$id] = $permission === 'write' ? 'write' : ($may[$id] ?? 'read');
                }
            }
            ksort($may);
            $groups = $entries = [];
            foreach (array_chunk(array_keys($may), 500) as $chunk) {
                $in = RecipientResolver::marks($chunk);
                $keys = array_column($db->fetchAll("SELECT object_id, key_epoch, sealed_dek FROM vault_device_keys WHERE object_type = 'group' AND device_id = ? AND object_id IN (".$in.')', [$deviceId, ...$chunk]), null, 'object_id');
                foreach ($db->fetchAll('SELECT * FROM vault_groups WHERE owner_id = ? AND id IN ('.$in.') ORDER BY id', [$ownerId, ...$chunk]) as $g) {
                    $key = $keys[$g['id']] ?? null;
                    if ($key === null || (int) $key['key_epoch'] !== (int) $g['key_epoch']) {
                        continue;
                    }
                    $groups[] = [
                        'id' => (int) $g['id'],
                        'uuid' => (string) $g['uuid'],
                        'parent_id' => $g['parent_id'] !== null && isset($may[(int) $g['parent_id']]) ? (int) $g['parent_id'] : null,
                        'permission' => $may[(int) $g['id']],
                        'shared' => count($this->resolver()->effective('group', (int) $g['id'], $this->now(), $g)) > 1,
                    ] + $this->sealed($g, $key);
                }
                foreach ($db->fetchAll('SELECT id, uuid, group_id, version, updated_at FROM vault_entries WHERE owner_id = ? AND group_id IN ('.$in.')', [$ownerId, ...$chunk]) as $e) {
                    $entries[(int) $e['id']] = ['id' => (int) $e['id'], 'uuid' => (string) $e['uuid'], 'group_id' => (int) $e['group_id'], 'version' => (int) $e['version'], 'updated_at' => (int) $e['updated_at']];
                }
            }
            ksort($entries);
            $tombstones = array_map(
                static fn (array $t): array => ['type' => (string) $t['object_type'], 'id' => (int) $t['object_id'], 'uuid' => (string) $t['uuid'], 'deleted_at' => (int) $t['deleted_at']],
                $db->fetchAll('SELECT * FROM vault_device_tombstones WHERE device_id = ? ORDER BY object_type, object_id', [$deviceId])
            );
            $body = ['owner_id' => $ownerId, 'groups' => $groups, 'entries' => array_values($entries), 'tombstones' => $tombstones];
            $now = self::hash(json_encode($body, JSON_THROW_ON_ERROR));
            if ($cursor !== null && hash_equals($now, $cursor)) {
                return ['changed' => false, 'cursor' => $now];
            }
            return ['changed' => true, 'cursor' => $now, 'device_id' => $deviceId, 'server_time' => $this->now()] + $body;
        });
    }

    // Up to MAX_BATCH entries by id. missing: gone, or not this device's, without saying which. remaining: left out to keep
    // the answer small; ask again.
    /** @return array{entries: list<array<string,mixed>>, missing: list<int>, remaining: list<int>} */
    public function entries(int $deviceId, array $ids): array
    {
        if (count($ids) > self::MAX_BATCH) {
            throw new VaultException('too_many');
        }
        if (array_filter($ids, 'is_int') !== $ids) {
            throw new VaultException('payload_invalid');
        }
        $ids = array_values(array_unique($ids));
        $this->spend($deviceId, 'read', max(1, count($ids)));
        [$ownerId, $out] = $this->lock()->shared(function () use ($deviceId, $ids): array {
            $db = $this->vdb();
            $ownerId = (int) $this->device($db, $deviceId)['owner_id'];
            $out = ['entries' => [], 'missing' => [], 'remaining' => []];
            $size = 0;
            foreach ($ids as $id) {
                if ($size > self::MAX_ANSWER) {
                    $out['remaining'][] = $id;
                    continue;
                }
                $row = $this->resolver()->object('entry', $id);
                $key = $row === null || $this->permission($db, $deviceId, $ownerId, 'entry', $row) === null ? null : $db->fetchOne(
                    "SELECT sealed_dek FROM vault_device_keys WHERE object_type = 'entry' AND object_id = ? AND device_id = ? AND key_epoch = ?",
                    [$id, $deviceId, (int) $row['key_epoch']]
                );
                if ($key === null) {
                    $out['missing'][] = $id;
                    continue;
                }
                $out['entries'][] = [
                    'id' => $id,
                    'uuid' => (string) $row['uuid'],
                    'group_id' => (int) $row['group_id'],
                    'owner_id' => $ownerId,
                    'version' => (int) $row['version'],
                    'created_at' => (int) $row['created_at'],
                    'updated_at' => (int) $row['updated_at'],
                ] + $this->sealed($row, $key);
                $size += strlen((string) $row['ciphertext']) + strlen((string) $key['sealed_dek']);
            }
            return [$ownerId, $out];
        });
        if ($out['entries'] !== []) {
            $this->audit('device_sync', ['actor_user_id' => $ownerId, 'device_id' => $deviceId, 'via' => 'api', 'count' => count($out['entries'])]);
        }
        return $out;
    }

    // New entries, all or none. Safe to repeat after a lost answer: a uuid that is there already is reported, not written.
    /** @return list<array{uuid:string, status:string, id?:int, version?:int}> status: created, exists or deleted */
    public function create(int $deviceId, int $groupId, #[\SensitiveParameter] array $entries): array
    {
        if (count($entries) > self::MAX_BATCH) {
            throw new VaultException('too_many');
        }
        $new = [];
        foreach ($entries as $e) {
            if (! is_array($e) || ! is_array($e['payload'] ?? null) || isset($new[$uuid = self::uuid($e['uuid'] ?? null)])) {
                throw new VaultException('payload_invalid');
            }
            $new[$uuid] = EntryPayload::validate($e['payload']);
        }
        if ($new === []) {
            throw new VaultException('payload_invalid');
        }
        $this->spend($deviceId, 'write', count($new));
        return $this->write($deviceId, function (VaultDb $db, int $ownerId) use ($deviceId, $groupId, $new): array {
            $this->requireWritable($db, $deviceId, $ownerId, 'group', $this->resolver()->object('group', $groupId));
            $out = [];
            foreach ($new as $uuid => $payload) {
                $uuid = (string) $uuid; // an all-digit uuid became an array key of its own kind
                $known = $this->known($db, $deviceId, $ownerId, 'entry', $uuid);
                if ($known !== null) {
                    $out[] = ['uuid' => $uuid] + $known;
                    continue;
                }
                $id = $this->store()->createEntry($ownerId, $groupId, $payload, $uuid);
                $out[] = ['uuid' => $uuid, 'status' => 'created', 'id' => $id, 'version' => 1];
            }
            return $out;
        });
    }

    /** @return array{status:string, id?:int} */
    public function createGroup(int $deviceId, mixed $uuid, int $parentId, #[\SensitiveParameter] array $payload): array
    {
        $uuid = self::uuid($uuid);
        $payload = EntryPayload::validateGroup($payload);
        $this->spend($deviceId, 'write');
        return $this->write($deviceId, function (VaultDb $db, int $ownerId) use ($deviceId, $uuid, $parentId, $payload): array {
            $this->requireWritable($db, $deviceId, $ownerId, 'group', $this->resolver()->object('group', $parentId));
            return $this->known($db, $deviceId, $ownerId, 'group', $uuid)
                ?? ['status' => 'created', 'id' => $this->store()->createGroup($ownerId, $parentId, $payload, 'normal', $uuid)];
        });
    }

    // The whole payload, and the group it is in now. A move to a group more people read is refused: sharing is a person's
    // decision, made where they see who they share with.
    /** @return array<string,mixed> */
    public function update(int $deviceId, int $entryId, int $expectedVersion, int $groupId, #[\SensitiveParameter] array $payload): array
    {
        $json = EntryPayload::encode(EntryPayload::validate($payload));
        unset($payload);
        try {
            $this->spend($deviceId, 'write');
            return $this->write($deviceId, function (VaultDb $db, int $ownerId) use ($deviceId, $entryId, $expectedVersion, $groupId, $json): array {
                $this->store()->reconcileBeforeWrite('entry', $entryId);
                $row = $this->requireWritable($db, $deviceId, $ownerId, 'entry', $this->resolver()->object('entry', $entryId));
                if ((int) $row['version'] !== $expectedVersion) {
                    return ['ok' => false, 'reason' => 'conflict', 'version' => (int) $row['version']];
                }
                if ((int) $row['group_id'] !== $groupId) {
                    $this->requireWritable($db, $deviceId, $ownerId, 'group', $this->resolver()->object('group', $groupId));
                    $this->grants()->reconcileExpired('group', $groupId);
                    $before = $this->resolver()->effective('entry', $entryId, $this->now(), $row);
                    $after = $this->resolver()->effective('entry', $entryId, $this->now(), ['group_id' => $groupId] + $row);
                    if (array_diff_key($after, $before) !== []) {
                        throw new VaultException('human_only');
                    }
                }
                $this->rekeyer()->replaceEntry($db, $row, $json, $groupId);
                $this->audit('update', ['actor_user_id' => $ownerId, 'object_type' => 'entry', 'object_id' => $entryId]);
                ServerEvents::changed($this->container, $entryId, $expectedVersion + 1);
                return ['ok' => true, 'version' => $expectedVersion + 1, 'key_epoch' => (int) $row['key_epoch'] + 1];
            });
        } finally {
            sodium_memzero($json);
        }
    }

    /** @return array<string,mixed> */
    public function delete(int $deviceId, int $entryId, int $expectedVersion): array
    {
        $this->spend($deviceId, 'delete');
        return $this->write($deviceId, function (VaultDb $db, int $ownerId) use ($deviceId, $entryId, $expectedVersion): array {
            $row = $this->resolver()->object('entry', $entryId);
            if ($row === null && $db->fetchOne("SELECT 1 AS x FROM vault_device_tombstones WHERE device_id = ? AND object_type = 'entry' AND object_id = ?", [$deviceId, $entryId]) !== null) {
                return ['ok' => true];
            }
            $row = $this->requireWritable($db, $deviceId, $ownerId, 'entry', $row);
            if ((int) $row['version'] !== $expectedVersion) {
                return ['ok' => false, 'reason' => 'conflict', 'version' => (int) $row['version']];
            }
            if ($db->fetchOne("SELECT 1 AS x FROM vault_grants WHERE subject_type = 'entry' AND subject_id = ? AND grantee_id = ?", [$entryId, ServerPrincipal::ID]) !== null) {
                throw new VaultException('human_only'); // a service on this server reads it
            }
            $this->audit('delete', ['actor_user_id' => $ownerId, 'object_type' => 'entry', 'object_id' => $entryId]);
            $this->store()->purgeEntry($db, $entryId, $ownerId);
            return ['ok' => true];
        });
    }

    public static function fingerprint(string $publicKey): string
    {
        $bits = '';
        foreach (str_split(substr(sodium_crypto_generichash($publicKey, '', 32), 0, 10)) as $byte) {
            $bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $five) {
            $out .= 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[bindec($five)];
        }
        return implode('-', str_split($out, 4));
    }

    // One exclusive transaction as the device, which is checked again inside it.
    private function write(int $deviceId, callable $fn): array
    {
        return AuditModel::asDevice($this->container, $deviceId, fn (): array => $this->lock()->exclusive(function () use ($deviceId, $fn): array {
            $db = $this->vdb();
            return $fn($db, (int) $this->device($db, $deviceId)['owner_id']);
        }));
    }

    // Replaces the device's groups and settles every object it had or now has.
    /** @param array<int,string> $groups */
    private function giveGroups(VaultDb $db, int $ownerId, int $deviceId, array $groups, #[\SensitiveParameter] string $ownerSk): void
    {
        if ($groups === []) {
            throw new VaultException('payload_invalid');
        }
        if ($this->rekeyer()->currentPrincipal($db, $ownerId, $ownerSk) === null) {
            throw new VaultException('not_found');
        }
        foreach ($groups as $groupId => $permission) {
            if (! in_array($permission, ['read', 'write'], true)) {
                throw new VaultException('payload_invalid');
            }
            if (($this->resolver()->effective('group', (int) $groupId, $this->now())[$ownerId] ?? null) !== ObjectStore::OWNER) {
                throw new VaultException('not_found');
            }
        }
        $touched = [];
        foreach (array_unique([...array_keys($this->given($db, $deviceId)), ...array_keys($groups)]) as $groupId) {
            foreach ($this->resolver()->subtree('group', (int) $groupId) as [$type, $id]) {
                $touched[$type.$id] = [$type, $id];
            }
        }
        $db->execute('DELETE FROM vault_device_groups WHERE device_id = ?', [$deviceId]);
        foreach ($groups as $groupId => $permission) {
            $db->insert('vault_device_groups', ['device_id' => $deviceId, 'group_id' => (int) $groupId, 'permission' => $permission], null);
        }
        foreach ($touched as [$type, $id]) {
            $this->grants()->settleDevices($db, $type, $id, $ownerId, $ownerSk);
        }
    }

    // An object the device may change, or the refusal: not_found when it may not even read it, read_only when it may.
    private function requireWritable(VaultDb $db, int $deviceId, int $ownerId, string $type, ?array $row): array
    {
        return match ($row === null ? null : $this->permission($db, $deviceId, $ownerId, $type, $row)) {
            'write' => $row,
            'read' => throw new VaultException('read_only'),
            default => throw new VaultException('not_found'),
        };
    }

    // The device's permission on an object: the highest among the groups it was given that hold it.
    private function permission(VaultDb $db, int $deviceId, int $ownerId, string $type, array $row): ?string
    {
        if ((int) $row['owner_id'] !== $ownerId) {
            return null;
        }
        $groups = $this->resolver()->ancestors($type, $row);
        if ($type === 'group') {
            $groups[] = (int) $row['id'];
        }
        $may = array_intersect_key($this->given($db, $deviceId), array_flip($groups));
        return $may === [] ? null : (in_array('write', $may, true) ? 'write' : 'read');
    }

    // What the owner's vault or the device's tombstones already hold under a uuid; null when it is free.
    private function known(VaultDb $db, int $deviceId, int $ownerId, string $type, string $uuid): ?array
    {
        $row = $db->fetchOne('SELECT * FROM '.RecipientResolver::TABLES[$type].' WHERE owner_id = ? AND uuid = ?', [$ownerId, $uuid]);
        if ($row !== null) {
            if ($this->permission($db, $deviceId, $ownerId, $type, $row) === null) {
                throw new VaultException('uuid_conflict');
            }
            return ['status' => 'exists', 'id' => (int) $row['id']] + ($type === 'entry' ? ['version' => (int) $row['version']] : []);
        }
        $gone = $db->fetchOne('SELECT 1 AS x FROM vault_device_tombstones WHERE device_id = ? AND object_type = ? AND uuid = ?', [$deviceId, $type, $uuid]);
        return $gone === null ? null : ['status' => 'deleted'];
    }

    // The active device of an active person, or bad_device. Inside the lock, so nothing goes on after devices are turned off.
    private function device(VaultDb $db, int $deviceId): array
    {
        $this->requireOn();
        $d = $db->fetchOne("SELECT * FROM vault_devices WHERE id = ? AND state = 'active'", [$deviceId]);
        if ($d === null || ! $this->isPerson($db, (int) $d['owner_id'])) {
            throw new VaultException('bad_device');
        }
        return $d;
    }

    // An active Kanboard user with a human vault, who is not on the Agents roster.
    private function isPerson(VaultDb $db, int $userId): bool
    {
        return $db->fetchOne(
            "SELECT 1 AS x FROM vault_principals p JOIN users u ON u.id = p.live_user_id WHERE p.user_id = ? AND p.kind = 'human' AND p.state <> 'orphaned' AND u.is_active = ?",
            [$userId, 1]
        ) !== null && ! AgentRoster::of($this->container)->isAgent($userId);
    }

    private function liveUser(int $principalId): ?int
    {
        $p = $this->vdb()->fetchOne('SELECT live_user_id FROM vault_principals WHERE user_id = ?', [$principalId]);
        return $p === null || $p['live_user_id'] === null ? null : (int) $p['live_user_id'];
    }

    /** @return array<int,string> group id => 'read' or 'write' */
    private function given(VaultDb $db, int $deviceId): array
    {
        $out = [];
        foreach ($db->fetchAll('SELECT group_id, permission FROM vault_device_groups WHERE device_id = ? ORDER BY group_id', [$deviceId]) as $g) {
            $out[(int) $g['group_id']] = (string) $g['permission'];
        }
        return $out;
    }

    private function countIn(VaultDb $db, int $ownerId, string $state): int
    {
        $since = $state === 'pending' ? $this->now() - self::PENDING_TTL : -1;
        return (int) $db->fetchOne('SELECT COUNT(*) AS n FROM vault_devices WHERE owner_id = ? AND state = ? AND created_at > ?', [$ownerId, $state, $since])['n'];
    }

    private function pendingEnded(array $d): bool
    {
        return (int) $d['created_at'] + self::PENDING_TTL <= $this->now();
    }

    private function sealed(array $row, array $key): array
    {
        return ['key_epoch' => (int) $row['key_epoch'], 'crypto_v' => (int) $row['crypto_v'], 'nonce' => (string) $row['nonce'], 'ciphertext' => (string) $row['ciphertext'], 'sealed_dek' => (string) $key['sealed_dek']];
    }

    private function spend(int $deviceId, string $what, int $cost = 1): void
    {
        [$burst, $hourly] = self::LIMITS[$what];
        if (! $this->limiter()->consume(self::bucket($deviceId, $what), $burst, $hourly / 3600, $cost)) {
            throw new VaultException('rate_limited');
        }
    }

    private function requireOn(): void
    {
        if (! $this->enabled()) {
            throw new VaultException('devices_off');
        }
    }

    private static function uuid(mixed $uuid): string
    {
        if (! is_string($uuid) || preg_match(self::UUID, $uuid) !== 1) {
            throw new VaultException('payload_invalid');
        }
        return $uuid;
    }

    private static function hash(string $s): string
    {
        return bin2hex(sodium_crypto_generichash($s, '', 32));
    }

    private static function ipKey(string $ip): string
    {
        return bin2hex(sodium_crypto_generichash($ip === '' ? 'unknown' : $ip, '', 16));
    }

    private static function b64u(string $s): string
    {
        return sodium_bin2base64($s, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    private function audit(string $action, array $cols): void
    {
        AuditModel::of($this->container, $this->clock)->record($action, $cols);
    }

    private function store(): ObjectStore
    {
        return new ObjectStore($this->container, $this->clock);
    }

    private function grants(): GrantModel
    {
        return new GrantModel($this->container, $this->clock);
    }

    private function rekeyer(): Rekeyer
    {
        return new Rekeyer($this->container, $this->clock);
    }

    private function resolver(): RecipientResolver
    {
        return new RecipientResolver($this->container);
    }

    private function limiter(): RateLimiter
    {
        return new RateLimiter($this->container, null, $this->clock);
    }

    private function vdb(): VaultDb
    {
        return new VaultDb($this->container);
    }

    private function lock(): VaultLock
    {
        return new VaultLock($this->container);
    }

    private function now(): int
    {
        return (int) ($this->clock)();
    }
}

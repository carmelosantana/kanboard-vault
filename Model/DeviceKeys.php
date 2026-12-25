<?php
namespace Kanboard\Plugin\Vault\Model;

use Closure;
use Kanboard\Core\Base;
use Kanboard\Plugin\Vault\Crypto\Sealer;

// Object keys sealed to paired devices, for the services that seal, re-key, move and delete objects. A device is not a
// principal: it holds no grant and never opens a DEK here. It covers an object when it is active, belongs to the object's
// owner (a live human) and was given a group the object is in or below.
//
// Every method runs inside the caller's exclusive lock. DeviceVault is the service a person or a device talks to.
class DeviceKeys extends Base
{
    private const CHUNK = 500;

    private Closure $clock;

    public function __construct($container, ?callable $clock = null)
    {
        parent::__construct($container);
        $this->clock = Closure::fromCallable($clock ?? time(...));
    }

    // Seals the DEK to every device that covers the object and has no key row at this epoch yet.
    public function seal(VaultDb $db, string $type, int $id, int $keyEpoch, #[\SensitiveParameter] string $dek): void
    {
        $row = $this->resolver()->object($type, $id);
        foreach ($row === null ? [] : $this->covering($db, $type, $row) as $deviceId => $pk) {
            $has = $db->fetchOne('SELECT key_epoch FROM vault_device_keys WHERE object_type = ? AND object_id = ? AND device_id = ?', [$type, $id, $deviceId]);
            if ($has !== null && (int) $has['key_epoch'] === $keyEpoch) {
                continue;
            }
            $db->execute('DELETE FROM vault_device_keys WHERE object_type = ? AND object_id = ? AND device_id = ?', [$type, $id, $deviceId]);
            $db->insert('vault_device_keys', [
                'object_type' => $type,
                'object_id' => $id,
                'device_id' => $deviceId,
                'key_epoch' => $keyEpoch,
                'sealed_dek' => base64_encode(Sealer::sealDeviceDek($dek, $type, $id, $keyEpoch, $deviceId, $pk)),
            ], null);
        }
    }

    /** @param list<int> $ids */
    public function drop(VaultDb $db, string $type, array $ids): void
    {
        foreach (array_chunk($ids, self::CHUNK) as $chunk) {
            $db->execute('DELETE FROM vault_device_keys WHERE object_type = ? AND object_id IN ('.RecipientResolver::marks($chunk).')', [$type, ...$chunk]);
        }
    }

    // Deletes the key rows of devices that no longer cover the object. True when there were any: the caller re-keys it.
    public function dropUncovered(VaultDb $db, string $type, array $row): bool
    {
        $held = array_column($db->fetchAll('SELECT device_id FROM vault_device_keys WHERE object_type = ? AND object_id = ?', [$type, (int) $row['id']]), 'device_id');
        $lost = $held === [] ? [] : array_values(array_diff(array_map('intval', $held), array_keys($this->covering($db, $type, $row))));
        if ($lost === []) {
            return false;
        }
        $db->execute('DELETE FROM vault_device_keys WHERE object_type = ? AND object_id = ? AND device_id IN ('.RecipientResolver::marks($lost).')', [$type, (int) $row['id'], ...$lost]);
        return true;
    }

    // Before the objects are deleted: a tombstone for each device that could read one, then their key rows go.
    /** @param list<int> $ids */
    public function bury(VaultDb $db, string $type, array $ids): void
    {
        foreach (array_chunk($ids, self::CHUNK) as $chunk) {
            $rows = $db->fetchAll(
                'SELECT k.device_id, k.object_id, o.uuid FROM vault_device_keys k JOIN '.RecipientResolver::TABLES[$type].' o ON o.id = k.object_id WHERE k.object_type = ? AND k.object_id IN ('.RecipientResolver::marks($chunk).')',
                [$type, ...$chunk]
            );
            foreach ($rows as $r) {
                $db->insert('vault_device_tombstones', [
                    'device_id' => (int) $r['device_id'],
                    'object_type' => $type,
                    'object_id' => (int) $r['object_id'],
                    'uuid' => (string) $r['uuid'],
                    'deleted_at' => $this->now(),
                ], null);
            }
        }
        $this->drop($db, $type, $ids);
    }

    // Ends a device: its token, groups, keys and tombstones go, and everything it could read is queued for a new key.
    // Returns those objects. Its row stays for a while, so the owner's activity can still name it.
    /** @param array<string,mixed> $audit @return list<array{0:string,1:int}> */
    public function revoke(VaultDb $db, int $deviceId, array $audit): array
    {
        $objects = [];
        $rekeyer = new Rekeyer($this->container, $this->clock);
        foreach ($db->fetchAll('SELECT object_type, object_id FROM vault_device_keys WHERE device_id = ? ORDER BY object_type, object_id', [$deviceId]) as $k) {
            $type = (string) $k['object_type'];
            $row = $this->resolver()->object($type, (int) $k['object_id']);
            if ($row !== null) {
                $rekeyer->enqueue($db, $type, (int) $row['id'], (int) $row['key_epoch']);
                $objects[] = [$type, (int) $row['id']];
            }
        }
        $this->clear($db, $deviceId);
        $db->execute("UPDATE vault_devices SET state = 'revoked', token_hash = '', revoked_at = ? WHERE id = ?", [$this->now(), $deviceId]);
        AuditModel::of($this->container, $this->clock)->record('device_revoke', ['device_id' => $deviceId] + $audit);
        return $objects;
    }

    // Every device of a person, when their factors are replaced (a recovery).
    /** @param array<string,mixed> $context the caller's actor_kind and via */
    public function revokeAll(VaultDb $db, int $ownerId, array $context): void
    {
        foreach ($db->fetchAll("SELECT id FROM vault_devices WHERE owner_id = ? AND state <> 'revoked' ORDER BY id", [$ownerId]) as $d) {
            $this->revoke($db, (int) $d['id'], ['actor_user_id' => $ownerId] + $context);
        }
    }

    // Every device of a deleted user.
    public function forget(VaultDb $db, int $ownerId): void
    {
        foreach ($db->fetchAll('SELECT id FROM vault_devices WHERE owner_id = ?', [$ownerId]) as $d) {
            $this->remove($db, (int) $d['id']);
        }
    }

    // Devices nobody approved in time, revoked ones past their time, and old tombstones. Returns how many devices went.
    public function purge(VaultDb $db): int
    {
        $now = $this->now();
        $old = $db->fetchAll(
            "SELECT id FROM vault_devices WHERE (state = 'pending' AND created_at <= ?) OR (state = 'revoked' AND revoked_at <= ?)",
            [$now - DeviceVault::PENDING_TTL, $now - DeviceVault::REVOKED_TTL]
        );
        foreach ($old as $d) {
            $this->remove($db, (int) $d['id']);
        }
        $db->execute('DELETE FROM vault_device_tombstones WHERE deleted_at <= ?', [$now - DeviceVault::TOMBSTONE_TTL]);
        return count($old);
    }

    // Explicit as well as cascaded, like every other delete here: nothing may outlive the device without foreign keys.
    private function remove(VaultDb $db, int $deviceId): void
    {
        $this->clear($db, $deviceId);
        $db->execute('DELETE FROM vault_devices WHERE id = ?', [$deviceId]);
    }

    private function clear(VaultDb $db, int $deviceId): void
    {
        foreach (['vault_device_keys', 'vault_device_groups', 'vault_device_tombstones'] as $table) {
            $db->execute('DELETE FROM '.$table.' WHERE device_id = ?', [$deviceId]);
        }
        $db->execute('DELETE FROM vault_rate WHERE bucket LIKE ?', [DeviceVault::bucket($deviceId, '%')]);
    }

    // The devices that cover the object: id => raw public key.
    /** @return array<int,string> */
    private function covering(VaultDb $db, string $type, array $row): array
    {
        $devices = $db->fetchAll(
            "SELECT d.id, d.public_key FROM vault_devices d JOIN vault_principals p ON p.user_id = d.owner_id
             WHERE d.owner_id = ? AND d.state = 'active' AND p.kind = 'human' AND p.live_user_id IS NOT NULL ORDER BY d.id",
            [(int) $row['owner_id']]
        );
        if ($devices === []) {
            return [];
        }
        $groups = $this->resolver()->ancestors($type, $row);
        if ($type === 'group') {
            $groups[] = (int) $row['id'];
        }
        if ($groups === []) {
            return [];
        }
        $given = array_flip(array_map('intval', array_column(
            $db->fetchAll('SELECT DISTINCT device_id FROM vault_device_groups WHERE group_id IN ('.RecipientResolver::marks($groups).')', $groups),
            'device_id'
        )));
        $out = [];
        foreach ($devices as $d) {
            if (isset($given[(int) $d['id']])) {
                $out[(int) $d['id']] = (string) base64_decode((string) $d['public_key'], true);
            }
        }
        return $out;
    }

    private function resolver(): RecipientResolver
    {
        return new RecipientResolver($this->container);
    }

    private function now(): int
    {
        return (int) ($this->clock)();
    }
}

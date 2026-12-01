<?php
namespace Kanboard\Plugin\Vault\Model;

use Closure;
use Kanboard\Core\Base;

class ServerTarget extends Base
{
    private Closure $clock;

    public function __construct($container, ?callable $clock = null)
    {
        parent::__construct($container);
        $this->clock = $clock !== null ? Closure::fromCallable($clock) : static fn (): int => time();
    }

    public function designate(int $ownerId, int $groupId, array $consumers, #[\SensitiveParameter] string $ownerSk): void
    {
        try {
            (new VaultLock($this->container))->exclusive(function () use ($ownerId, $groupId, $consumers, $ownerSk): void {
                $db = new VaultDb($this->container);
                $this->requirePermission($db, $ownerId, $groupId, $ownerSk);
                if (! ServerPrincipal::of($this->container)->isOn()) {
                    throw new VaultException('server_off');
                }
                if (! array_is_list($consumers) || in_array('Vault', $consumers, true)) {
                    throw new VaultException('payload_invalid');
                }
                $allowed = ServerGrant::encodeList(ServerGrant::consumers($consumers));
                $record = $this->live($groupId);
                if ($record !== null && (int) $record['owner_id'] !== $ownerId) {
                    $this->revokeRecord($db, $record, ['actor_user_id' => $ownerId]);
                    $record = null;
                }
                if ($record === null) {
                    $db->insert('vault_server_targets', [
                        'group_id' => $groupId,
                        'owner_id' => $ownerId,
                        'consumers' => $allowed,
                        'created_by' => $ownerId,
                        'created_at' => ($this->clock)(),
                    ]);
                } else {
                    $db->execute('UPDATE vault_server_targets SET consumers = ? WHERE id = ?', [$allowed, (int) $record['id']]);
                }
                AuditModel::of($this->container, $this->clock)->record('server_target_grant', [
                    'actor_user_id' => $ownerId, 'object_type' => 'group', 'object_id' => $groupId,
                    'consumers' => $allowed,
                ]);
            });
        } finally {
            sodium_memzero($ownerSk);
        }
    }

    public function revoke(int $ownerId, int $groupId, #[\SensitiveParameter] string $ownerSk): void
    {
        try {
            (new VaultLock($this->container))->exclusive(function () use ($ownerId, $groupId, $ownerSk): void {
                $db = new VaultDb($this->container);
                $this->requirePermission($db, $ownerId, $groupId, $ownerSk);
                $record = $this->live($groupId);
                if ($record === null) {
                    throw new VaultException('not_found');
                }
                $this->revokeRecord($db, $record, ['actor_user_id' => $ownerId]);
            });
        } finally {
            sodium_memzero($ownerSk);
        }
    }

    // Called by the orphan sweep inside its exclusive transaction.
    public function revokeOwnedBy(VaultDb $db, int $ownerId): void
    {
        $records = $db->fetchAll(
            'SELECT id, group_id, consumers FROM vault_server_targets WHERE owner_id = ? AND revoked_at IS NULL ORDER BY id',
            [$ownerId]
        );
        foreach ($records as $record) {
            $this->revokeRecord($db, $record, ['actor_kind' => 'system']);
        }
    }

    private function revokeRecord(VaultDb $db, array $record, array $actor): void
    {
        $db->execute('UPDATE vault_server_targets SET revoked_at = ? WHERE id = ?', [($this->clock)(), (int) $record['id']]);
        AuditModel::of($this->container, $this->clock)->record('server_target_revoke', $actor + [
            'object_type' => 'group', 'object_id' => (int) $record['group_id'], 'consumers' => $record['consumers'],
        ]);
    }

    public function live(int $groupId): ?array
    {
        return (new VaultDb($this->container))->fetchOne(
            'SELECT id, group_id, owner_id, consumers, created_by, created_at, revoked_at
             FROM vault_server_targets WHERE group_id = ? AND revoked_at IS NULL',
            [$groupId]
        );
    }

    public function eligible(int $groupId): bool
    {
        return (new VaultDb($this->container))->fetchOne(
            "SELECT g.id FROM vault_groups g JOIN vault_principals p ON p.user_id = g.owner_id
             WHERE g.id = ? AND g.kind <> ? AND p.kind = 'human'",
            [$groupId, AgentVault::KIND]
        ) !== null;
    }

    private function requirePermission(VaultDb $db, int $ownerId, int $groupId, #[\SensitiveParameter] string $ownerSk): void
    {
        try {
            $store = new ObjectStore($this->container, $this->clock);
            if ($store->permission($ownerId, 'group', $groupId) !== ObjectStore::OWNER || ! $this->eligible($groupId)) {
                throw new VaultException('not_found');
            }
            if ((new Rekeyer($this->container, $this->clock))->currentPrincipal($db, $ownerId, $ownerSk) === null) {
                throw new VaultException('not_found');
            }
        } finally {
            sodium_memzero($ownerSk);
        }
    }
}

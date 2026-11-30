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
                $actorKind = $this->requirePermission($db, $ownerId, $groupId, $ownerSk);
                if (! ServerPrincipal::of($this->container)->isOn()) {
                    throw new VaultException('server_off');
                }
                if (! array_is_list($consumers)) {
                    throw new VaultException('payload_invalid');
                }
                $allowed = ServerGrant::encodeList(ServerGrant::consumers($consumers));
                $record = $this->live($groupId);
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
                $this->audit($db, 'server_target_grant', $ownerId, $groupId, $actorKind, $allowed);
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
                $actorKind = $this->requirePermission($db, $ownerId, $groupId, $ownerSk);
                $record = $this->live($groupId);
                if ($record === null) {
                    throw new VaultException('not_found');
                }
                $db->execute('UPDATE vault_server_targets SET revoked_at = ? WHERE id = ?', [($this->clock)(), (int) $record['id']]);
                $this->audit($db, 'server_target_revoke', $ownerId, $groupId, $actorKind);
            });
        } finally {
            sodium_memzero($ownerSk);
        }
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
        $group = (new VaultDb($this->container))->fetchOne('SELECT kind FROM vault_groups WHERE id = ?', [$groupId]);
        return $group !== null && $group['kind'] !== AgentVault::KIND;
    }

    private function requirePermission(VaultDb $db, int $ownerId, int $groupId, #[\SensitiveParameter] string $ownerSk): string
    {
        try {
            $store = new ObjectStore($this->container, $this->clock);
            if ($store->permission($ownerId, 'group', $groupId) !== ObjectStore::OWNER || ! $this->eligible($groupId)) {
                throw new VaultException('not_found');
            }
            $principal = (new Rekeyer($this->container, $this->clock))->currentPrincipal($db, $ownerId, $ownerSk);
            if ($principal === null) {
                throw new VaultException('not_found');
            }
            return $principal['kind'];
        } finally {
            sodium_memzero($ownerSk);
        }
    }

    // Only target metadata is recorded here. The two callers supply fixed actions and canonical consumer names.
    private function audit(VaultDb $db, string $action, int $ownerId, int $groupId, string $actorKind, ?string $consumers = null): void
    {
        $via = PHP_SAPI === 'cli' ? 'cli' : ((new VaultSession($this->container))->isApiRequest() ? 'api' : 'ui');
        $db->insert('vault_audit', [
            'created_at' => ($this->clock)(),
            'actor_user_id' => $ownerId,
            'actor_kind' => $via === 'cli' ? 'cli' : $actorKind,
            'action' => $action,
            'object_type' => 'group',
            'object_id' => $groupId,
            'via' => $via,
            'consumers' => $consumers,
        ]);
    }
}

<?php
namespace Kanboard\Plugin\Vault\Model;

use JsonRPC\Exception\AccessDeniedException;
use Kanboard\Core\Base;

// The handlers behind mcp-tools.json (docs/security.md, "MCP"). McpServer has signed the token's user in; every handler
// checks that user again. They read metadata only: ids, states, caps, settings from an allowlist and fixed sentences.
// Nothing here may open, list or store what a vault holds, or write anything at all (a read-only token may call them):
// McpVaultTest scans this file for the names of the methods that do.
final class McpVault extends Base
{
    private const MAX_ROWS = 50;

    // ---- vault_access: the caller's own vault and agents -----------------------------------------------------------

    public function status(): array
    {
        $userId = $this->userId();
        $principal = (new PrincipalModel($this->container))->get($userId);
        // A deleted owner's principal can still hold a reused user id; it is not this user's vault.
        $kind = $principal !== null && $principal['live'] ? $principal['kind'] : 'none';
        $status = ['vault' => $kind, 'agents_available' => AgentRoster::of($this->container)->available()];
        if ($kind === 'agent') {
            $status['reads_per_hour'] = AgentVault::of($this->container)->readCap($userId);
        }
        return $status;
    }

    // The caller's own agents only, for an app admin too, as the agents page has it.
    public function agents(array $args): array
    {
        $vault = AgentVault::of($this->container);
        $page = self::page($vault->agentsOf($this->userId()), 'agents', $args);
        $page['agents'] = array_map(static fn (array $a): array => [
            'id' => $a['id'],
            'username' => $a['username'],
            'state' => $a['state'],
            'reads_per_hour' => $vault->readCap($a['id']),
        ], $page['agents']);
        return $page;
    }

    // ---- vault_health: what Settings → Vault shows, for app admins -------------------------------------------------

    public function checks(): array
    {
        $this->adminId();
        $checks = [];
        foreach ((new DeploymentChecks($this->container))->run($this->request) as $name => $check) {
            $checks[] = ['name' => $name, 'ok' => $check['ok'], 'message' => $check['message']];
        }
        return ['server_sharing' => ServerPrincipal::of($this->container)->isOn(), 'checks' => $checks];
    }

    // An allowlist: a new setting, or one that names an address, never appears here by itself.
    public function policy(): array
    {
        $this->adminId();
        $settings = new VaultSettings($this->container);
        return [
            'recovery_policy' => $settings->get(VaultSettings::POLICY),
            'hardware_keys_required' => $settings->get('vault_hw_required') === 1,
            'idle_lock_minutes' => $settings->get('vault_idle_timeout'),
            'link_max_expiry_seconds' => $settings->get('vault_share_max_expiry'),
            'link_reveals_per_ip_10_minutes' => $settings->get('vault_reveal_limit'),
            'agent_reads_per_hour_max' => $settings->get('vault_agent_cap_max'),
            'server_reads_per_hour_max' => $settings->get('vault_server_rate_max'),
            'server_read_burst_max' => $settings->get('vault_server_burst_max'),
            'audit_retention_days' => $settings->get('vault_audit_retention_days'),
        ];
    }

    public function atRisk(array $args): array
    {
        $this->adminId();
        return self::page((new OrphanService($this->container))->atRisk(), 'entries', $args);
    }

    public function orphans(array $args): array
    {
        return self::page((new OrphanService($this->container))->orphans($this->adminId()), 'entries', $args);
    }

    public function integrity(array $args): array
    {
        $faults = AuditModel::of($this->container)->integrityFaults($this->adminId(), self::limit($args));
        $this->timezoneModel->setCurrentTimezone();
        return [
            'count' => $faults['count'],
            'objects' => array_map(static fn (array $o): array => [
                'object_type' => $o['object_type'],
                'object_id' => $o['object_id'],
                'last_at' => date(DATE_ATOM, $o['last_at']),
            ], $faults['objects']),
            'truncated' => $faults['count'] > count($faults['objects']),
        ];
    }

    private function userId(): int
    {
        $userId = (int) $this->userSession->getId();
        if ($userId < 1) {
            throw new AccessDeniedException();
        }
        return $userId;
    }

    private function adminId(): int
    {
        $userId = $this->userId();
        if (! $this->userSession->isAdmin()) {
            throw new AccessDeniedException();
        }
        return $userId;
    }

    private static function limit(array $args): int
    {
        return max(1, min(self::MAX_ROWS, (int) ($args['limit'] ?? self::MAX_ROWS)));
    }

    private static function page(array $rows, string $name, array $args): array
    {
        $offset = max(0, (int) ($args['offset'] ?? 0));
        $next = $offset + self::limit($args);
        return [$name => array_slice($rows, $offset, self::limit($args)), 'next_offset' => $next < count($rows) ? $next : null];
    }
}

<?php
namespace Kanboard\Plugin\Vault\Controller;

use Kanboard\Plugin\Vault\Model\DeviceVault;
use Kanboard\Plugin\Vault\Model\VaultException;

// A person's paired devices (README: Paired devices).
//
//   GET  vault/devices          the page: a pairing code, devices waiting for approval, paired ones and removed ones.
//   POST vault/devices/start    a one-use pairing code, shown once: JSON to vault-devices.js ({ok, link, expires_at}), or for
//                               a native form POST this page rendered with it (no-store, never in a URL).
//   POST vault/devices/approve  {device_id, key_hash, groups: {<group id>: read|write}, passphrase[, assertion]}
//   POST vault/devices/groups   {device_id, groups, passphrase[, assertion]}: what a paired device may reach.
//   POST vault/devices/revoke   {device_id}. Works while the vault is locked, because a lost laptop can't wait.
//
// Approving a device, or giving it other groups, hands out a lasting way to read them without the vault passphrase, so
// both ask for the passphrase again and, for a person with hardware keys, a touch (requireFreshReauth).
class VaultDeviceController extends BaseVaultController
{
    private const NOTICES = ['device_added', 'device_changed_ok', 'device_removed'];

    public function index(): void
    {
        $this->handle(fn () => $this->page());
    }

    public function start(): void
    {
        $this->withKey(function (int $userId): void {
            $this->requireTransport();
            $pairing = $this->devices()->startPairing($userId);
            // Behind a proxy that ends TLS, Kanboard may think it is on http. The app takes https only.
            $base = (string) $this->helper->url->base();
            if ($this->vaultSession()->isHttps()) {
                $base = (string) preg_replace('#^http://#i', 'https://', $base);
            }
            $link = 'powerbank-keys://pair?'.http_build_query(['u' => $base, 'c' => $pairing['code']], '', '&', PHP_QUERY_RFC3986);
            if ($this->request->isAjax()) {
                $this->answer(['link' => $link, 'expires_at' => $pairing['expires_at']]);
            } else {
                $this->page($link);
            }
        });
    }

    public function approve(): void
    {
        $this->withKey(function (int $userId, #[\SensitiveParameter] string $sk): void {
            $this->requireTransport();
            $groups = $this->groups();
            $this->requireFreshReauth($userId, $sk);
            $this->devices()->approve($userId, (int) $this->intParam('device_id'), (string) $this->request->getRawValue('key_hash'), $groups, $sk);
            $this->succeed([], 'device_added');
        });
    }

    public function groupsSave(): void
    {
        $this->withKey(function (int $userId, #[\SensitiveParameter] string $sk): void {
            $this->requireTransport();
            $groups = $this->groups();
            $this->requireFreshReauth($userId, $sk);
            $this->devices()->setGroups($userId, (int) $this->intParam('device_id'), $groups, $sk);
            $this->succeed([], 'device_changed_ok');
        });
    }

    public function revoke(): void
    {
        $this->handle(function (): void {
            $this->requirePostCsrf();
            $sk = $this->vaultSession()->secretKey(); // null while locked: the keys then change at the next unlock
            try {
                $this->devices()->revoke($this->userId(), (int) $this->intParam('device_id'), $sk);
            } finally {
                if ($sk !== null) {
                    sodium_memzero($sk);
                }
            }
            $this->succeed([], 'device_removed');
        });
    }

    protected function returnRoute(): array
    {
        return ['VaultDeviceController', 'index'];
    }

    // The chosen groups: {<id>: 'read'|'write'}; a group left at '' is not chosen. vault-devices.js sends JSON.
    /** @return array<int,string> */
    private function groups(): array
    {
        $raw = $this->request->getRawValue('groups');
        if (is_string($raw)) {
            $raw = json_decode($raw, true, 4);
        }
        $out = [];
        foreach (is_array($raw) ? $raw : [] as $id => $permission) {
            if ($permission === '') {
                continue;
            }
            if (! is_int($id) || ! in_array($permission, ['read', 'write'], true)) {
                throw new VaultException('payload_invalid');
            }
            $out[$id] = $permission;
        }
        if ($out === []) {
            throw new VaultException('device_groups_needed');
        }
        return $out;
    }

    private function page(string $link = ''): void
    {
        $userId = $this->userId();
        $client = $this->clientConfig();
        $state = 'none';
        $groups = [];
        if ($this->principals()->get($userId) !== null) {
            $sk = $this->vaultSession()->secretKey();
            $state = $sk === null ? 'locked' : 'unlocked';
            if ($sk !== null) {
                try {
                    $groups = $this->ownGroups($userId, $sk);
                } finally {
                    sodium_memzero($sk);
                }
            }
        }
        $notice = $this->request->getStringParam('vault_notice');
        $this->respond()->html($this->helper->layout->app('Vault:vault/devices', [
            'title' => t('Paired devices'),
            'client' => $client,
            'https_ok' => $this->vaultSession()->transportAllowed(),
            'enabled' => $this->devices()->enabled(),
            'owner_state' => $state,
            'devices' => $this->devices()->mine($userId),
            'groups' => $groups,
            'hw_keys' => $this->hardwareKeys()->count($userId),
            'error' => $this->codeMessage('vault_error', $client['messages']),
            'notice' => in_array($notice, self::NOTICES, true) ? $client['messages'][$notice] : '',
            'link' => $link,
        ]));
    }

    // The person's own groups in tree order: id => {name, depth, shared}. shared: other people can read it, so an entry a
    // device adds there reaches them too.
    /** @return array<int, array{name:string, depth:int, shared:bool}> */
    private function ownGroups(int $userId, #[\SensitiveParameter] string $sk): array
    {
        $children = [];
        foreach ($this->store()->tree($userId, $sk)['groups'] as $g) {
            if ($g['owner_id'] === $userId && empty($g['integrity_error'])) {
                $children[(int) $g['parent_id']][] = $g;
            }
        }
        $shared = $this->devices()->sharedGroups($userId);
        $out = [];
        $walk = static function (int $parent, int $depth) use (&$walk, &$out, $children, $shared): void {
            foreach ($children[$parent] ?? [] as $g) {
                $out[$g['id']] = ['name' => (string) $g['name'], 'depth' => $depth, 'shared' => in_array($g['id'], $shared, true)];
                $walk($g['id'], $depth + 1);
            }
        };
        $walk(0, 0);
        return $out;
    }

    private function devices(): DeviceVault
    {
        return DeviceVault::of($this->container);
    }
}

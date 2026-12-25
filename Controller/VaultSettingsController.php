<?php
namespace Kanboard\Plugin\Vault\Controller;

use Kanboard\Plugin\Vault\Model\AuditModel;
use Kanboard\Plugin\Vault\Model\ClientIp;
use Kanboard\Plugin\Vault\Model\DeploymentChecks;
use Kanboard\Plugin\Vault\Model\OrphanService;
use Kanboard\Plugin\Vault\Model\ServerPrincipal;
use Kanboard\Plugin\Vault\Model\VaultException;
use Kanboard\Plugin\Vault\Model\VaultSettings;

// Settings → Vault (spec: Admin settings), for Kanboard app admins only. Anyone else gets the generic forbidden
// answer through the hardened handler, on the page and on save alike.
//
//   GET  vault/settings        the form, the effective idle cap, the bound rp_id and origin (read-only, from
//                              Kanboard's Application URL), the deployment checks and the integrity faults.
//   POST vault/settings/save   the form (CSRF). Only the keys in FIELDS are read; anything else posted (rp_id,
//                              application_url, …) is ignored. Every value is validated first, so one bad value
//                              refuses the whole form; then each changed setting is written through VaultSettings::set,
//                              which audits one policy_change per change, and routes the recovery policy through
//                              RecoveryService::setPolicy (T9: never Kanboard's generic config save).
//   POST vault/settings/server Server sharing on (enabled=1) or off (enabled=0, confirmation=turn off). On needs step-up (R2): an
//                              unlocked vault and the admin's vault passphrase, through the passphrase change's throttled
//                              check (RotationService::confirmPassphrase: back-off, the IP bucket, the Argon2 slot, the
//                              failed-guess streak and its audit). Off needs admin, CSRF and a typed confirmation.
//
// The page also lists the orphans (claim and destroy post to OrphanController) and the entries at risk, by entry id
// only. The claim form's groups are the admin's own, decrypted only while their vault is unlocked.
//
// There is no "view vault" or "reset user" action here, and org recovery stays CLI only.
class VaultSettingsController extends BaseVaultController
{
    public const SERVER_OFF_PHRASE = 'turn off';

    private array $invalidFields = [];
    private bool $serverOffModal = false;

    public const FIELDS = [
        VaultSettings::POLICY,
        'vault_hw_required',
        'vault_idle_timeout',
        'vault_share_max_expiry',
        'vault_reveal_limit',
        'vault_agent_cap_max',
        'vault_audit_retention_days',
        'vault_devices_enabled',
        'vault_trusted_proxy_cidrs',
        'vault_server_rate_max',
        'vault_server_burst_max',
    ];

    public function index(): void
    {
        $this->handle(function (): void {
            $this->requireAdmin();
            $settings = new VaultSettings($this->container);
            $values = [];
            foreach (self::FIELDS as $key) {
                $values[$key] = $settings->get($key);
            }
            $session = $this->vaultSession();
            $messages = self::messages();
            $userId = $this->userId();
            $orphans = new OrphanService($this->container);
            // R18: the session's key before any vault lock; null (locked) means no group list. An admin who must still
            // enrol hardware keys counts as locked, as requireUnlocked() has it, and the tree is decrypted only when
            // there is an orphan to claim.
            $sk = $session->secretKey();
            if ($sk !== null && $this->hardwareKeys()->enrolmentRequired($userId)) {
                sodium_memzero($sk);
                $sk = null;
            }
            $orphanList = $orphans->orphans($userId);
            if ($sk !== null && $orphanList === []) {
                sodium_memzero($sk);
                $sk = null;
            }
            $groups = null;
            if ($sk !== null) {
                try {
                    $groups = [];
                    foreach ($this->store()->tree($userId, $sk)['groups'] as $g) {
                        if ($g['owner_id'] === $userId && empty($g['integrity_error'])) {
                            $groups[$g['id']] = $g['name'];
                        }
                    }
                } finally {
                    sodium_memzero($sk);
                }
            }
            $notice = $this->request->getStringParam('vault_notice');
            $errorFields = $this->request->getStringParam('vault_fields');
            $invalidFields = is_string($errorFields) && $this->request->getStringParam('vault_error') === 'payload_invalid'
                ? array_intersect(self::FIELDS, explode(',', $errorFields))
                : [];
            $this->respond()->html($this->helper->layout->config('Vault:config/vault', [
                'title' => t('Vault settings'),
                'vault' => $values,
                'csrf' => $this->token->getReusableCSRFToken(),
                'effective_idle' => intdiv($session->idleTimeout(), 60),
                'session_minutes' => intdiv($session->sessionLifetimeSeconds(), 60),
                'relying_party' => VaultSettings::relyingParty((string) $this->configModel->get('application_url'), $this->vaultSession()->devLocalhost()),
                'checks' => (new DeploymentChecks($this->container))->run($this->request),
                'mapped_cidrs' => array_values(array_filter($settings->trustedProxies(), [ClientIp::class, 'isMappedCidr'])),
                'integrity' => AuditModel::of($this->container)->integrityFaults($this->userId()),
                'share_expiries' => VaultSettings::SHARE_EXPIRIES,
                'error' => $this->codeMessage('vault_error', $messages),
                'invalid_fields' => $invalidFields,
                'saved' => $notice === 'saved',
                'orphan_notice' => match ($notice) {
                    'orphan_claimed' => t('The entry is yours now, re-encrypted under a new key.'),
                    'orphan_destroyed' => t('The entry is deleted.'),
                    default => '',
                },
                'server_on' => ServerPrincipal::of($this->container)->isOn(),
                // A path, not a secret (VAULT_SERVER_KEY_FILE): shown read-only, like the rp_id.
                'server_key_path' => $this->container['vaultServerKeyFile']->path(),
                'orphans' => $orphanList,
                'at_risk' => $orphans->atRisk(),
                'blocked_ids' => $orphans->blockedUserIds($userId),
                'claim_groups' => $groups,
            ]));
        });
    }

    public function save(): void
    {
        $this->handle(function (): void {
            $this->requireAdmin();
            $this->requirePostCsrf();
            $settings = new VaultSettings($this->container);
            $changes = [];
            $this->invalidFields = [];
            foreach (self::FIELDS as $key) {
                $raw = $this->request->getRawValue($key);
                if ($raw === null) {
                    continue;
                }
                try {
                    $value = VaultSettings::normalize($key, $raw);
                } catch (VaultException $e) {
                    if ($e->errorCode() !== 'payload_invalid') {
                        throw $e;
                    }
                    $this->invalidFields[] = $key;
                    continue;
                }
                if ($value !== VaultSettings::normalize($key, $settings->get($key))) {
                    $changes[$key] = $value;
                }
            }
            if ($this->invalidFields !== []) {
                throw new VaultException('payload_invalid');
            }
            foreach ($changes as $key => $value) {
                $settings->set($key, $value, $this->userId());
            }
            $this->succeed([], 'saved');
        });
    }

    public function serverOffConfirm(): void
    {
        $this->handle(function (): void {
            $this->requireAdmin();
            if (! ServerPrincipal::of($this->container)->isOn()) {
                throw new VaultException('not_found');
            }
            $this->respond()->html($this->helper->layout->config('Vault:config/server_off_confirm', [
                'title' => t('Turn Server sharing off'),
                'csrf' => $this->token->getReusableCSRFToken(),
                'phrase' => self::SERVER_OFF_PHRASE,
            ]));
        });
    }

    public function server(): void
    {
        $this->serverOffModal = $this->request->isAjax() && $this->request->isPost()
            && $this->request->getRawValue('enabled') === '0' && $this->request->getRawValue('settings_modal') === '1';
        $this->handle(function (): void {
            $this->requireAdmin();
            $this->requirePostCsrf();
            $server = ServerPrincipal::of($this->container);
            $enabled = (string) $this->request->getRawValue('enabled');
            if ($enabled === '1') {
                $this->requireTransport();
                $sk = $this->requireUnlocked();
                try {
                    $this->rotationService()->confirmPassphrase($this->userId(), $sk, (string) $this->request->getRawValue('passphrase'), $this->clientIp());
                } finally {
                    sodium_memzero($sk);
                }
                $server->enable($this->userId());
            } elseif ($enabled === '0' && $this->request->getRawValue('confirmation') === self::SERVER_OFF_PHRASE) {
                $server->disable($this->userId());
                if ($this->serverOffModal) {
                    $this->redirectTo($this->returnRoute(), ['vault_notice' => 'saved']);
                    return;
                }
            } else {
                throw new VaultException('payload_invalid');
            }
            $this->succeed([], 'saved');
        });
    }

    // Kanboard's modal client displays a fixed message on a failed AJAX form submission.
    protected function fail(int $status, string $reason): void
    {
        if ($this->serverOffModal) {
            $messages = self::messages();
            $message = $reason === 'payload_invalid' ? t('Type “%s” to confirm.', self::SERVER_OFF_PHRASE) : ($messages[$reason] ?? $messages['failed']);
            $this->respond()->json(['ok' => false, 'message' => $message], $status);
            return;
        }
        parent::fail($status, $reason);
    }

    protected function failParams(): array
    {
        return $this->invalidFields === [] ? [] : ['vault_fields' => implode(',', $this->invalidFields)];
    }

    protected function returnRoute(): array
    {
        return ['VaultSettingsController', 'index'];
    }
}

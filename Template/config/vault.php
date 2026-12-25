<?php
$policies = [
    'none' => t('None: a forgotten passphrase means a lost vault'),
    'code' => t('Personal recovery code'),
    'code_org' => t('Personal recovery code and organisation key'),
];
$expiries = [3600 => t('1 hour'), 86400 => t('1 day'), 604800 => t('7 days')];
$limits = [
    'vault_reveal_limit' => ['vault-s-reveal', t('One-time link reveals'), t('The limit applies per client address and slows guessing. Enter 1 to 1,000.'), t('per 10 minutes'), 1000],
    'vault_agent_cap_max' => ['vault-s-agent', t('Agent secret reads'), t('The highest hourly cap an agent grant may have. Enter 1 to 10,000.'), t('per hour'), 10000],
    'vault_server_rate_max' => ['vault-s-server-rate', t('Server grant read rate'), t('The highest hourly rate a Server grant may allow. Enter 1 to 10,000.'), t('per hour'), 10000],
    'vault_server_burst_max' => ['vault-s-server-burst', t('Server grant burst'), t('The largest burst a Server grant may allow. Enter 1 to 1,000.'), t('reads'), 1000],
];
$invalid = static fn (string $field): bool => in_array($field, $invalid_fields, true);
$invalidCount = count($invalid_fields);
$fieldError = t('Enter a valid value.');
?>
<?= $this->asset->css('plugins/Vault/Assets/css/vault.css') ?>
<div class="page-header"><h2><?= t('Vault') ?></h2></div>
<div data-slot="settings-page" data-layout="indexed">
    <div data-slot="settings-intro">
        <p><?= t('These settings apply to every Vault user on this Kanboard instance.') ?></p>
        <?php if ($saved): ?>
            <p class="alert alert-success" role="status"><?= t('Settings saved.') ?></p>
        <?php endif ?>
        <?php if ($orphan_notice !== ''): ?>
            <p class="alert alert-success" role="status" data-vault-orphan-notice><?= $this->text->e($orphan_notice) ?></p>
        <?php endif ?>
        <?php if ($error !== ''): ?>
            <p class="alert alert-error" role="alert"><?= $this->text->e($error) ?></p>
        <?php endif ?>
    </div>
    <nav data-slot="settings-index" aria-label="<?= t('Settings sections') ?>"></nav>

    <form method="post" action="<?= $this->url->href('VaultSettingsController', 'save', ['plugin' => 'Vault']) ?>" autocomplete="off" data-settings-form>
        <input type="hidden" name="csrf_token" value="<?= $this->text->e($csrf) ?>">

        <section data-slot="settings-section" id="vault-recovery">
            <header><h3><?= t('Recovery') ?></h3></header>
            <div data-part="body">
                <?php $bad = $invalid('vault_recovery_policy'); ?>
                <div data-slot="setting" data-width="lg">
                    <label for="vault-s-policy"><?= t('Recovery policy') ?></label>
                    <p class="form-help" data-part="desc" id="vault-s-policy-desc"><?= t('Lowering the policy deletes the recovery codes or organisation wraps it no longer allows, and each affected user\'s keys rotate at their next unlock. The organisation key is made with php cli vault:org-keygen.') ?></p>
                    <div data-part="control">
                        <select id="vault-s-policy" name="vault_recovery_policy" aria-describedby="vault-s-policy-desc<?= $bad ? ' vault-s-policy-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?>>
                            <?php foreach ($policies as $value => $label): ?>
                                <option value="<?= $this->text->e($value) ?>"<?= $vault['vault_recovery_policy'] === $value ? ' selected' : '' ?>><?= $this->text->e($label) ?></option>
                            <?php endforeach ?>
                        </select>
                        <p data-part="error" id="vault-s-policy-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? $fieldError : '' ?></p>
                    </div>
                </div>
            </div>
        </section>

        <section data-slot="settings-section" id="vault-unlocking">
            <header><h3><?= t('Unlocking') ?></h3></header>
            <div data-part="body">
                <?php $bad = $invalid('vault_hw_required'); ?>
                <div data-slot="setting" data-kind="toggle">
                    <label for="vault-s-hw"><?= t('Require two hardware keys for every user') ?></label>
                    <p class="form-help" data-part="desc" id="vault-s-hw-desc"><?= t('Users with fewer than two enrolled keys must add them before they can open their vault.') ?></p>
                    <div data-part="control">
                        <input type="hidden" name="vault_hw_required" value="0">
                        <input type="checkbox" role="switch" data-slot="switch" id="vault-s-hw" name="vault_hw_required" value="1" aria-describedby="vault-s-hw-desc<?= $bad ? ' vault-s-hw-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?><?= $vault['vault_hw_required'] ? ' checked' : '' ?>>
                        <p data-part="error" id="vault-s-hw-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? $fieldError : '' ?></p>
                    </div>
                </div>
                <?php $bad = $invalid('vault_idle_timeout'); ?>
                <div data-slot="setting" data-width="xs">
                    <label for="vault-s-idle"><?= t('Idle timeout') ?></label>
                    <p class="form-help" data-part="desc" id="vault-s-idle-desc"><?= t('Effective idle timeout:') ?> <strong data-vault-effective-idle><?= (int) $effective_idle ?></strong> <?= t('min') ?>.
                        <?= t('It can\'t outlive the Kanboard session (%d min: SESSION_DURATION, or PHP\'s session.gc_maxlifetime when that is 0).', (int) $session_minutes) ?></p>
                    <div data-part="control">
                        <span data-part="with-unit">
                            <input type="number" id="vault-s-idle" name="vault_idle_timeout" min="5" max="60" required value="<?= (int) $vault['vault_idle_timeout'] ?>" aria-describedby="vault-s-idle-desc<?= $bad ? ' vault-s-idle-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?>>
                            <?= t('minutes') ?>
                        </span>
                        <p data-part="error" id="vault-s-idle-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? $fieldError : '' ?></p>
                    </div>
                </div>
                <?php $bad = $invalid('vault_trusted_proxy_cidrs'); ?>
                <div data-slot="setting" data-kind="list" data-width="full">
                    <label for="vault-s-proxies"><?= t('Trusted proxy addresses') ?></label>
                    <p class="form-help" data-part="desc" id="vault-s-proxies-desc"><?= t('Addresses or CIDR ranges, one per line, that may send X-Forwarded-For, CF-Connecting-IP and X-Forwarded-Proto: your reverse proxy or cloudflared. Empty means no forwarding header is trusted.') ?></p>
                    <div data-part="control">
                        <div data-slot="list-editor">
                            <textarea id="vault-s-proxies" name="vault_trusted_proxy_cidrs" rows="3" spellcheck="false" aria-describedby="vault-s-proxies-desc<?= $bad ? ' vault-s-proxies-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?>><?= $this->text->e(str_replace(',', "\n", (string) $vault['vault_trusted_proxy_cidrs'])) ?></textarea>
                        </div>
                        <p data-part="error" id="vault-s-proxies-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? t('Enter a valid IP address or CIDR range on each line.') : '' ?></p>
                        <?php foreach ($mapped_cidrs as $cidr): ?>
                            <p class="alert alert-error" data-vault-mapped-cidr><?= t('%s is an IPv4-mapped IPv6 range and matches nothing. Write it as an IPv4 address or range.', $this->text->e($cidr)) ?></p>
                        <?php endforeach ?>
                    </div>
                </div>
            </div>
        </section>

        <section data-slot="settings-section" id="vault-sharing">
            <header><h3><?= t('Sharing and agents') ?></h3></header>
            <div data-part="body">
                <?php $bad = $invalid('vault_share_max_expiry'); ?>
                <div data-slot="setting" data-width="sm">
                    <label for="vault-s-expiry"><?= t('Longest one-time link expiry') ?></label>
                    <p class="form-help" data-part="desc" id="vault-s-expiry-desc"><?= t('The longest lifetime owners can choose when creating a one-time link.') ?></p>
                    <div data-part="control">
                        <select id="vault-s-expiry" name="vault_share_max_expiry" aria-describedby="vault-s-expiry-desc<?= $bad ? ' vault-s-expiry-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?>>
                            <?php foreach ($share_expiries as $seconds): ?>
                                <option value="<?= (int) $seconds ?>"<?= (int) $vault['vault_share_max_expiry'] === (int) $seconds ? ' selected' : '' ?>><?= $this->text->e($expiries[$seconds] ?? (string) $seconds) ?></option>
                            <?php endforeach ?>
                        </select>
                        <p data-part="error" id="vault-s-expiry-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? $fieldError : '' ?></p>
                    </div>
                </div>
                <?php $bad = $invalid('vault_devices_enabled'); ?>
                <div data-slot="setting" data-kind="toggle">
                    <label for="vault-s-devices"><?= t('Paired devices') ?></label>
                    <p class="form-help" data-part="desc" id="vault-s-devices-desc"><?= t('Let people pair PowerBank Keys with their own vault. A paired device reads and changes the groups its owner chose without unlocking the vault, and without a hardware key after pairing. Turning this off stops every device at once and keeps the pairings.') ?></p>
                    <div data-part="control">
                        <input type="hidden" name="vault_devices_enabled" value="0">
                        <input type="checkbox" role="switch" data-slot="switch" id="vault-s-devices" name="vault_devices_enabled" value="1" aria-describedby="vault-s-devices-desc<?= $bad ? ' vault-s-devices-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?><?= $vault['vault_devices_enabled'] ? ' checked' : '' ?>>
                        <p data-part="error" id="vault-s-devices-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? $fieldError : '' ?></p>
                    </div>
                </div>
                <?php foreach ($limits as $field => [$id, $label, $description, $unit, $max]): ?>
                    <?php $bad = $invalid($field); ?>
                    <div data-slot="setting" data-width="xs">
                        <label for="<?= $id ?>"><?= $label ?></label>
                        <p class="form-help" data-part="desc" id="<?= $id ?>-desc"><?= $description ?></p>
                        <div data-part="control">
                            <span data-part="with-unit">
                                <input type="number" id="<?= $id ?>" name="<?= $field ?>" min="1" max="<?= $max ?>" required value="<?= (int) $vault[$field] ?>" aria-describedby="<?= $id ?>-desc<?= $bad ? ' '.$id.'-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?>>
                                <?= $unit ?>
                            </span>
                            <p data-part="error" id="<?= $id ?>-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? $fieldError : '' ?></p>
                        </div>
                    </div>
                <?php endforeach ?>
            </div>
        </section>

        <section data-slot="settings-section" id="vault-audit">
            <header><h3><?= t('Audit') ?></h3></header>
            <div data-part="body">
                <?php $bad = $invalid('vault_audit_retention_days'); ?>
                <div data-slot="setting" data-width="xs">
                    <label for="vault-s-retention"><?= t('Audit retention') ?></label>
                    <p class="form-help" data-part="desc" id="vault-s-retention-desc"><?= t('Vault deletes audit rows older than this limit. Enter 1 to 3,650 days.') ?></p>
                    <div data-part="control">
                        <span data-part="with-unit">
                            <input type="number" id="vault-s-retention" name="vault_audit_retention_days" min="1" max="3650" required value="<?= (int) $vault['vault_audit_retention_days'] ?>" aria-describedby="vault-s-retention-desc<?= $bad ? ' vault-s-retention-error' : '' ?>"<?= $bad ? ' aria-invalid="true"' : '' ?>>
                            <?= t('days') ?>
                        </span>
                        <p data-part="error" id="vault-s-retention-error"<?= $bad ? '' : ' hidden' ?>><?= $bad ? $fieldError : '' ?></p>
                    </div>
                </div>
                <div>
                    <h4><?= t('Integrity faults') ?></h4>
                    <p><?= t('Objects that a key rotation found but couldn\'t re-encrypt:') ?> <strong data-vault-integrity-count><?= (int) $integrity['count'] ?></strong>.
                        <?= t('Their old key is kept until someone with access re-saves or deletes them. Nothing about their contents is shown here.') ?></p>
                    <?php if ($integrity['objects'] !== []): ?>
                        <ul class="vault-integrity">
                            <?php foreach ($integrity['objects'] as $o): ?>
                                <li data-vault-integrity-object><?= $this->text->e($o['object_type']) ?> #<?= (int) $o['object_id'] ?></li>
                            <?php endforeach ?>
                        </ul>
                    <?php endif ?>
                </div>
            </div>
        </section>

        <div class="form-actions" data-slot="save-bar">
            <span data-part="state" role="status"><?php
                if ($invalidCount === 0) {
                    echo t('All changes saved');
                } elseif ($invalidCount === 1) {
                    echo t('1 field needs fixing');
                } else {
                    echo t('%d fields need fixing', $invalidCount);
                }
            ?></span>
            <button type="reset" class="btn" data-action="discard"><?= t('Discard') ?></button>
            <button type="submit" class="btn btn-blue"><?= t('Save') ?></button>
        </div>
    </form>

    <section data-slot="settings-section" data-variant="extra" id="vault-server-sharing" data-own-actions>
        <header><h3><?= t('Server sharing') ?> <span data-part="extra-tag">Vault</span></h3></header>
        <div data-part="body">
            <p data-vault-server-state="<?= $server_on ? 'on' : 'off' ?>"><?= $server_on
                ? t('On. Owners can share single entries with Kanboard plugins that read them on the server.')
                : t('Off. No plugin can read a vault entry on the server.') ?></p>
            <div>
                <dl data-slot="fact-list">
                    <dt><?= t('Server key file') ?></dt>
                    <dd><code data-vault-server-key-path><?= $this->text->e($server_key_path) ?></code></dd>
                    <dd><span data-part="source">config.php</span></dd>
                </dl>
                <p class="form-help"><?= t('Set the path with VAULT_SERVER_KEY_FILE in config.php. Keep the key file out of database backups so a stolen backup can\'t open entries shared with Server.') ?></p>
            </div>
            <?php if (! $server_on): ?>
                <form method="post" action="<?= $this->url->href('VaultSettingsController', 'server', ['plugin' => 'Vault']) ?>" autocomplete="off" data-vault-form="server">
                    <input type="hidden" name="csrf_token" value="<?= $this->text->e($csrf) ?>">
                    <input type="hidden" name="enabled" value="1">
                    <div data-slot="setting" data-width="md">
                        <label for="vault-s-server-passphrase"><?= t('Your vault passphrase') ?></label>
                        <p class="form-help" data-part="desc" id="vault-s-server-desc"><?= t('Your vault must be unlocked. Turning this on lets a server that has both the database and the key file read the entries owners share with Server.') ?></p>
                        <div data-part="control">
                            <input type="password" id="vault-s-server-passphrase" name="passphrase" autocomplete="off" data-lpignore="true" data-1p-ignore data-bwignore required aria-describedby="vault-s-server-desc">
                        </div>
                    </div>
                    <div class="form-actions"><button type="submit" class="btn btn-blue"><?= t('Turn Server sharing on') ?></button></div>
                </form>
            <?php endif ?>
        </div>
    </section>

    <section data-slot="settings-section" data-variant="extra" id="vault-hardware-keys" data-own-actions>
        <header><h3><?= t('Hardware keys') ?> <span data-part="extra-tag">Vault</span></h3></header>
        <div data-part="body">
            <?php if ($relying_party !== null): ?>
                <dl data-slot="fact-list">
                    <dt><?= t('Relying party ID') ?></dt>
                    <dd><code data-vault-rp-id><?= $this->text->e($relying_party['rp_id']) ?></code></dd>
                    <dd></dd>
                    <dt><?= t('Origin') ?></dt>
                    <dd><code data-vault-origin><?= $this->text->e($relying_party['origin']) ?></code></dd>
                    <dd></dd>
                </dl>
                <p class="form-help"><?= t('Read-only: both come from Kanboard\'s Application URL. Hardware keys are bound to this host, so moving Kanboard to another domain makes them unusable. Users should export their vault or remove their keys first.') ?></p>
            <?php else: ?>
                <p class="alert alert-error" data-vault-rp-unset><?= t('Kanboard\'s Application URL is not an https:// address, so hardware keys can\'t be enrolled. Set it in Settings → Application.') ?></p>
            <?php endif ?>
        </div>
    </section>

    <section data-slot="settings-section" data-variant="extra" id="vault-deployment-checks" data-own-actions>
        <header><h3><?= t('Deployment checks') ?> <span data-part="extra-tag">Vault</span></h3></header>
        <div data-part="body">
            <ul class="vault-checks" data-slot="check-list">
                <?php foreach ($checks as $key => $check): ?>
                    <li class="<?= $check['ok'] ? 'vault-check-ok' : 'vault-check-warn' ?>" data-vault-check="<?= $this->text->e($key) ?>"<?= $check['ok'] ? '' : ' data-state="warn"' ?>>
                        <i class="fa <?= $check['ok'] ? 'fa-check' : 'fa-exclamation-triangle' ?>" aria-hidden="true"></i>
                        <span class="sr-only"><?= $check['ok'] ? t('OK') : t('Warning') ?></span>
                        <?= $this->text->e($check['message']) ?>
                    </li>
                <?php endforeach ?>
            </ul>
        </div>
    </section>

    <section data-slot="settings-section" data-variant="extra" id="vault-orphaned" data-own-actions>
        <header><h3><?= t('Orphaned entries') ?> <span data-part="extra-tag">Vault</span></h3></header>
        <div data-part="body">
            <p><?= t('Entries shared with Server whose owner was deleted. Nobody can read them, Server included, until an administrator with access claims one (it is re-encrypted into a group of yours) or deletes it. Only the entry number is shown.') ?></p>
            <?php if ($orphans === []): ?>
                <p data-vault-orphans-none><?= t('None.') ?></p>
            <?php else: ?>
                <div data-slot="record-list">
                    <?php foreach ($orphans as $o): ?>
                        <?php $entryId = (int) $o['entry_id']; ?>
                        <div data-part="record" data-vault-orphan="<?= $entryId ?>">
                            <h4 data-part="title"><?= t('Entry #%d', $entryId) ?></h4>
                            <?php if (empty($o['can_claim'])): ?>
                                <p class="form-help" data-part="meta" data-vault-no-claim="<?= $entryId ?>"><?= t('You weren\'t given access to this entry, so you can\'t claim it. An administrator who was can, or you can delete it from the Danger zone.') ?></p>
                            <?php else: ?>
                                <div data-part="actions">
                                    <form method="post" action="<?= $this->url->href('OrphanController', 'claim', ['plugin' => 'Vault']) ?>" autocomplete="off" data-vault-form="orphan-claim">
                                        <input type="hidden" name="csrf_token" value="<?= $this->text->e($csrf) ?>">
                                        <input type="hidden" name="entry_id" value="<?= $entryId ?>">
                                        <?php if ($claim_groups === null): ?>
                                            <p class="form-help"><?= t('Unlock your vault to claim.') ?></p>
                                        <?php elseif ($claim_groups === []): ?>
                                            <p class="form-help"><?= t('Create a group in your vault to claim into.') ?></p>
                                        <?php else: ?>
                                            <div data-slot="setting" data-width="md">
                                                <label for="vault-orphan-group-<?= $entryId ?>"><?= t('Move it into your group') ?></label>
                                                <p class="form-help" data-part="desc" id="vault-orphan-group-desc-<?= $entryId ?>"><?= t('Claiming re-encrypts the entry and makes you its owner.') ?></p>
                                                <div data-part="control">
                                                    <select id="vault-orphan-group-<?= $entryId ?>" name="group_id" required aria-describedby="vault-orphan-group-desc-<?= $entryId ?>">
                                                        <?php foreach ($claim_groups as $id => $name): ?>
                                                            <option value="<?= (int) $id ?>"><?= $this->text->e($name) ?></option>
                                                        <?php endforeach ?>
                                                    </select>
                                                </div>
                                            </div>
                                            <div class="form-actions"><button type="submit" class="btn btn-blue"><?= t('Claim') ?></button></div>
                                        <?php endif ?>
                                    </form>
                                </div>
                            <?php endif ?>
                        </div>
                    <?php endforeach ?>
                </div>
            <?php endif ?>

            <?php if ($blocked_ids !== []): ?>
                <p class="alert alert-error"><?= t('These user numbers still belong to a deleted user whose orphaned entries are listed above. Kanboard has given the number to a new user, who can\'t set up a vault until those entries are claimed or deleted:') ?></p>
                <ul class="vault-blocked-ids">
                    <?php foreach ($blocked_ids as $id): ?>
                        <li data-vault-blocked-id="<?= (int) $id ?>"><?= t('User #%d', (int) $id) ?></li>
                    <?php endforeach ?>
                </ul>
            <?php endif ?>

            <div>
                <h4><?= t('Entries at risk') ?></h4>
                <p><?= t('Entries shared with Server whose owner is disabled, or that no other administrator has access to: if the owner were deleted, nobody could claim them. Only the entry number is shown.') ?></p>
                <?php if ($at_risk === []): ?>
                    <p data-vault-at-risk-none><?= t('None.') ?></p>
                <?php else: ?>
                    <ul class="vault-at-risk">
                        <?php foreach ($at_risk as $r): ?>
                            <li data-vault-at-risk="<?= (int) $r['entry_id'] ?>"><?= t('Entry #%d', (int) $r['entry_id']) ?>: <?= $r['reason'] === 'owner_disabled' ? t('the owner is disabled') : t('no other administrator has access') ?></li>
                        <?php endforeach ?>
                    </ul>
                <?php endif ?>
            </div>
        </div>
    </section>

    <?php if ($server_on || $orphans !== []): ?>
        <section data-slot="settings-section" data-tone="danger" id="vault-danger" data-own-actions>
            <header><h3><?= t('Danger zone') ?></h3></header>
            <div data-part="body">
                <?php if ($server_on): ?>
                    <div data-slot="setting" data-kind="action">
                        <div data-part="label"><?= t('Server shares') ?></div>
                        <p class="form-help" data-part="desc"><?= t('Turning Server sharing off deletes every Server share.') ?></p>
                        <div data-part="control">
                            <?= $this->modal->confirm('warning', t('Turn Server sharing off'), 'VaultSettingsController', 'serverOffConfirm', ['plugin' => 'Vault']) ?>
                        </div>
                    </div>
                <?php endif ?>
                <?php foreach ($orphans as $o): ?>
                    <div data-slot="setting" data-kind="action">
                        <div data-part="label"><?= t('Entry #%d', (int) $o['entry_id']) ?></div>
                        <p class="form-help" data-part="desc"><?= t('Permanently delete this orphaned entry.') ?></p>
                        <div data-part="control">
                            <?= $this->modal->confirm('trash-o', t('Delete orphaned entry'), 'OrphanController', 'deleteConfirm', [
                                'plugin' => 'Vault', 'entry_id' => (int) $o['entry_id'],
                            ]) ?>
                        </div>
                    </div>
                <?php endforeach ?>
            </div>
        </section>
    <?php endif ?>
</div>

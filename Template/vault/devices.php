<?php
// A person's paired devices. The forms POST natively with the CSRF token, and vault-devices.js sends them through
// KBVault.api instead when it runs. The pairing link is shown once: from JSON, or rendered here after a native POST ($link,
// no-store). With hardware keys, approving needs a touch, which needs JavaScript. No inline JS.
$unlocked = $owner_state === 'unlocked';
$in = static fn (string $state): array => array_values(array_filter($devices, static fn (array $d): bool => $d['state'] === $state));
$form = fn (string $action): string => 'method="post" action="'.$this->url->href('VaultDeviceController', $action, ['plugin' => 'Vault']).'"';
$hw = empty($hw_keys) ? '' : ' data-vault-hw="1"';
$csrf = '<input type="hidden" name="csrf_token" value="'.$this->text->e($client['csrf']).'">';
?>
<div class="page-header vault-header">
    <h2><?= t('Paired devices') ?></h2>
    <ul class="vault-toolbar">
        <li><a class="btn" href="<?= $this->url->href('VaultController', 'index', ['plugin' => 'Vault']) ?>"><i class="fa fa-arrow-left" aria-hidden="true"></i> <?= t('Back to the vault') ?></a></li>
    </ul>
</div>
<?= $this->render('Vault:vault/app', ['state' => $unlocked ? 'unlocked' : 'locked', 'client' => $client, 'https_ok' => $https_ok]) ?>
<?php if ($hw !== ''): ?>
<?= $this->asset->js('plugins/Vault/Assets/js/vault-webauthn.js') ?>
<?php endif ?>
<?= $this->asset->js('plugins/Vault/Assets/js/vault-devices.js') ?>
<?php if ($notice !== ''): ?>
<p class="alert alert-success vault-banner" role="status"><?= $this->text->e($notice) ?></p>
<?php endif ?>
<?php if ($error !== ''): ?>
<p class="alert alert-error vault-banner" role="alert"><?= $this->text->e($error) ?></p>
<?php endif ?>
<?php if (! $enabled): ?>
<p class="alert alert-info" data-vault-devices-off><?= t('Paired devices are off. An administrator can turn them on in Settings → Vault.') ?></p>
<?php elseif ($owner_state === 'none'): ?>
<p class="alert alert-info"><?= t('Set up your own vault first.') ?> <?= $this->url->link(t('Set up my vault'), 'VaultController', 'index', ['plugin' => 'Vault']) ?></p>
<?php elseif ($owner_state === 'locked'): ?>
<p class="alert alert-info"><?= t('Unlock your vault to pair a device or change what one can reach. You can remove a device without unlocking.') ?> <?= $this->url->link(t('Unlock my vault'), 'VaultController', 'index', ['plugin' => 'Vault']) ?></p>
<?php endif ?>
<div data-vault-devices="<?= $this->url->href('VaultDeviceController', 'index', ['plugin' => 'Vault']) ?>">
<p class="vault-status" data-vault-device-status role="status" hidden></p>

<?php if ($in('pending') !== []): ?>
<h3><?= t('Waiting for you') ?></h3>
<ul class="vault-devices">
    <?php foreach ($in('pending') as $d): ?>
    <li class="vault-device" data-vault-device="<?= (int) $d['id'] ?>" data-state="pending">
        <div class="vault-device-head"><h4><?= $this->text->e($d['name']) ?></h4></div>
        <p><?= t('Go on only if PowerBank Keys shows exactly this code:') ?></p>
        <p><strong class="vault-fingerprint" data-vault-fingerprint><?= $this->text->e($d['fingerprint']) ?></strong></p>
        <?php if ($unlocked && $enabled && $groups === []): ?>
        <p><?= t('You have no groups yet. Add one in your vault first.') ?></p>
        <?php elseif ($unlocked && $enabled): ?>
        <form class="vault-form" data-vault-form="device-approve"<?= $hw ?> <?= $form('approve') ?>>
            <?= $csrf ?>
            <input type="hidden" name="device_id" value="<?= (int) $d['id'] ?>">
            <input type="hidden" name="key_hash" value="<?= $this->text->e($d['key_hash']) ?>">
            <?= $this->render('Vault:vault/device_groups', ['device_id' => $d['id'], 'groups' => $groups, 'given' => []]) ?>
            <div class="form-actions"><button type="submit" class="btn btn-blue"><?= t('The codes match, pair it') ?></button></div>
        </form>
        <?php endif ?>
        <form data-vault-form="device-revoke" <?= $form('revoke') ?>>
            <?= $csrf ?>
            <input type="hidden" name="device_id" value="<?= (int) $d['id'] ?>">
            <button type="submit" class="btn"><?= t('Not mine, turn it down') ?></button>
        </form>
    </li>
    <?php endforeach ?>
</ul>
<?php endif ?>

<?php if ($enabled && $unlocked): ?>
<section class="vault-card vault-section">
    <h3><?= t('Pair a device') ?></h3>
    <p><?= t('Keep chosen groups in step with PowerBank Keys on your computer. The device reads them without unlocking your vault, so pair only a computer you trust.') ?></p>
    <form data-vault-form="device-start" <?= $form('start') ?>>
        <?= $csrf ?>
        <div class="form-actions"><button type="submit" class="btn btn-blue"><?= t('Get a pairing link') ?></button></div>
    </form>
    <div data-vault-pair-panel<?= $link === '' ? ' hidden' : '' ?>>
        <p><?= t('Paste this link into PowerBank Keys under Vault. It works once and for 10 minutes.') ?></p>
        <p><code class="vault-pair-link" data-vault-pair-link><?= $this->text->e($link) ?></code></p>
        <p><a class="btn" href="<?= $this->url->href('VaultDeviceController', 'index', ['plugin' => 'Vault']) ?>"><?= t('I pasted it') ?></a></p>
    </div>
</section>
<?php endif ?>

<?php if ($in('active') !== []): ?>
<h3><?= t('Paired') ?></h3>
<ul class="vault-devices">
    <?php foreach ($in('active') as $d): ?>
    <li class="vault-device" data-vault-device="<?= (int) $d['id'] ?>" data-state="active">
        <div class="vault-device-head">
            <h4><?= $this->text->e($d['name']) ?></h4>
            <span class="vault-muted"><?= $d['last_seen_at'] === null ? t('Not seen yet') : t('Last seen %s', $this->dt->datetime($d['last_seen_at'])) ?></span>
        </div>
        <?php if ($unlocked): ?>
        <p><?php foreach ($d['groups'] as $id => $permission): ?><span class="table-list-details"><?= $this->text->e($groups[$id]['name'] ?? '#'.$id) ?> (<?= $permission === 'write' ? t('read and change') : t('read') ?>)</span> <?php endforeach ?></p>
        <?php endif ?>
        <?php if ($unlocked && $enabled): ?>
        <details>
            <summary><?= t('Change its groups') ?></summary>
            <form class="vault-form" data-vault-form="device-groups"<?= $hw ?> <?= $form('groupsSave') ?>>
                <?= $csrf ?>
                <input type="hidden" name="device_id" value="<?= (int) $d['id'] ?>">
                <?= $this->render('Vault:vault/device_groups', ['device_id' => $d['id'], 'groups' => $groups, 'given' => $d['groups']]) ?>
                <div class="form-actions"><button type="submit" class="btn btn-blue"><?= t('Save') ?></button></div>
            </form>
        </details>
        <?php endif ?>
        <form data-vault-form="device-revoke" <?= $form('revoke') ?>>
            <?= $csrf ?>
            <input type="hidden" name="device_id" value="<?= (int) $d['id'] ?>">
            <button type="submit" class="btn btn-red"><?= t('Remove') ?></button>
        </form>
    </li>
    <?php endforeach ?>
</ul>
<?php elseif ($enabled && $owner_state !== 'none' && $in('pending') === []): ?>
<p class="vault-muted" data-vault-no-devices><?= t('No device is paired.') ?></p>
<?php endif ?>

<?php if ($in('revoked') !== []): ?>
<h3><?= t('Removed') ?></h3>
<ul class="vault-devices">
    <?php foreach ($in('revoked') as $d): ?>
    <li data-vault-device="<?= (int) $d['id'] ?>" data-state="revoked"><?= $this->text->e($d['name']) ?> <span class="vault-muted"><?= $this->dt->date($d['revoked_at']) ?></span></li>
    <?php endforeach ?>
</ul>
<p class="form-help"><?= t('A removed device keeps what it already downloaded. Change the passwords you think are exposed.') ?></p>
<?php endif ?>
</div>

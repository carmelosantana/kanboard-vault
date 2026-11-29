<div class="page-header"><h2><?= t('Turn Server sharing off') ?></h2></div>
<div class="confirm" data-slot="typed-confirm">
    <p><?= t('Turning Server sharing off deletes every Server share. Owners must share each entry again after it is turned back on.') ?></p>
    <form method="post" action="<?= $this->url->href('VaultSettingsController', 'server', ['plugin' => 'Vault']) ?>" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= $this->text->e($csrf) ?>">
        <input type="hidden" name="enabled" value="0">
        <input type="hidden" name="settings_modal" value="1">
        <label for="vault-confirm-server-off"><?= t('Type “%s” to confirm.', $phrase) ?></label>
        <input type="text" id="vault-confirm-server-off" name="confirmation" pattern="<?= $this->text->e($phrase) ?>" required autocomplete="off">
        <div class="form-actions">
            <button type="submit" class="btn btn-red"><?= t('Turn Server sharing off') ?></button>
            <?= $this->url->link(t('Cancel'), 'VaultSettingsController', 'index', ['plugin' => 'Vault'], false, 'js-modal-close') ?>
        </div>
    </form>
</div>

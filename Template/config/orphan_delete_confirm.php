<div class="page-header"><h2><?= t('Delete orphaned entry #%d', $entry_id) ?></h2></div>
<div class="confirm" data-slot="typed-confirm">
    <p><?= t('Deleting this entry is permanent. Your vault must be unlocked.') ?></p>
    <form method="post" action="<?= $this->url->href('OrphanController', 'destroy', ['plugin' => 'Vault']) ?>" autocomplete="off" data-vault-form="orphan-destroy">
        <input type="hidden" name="csrf_token" value="<?= $this->text->e($csrf) ?>">
        <input type="hidden" name="entry_id" value="<?= $entry_id ?>">
        <input type="hidden" name="settings_modal" value="1">
        <label for="vault-confirm-orphan"><?= t('Type %d to confirm.', $entry_id) ?></label>
        <input type="text" id="vault-confirm-orphan" name="confirmation" inputmode="numeric" pattern="<?= $entry_id ?>" required autocomplete="off">
        <label for="vault-orphan-passphrase"><?= t('Your vault passphrase') ?></label>
        <input type="password" id="vault-orphan-passphrase" name="passphrase" autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore required>
        <div class="form-actions">
            <button type="submit" class="btn btn-red"><?= t('Delete orphaned entry') ?></button>
            <?= $this->url->link(t('Cancel'), 'VaultSettingsController', 'index', ['plugin' => 'Vault'], false, 'js-modal-close') ?>
        </div>
    </form>
</div>

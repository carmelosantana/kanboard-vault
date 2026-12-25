<?php
// The groups a device may reach, one choice per group ($groups from VaultDeviceController::ownGroups, $given what it has
// now), and the passphrase that hands them out. A choice covers everything below the group.
$choices = ['' => t('No access'), 'read' => t('Read'), 'write' => t('Read and change')];
?>
<div class="vault-device-groups">
    <?php foreach ($groups as $id => $g): ?>
    <?php // Depth as a class: an inline style would need Kanboard's CSP to allow it. ?>
    <label for="vault-d<?= (int) $device_id ?>-g<?= (int) $id ?>" class="vault-depth-<?= min(6, (int) $g['depth']) ?>"><?= $this->text->e($g['name']) ?><?php if ($g['shared']): ?> <span class="vault-muted"><?= t('shared with other people') ?></span><?php endif ?></label>
    <select id="vault-d<?= (int) $device_id ?>-g<?= (int) $id ?>" name="groups[<?= (int) $id ?>]" data-vault-group="<?= (int) $id ?>">
        <?php foreach ($choices as $value => $label): ?>
        <option value="<?= $this->text->e($value) ?>"<?= ($given[$id] ?? '') === $value ? ' selected' : '' ?>><?= $this->text->e($label) ?></option>
        <?php endforeach ?>
    </select>
    <?php endforeach ?>
</div>
<p class="form-help"><?= t('A choice also covers every group below it, now and later. What the device adds to a shared group reaches the people it is shared with.') ?></p>
<label for="vault-d<?= (int) $device_id ?>-pass"><?= t('Your passphrase') ?></label>
<input type="password" id="vault-d<?= (int) $device_id ?>-pass" name="passphrase" required autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore>

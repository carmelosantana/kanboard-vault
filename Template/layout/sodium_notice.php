<?php if ($this->user->isAdmin()): ?>
<p class="alert alert-error"><?= t('Vault is disabled: PHP is missing the sodium extension (sodium_crypto_pwhash). Install %s (or your system\'s PHP sodium package) and reload.', 'php'.PHP_MAJOR_VERSION.PHP_MINOR_VERSION.'-sodium') ?></p>
<?php endif ?>

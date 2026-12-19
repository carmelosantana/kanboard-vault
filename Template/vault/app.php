<?php
// The page-scoped assets and the data vault.js reads (no inline script: Kanboard's CSP forbids it). Every Vault
// state template starts with this; nothing of Vault's loads on any other page.
?>
<?= $this->asset->css('plugins/Vault/Assets/css/vault.css') ?>
<?= $this->asset->js('plugins/Vault/Assets/js/vault.js') ?>
<div id="vault-app" class="vault" data-vault-state="<?= $this->text->e($state) ?>"
     data-csrf="<?= $this->text->e($client['csrf']) ?>"
     data-endpoints="<?= $this->text->e(json_encode($client['endpoints'], JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE)) ?>"
     data-messages="<?= $this->text->e(json_encode($client['messages'], JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE)) ?>"
     data-idle-ms="<?= (int) $client['idle_ms'] ?>"></div>
<?php $postQuantumRuntime = $post_quantum_runtime ?? \Kanboard\Plugin\Vault\Crypto\PostQuantumRuntime::available(); ?>
<p class="vault-crypto-warning" role="status" data-vault-pq-warning>
<?php if (! $postQuantumRuntime): ?>
<?= t('Post-quantum protection is unavailable here (needs PHP 8.6 and libsodium 1.0.22). Vault still uses X25519, which a future quantum computer could break.') ?>
<?php else: ?>
<?= t('Post-quantum protection is not active: Vault still uses X25519 recipient keys.') ?>
<?php endif ?>
</p>
<?php if (! $https_ok): ?>
<p class="alert alert-error vault-https"><?= t('Vault needs HTTPS. Open Kanboard over https:// to set up or unlock your vault.') ?></p>
<?php endif ?>

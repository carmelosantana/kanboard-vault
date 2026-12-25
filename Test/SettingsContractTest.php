<?php
require_once 'tests/units/Base.php';

use Kanboard\Plugin\Vault\Controller\VaultSettingsController;
use Kanboard\Plugin\Vault\Model\VaultSettings;
use Kanboard\Plugin\Vault\Plugin;
use KanboardTests\units\Base;

class SettingsContractTest extends Base
{
    public function testIndexedSettingsContractWithoutHarbor(): void
    {
        $settings = new VaultSettings($this->container);
        $values = [];
        foreach (VaultSettingsController::FIELDS as $field) {
            $values[$field] = $settings->get($field);
        }
        $html = $this->container['template']->render('Vault:config/vault', [
            'vault' => $values, 'csrf' => 'fixture-token', 'effective_idle' => 15, 'session_minutes' => 30,
            'relying_party' => null, 'checks' => ['https' => ['ok' => false, 'message' => 'Use HTTPS.']],
            'mapped_cidrs' => [], 'invalid_fields' => [], 'integrity' => ['count' => 0, 'objects' => []],
            'share_expiries' => VaultSettings::SHARE_EXPIRIES, 'error' => '', 'saved' => false, 'orphan_notice' => '',
            'server_on' => true, 'server_key_path' => '/srv/fixture.key',
            'orphans' => [
                ['entry_id' => 12, 'can_claim' => true],
                ['entry_id' => 13, 'can_claim' => false],
            ],
            'at_risk' => [], 'blocked_ids' => [],
            'claim_groups' => [1 => 'My group'],
        ]);
        $doc = \Dom\HTMLDocument::createFromString($html, LIBXML_NOERROR);
        $this->assertCount(1, $doc->querySelectorAll('[data-slot="settings-page"]'));
        $page = $doc->querySelector('[data-slot="settings-page"][data-layout="indexed"]');
        $this->assertNotNull($page);
        $this->assertNotNull($page->querySelector('nav[data-slot="settings-index"][aria-label]'));
        $this->assertCount(0, $page->querySelectorAll('[style]'));
        $this->assertCount(1, $page->querySelectorAll('form[data-settings-form]'));
        $form = $page->querySelector('form[data-settings-form]');
        $this->assertCount(1, $page->querySelectorAll('[data-slot="save-bar"]'));
        $bar = $form->querySelector('[data-slot="save-bar"].form-actions');
        $this->assertNotNull($bar);
        $this->assertSame('Save', trim($bar->querySelector('button[type="submit"]')->textContent));
        $this->assertSame('All changes saved', trim($bar->querySelector('[data-part="state"]')->textContent));

        $headings = static fn ($sections): array => array_map(
            static fn ($heading): string => trim($heading->firstChild->textContent),
            iterator_to_array($sections)
        );
        $this->assertSame(['Recovery', 'Unlocking', 'Sharing and agents', 'Audit'],
            $headings($form->querySelectorAll('[data-slot="settings-section"] > header > h3')));
        $this->assertSame(['Server sharing', 'Hardware keys', 'Deployment checks', 'Orphaned entries'],
            $headings($page->querySelectorAll('[data-slot="settings-section"][data-variant="extra"] > header > h3')));
        $this->assertCount(4, $page->querySelectorAll('[data-variant="extra"] [data-part="extra-tag"]'));

        $widths = ['lg', '', 'xs', 'sm', 'xs', 'xs', 'xs', '', 'full', 'xs', 'xs'];
        $this->assertCount(11, $form->querySelectorAll('[data-slot="setting"]'));
        foreach (array_combine(VaultSettingsController::FIELDS, $widths) as $field => $width) {
            $input = $form->querySelector('[name="'.$field.'"]:not([type="hidden"])');
            $this->assertNotNull($input, $field);
            $row = $input->closest('[data-slot="setting"]');
            $this->assertNotNull($row, $field);
            $desc = $row->querySelector('[data-part="desc"].form-help');
            $this->assertNotNull($desc, $field);
            $this->assertNotSame('', trim($desc->textContent), $field);
            $this->assertStringContainsString($desc->getAttribute('id'), $input->getAttribute('aria-describedby'));
            $this->assertSame($width, $row->getAttribute('data-width') ?? '', $field);
            if ($width === 'xs') {
                $this->assertNotNull($input->closest('[data-part="with-unit"]'), $field);
            }
            $this->assertNotNull($row->querySelector('label[for="'.$input->getAttribute('id').'"]'));
        }
        $this->assertNotNull($page->querySelector('[data-slot="list-editor"] textarea[name="vault_trusted_proxy_cidrs"]'));
        $this->assertSame('config.php', trim($page->querySelector('[data-slot="fact-list"] [data-part="source"]')->textContent));
        $this->assertNotNull($page->querySelector('[data-slot="check-list"] [data-state="warn"]'));
        $records = $page->querySelector('[data-slot="record-list"]');
        $this->assertNotNull($records);
        $this->assertFalse($form->contains($records));
        $claimable = $records->querySelector('[data-part="record"][data-vault-orphan="12"]');
        $this->assertNotNull($claimable);
        $this->assertSame($claimable, $claimable->querySelector('[data-part="title"]')?->parentElement);
        $actions = $claimable->querySelector('[data-part="actions"]');
        $this->assertSame($claimable, $actions?->parentElement);
        $claim = $actions->querySelector('form[data-vault-form="orphan-claim"]');
        $this->assertNotNull($claim);
        $this->assertFalse($claim->hasAttribute('data-settings-form'));
        $this->assertSame('post', $claim->getAttribute('method'));
        $this->assertStringContainsString('action=claim', $claim->getAttribute('action'));
        $unclaimable = $records->querySelector('[data-part="record"][data-vault-orphan="13"]');
        $this->assertNotNull($unclaimable);
        $this->assertSame($unclaimable, $unclaimable->querySelector('[data-part="meta"]')?->parentElement);
        $danger = $page->querySelector('[data-slot="settings-section"][data-tone="danger"][data-own-actions]');
        $this->assertNotNull($danger);
        foreach (['serverOffConfirm' => 'Turn Server sharing off', 'deleteConfirm' => 'Delete orphaned entry'] as $action => $label) {
            $link = $danger->querySelector('a.js-modal-confirm[href*="action='.$action.'"]');
            $this->assertNotNull($link, $action);
            $this->assertStringContainsString($label, $link->textContent);
        }
    }

    public function testSettingsModuleIsScopedToVaultSettings(): void
    {
        (new Plugin($this->container))->initialize();
        foreach ([
            ['VaultSettingsController', 'Vault', ['settings', 'float']],
            ['OrphanController', 'Vault', ['float']],
            ['VaultSettingsController', null, []],
            ['VaultController', 'Vault', []],
        ] as [$controller, $plugin, $expected]) {
            $modules = [];
            $this->assertSame($expected, $this->container['hook']->merge('kit:modules', $modules, [$controller, $plugin]));
        }
    }
}

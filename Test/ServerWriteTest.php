<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/ServerFixture.php';
require_once __DIR__.'/Support/VaultFailingAudit.php';

use Kanboard\Event\GenericEvent;
use Kanboard\Plugin\Vault\Model\Purger;
use Kanboard\Plugin\Vault\Model\Rekeyer;
use Kanboard\Plugin\Vault\Model\ServerEvents;
use Kanboard\Plugin\Vault\Model\ServerGrant;
use Kanboard\Plugin\Vault\Model\ServerPrincipal;
use Kanboard\Plugin\Vault\Model\ServerSecrets;
use Kanboard\Plugin\Vault\Model\ServerTarget;
use Kanboard\Plugin\Vault\Model\VaultDb;
use Kanboard\Plugin\Vault\Model\VaultLock;
use Kanboard\Plugin\Vault\Secrets\ServiceSecretException;
use KanboardTests\units\Base;
use PHPUnit\Framework\Attributes\DataProvider;

class ServerWriteTest extends Base
{
    use ServerFixture;

    private const TITLE = 'generated credential title';
    private const FIELDS = ['password' => 'generated password', 'API token' => 'generated token'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->setUpAgents();
        $this->setUpServer();
    }

    protected function tearDown(): void
    {
        $this->tearDownServer();
        $this->tearDownVault();
        parent::tearDown();
    }

    private static function namedFields(int $count): array
    {
        return array_fill_keys(array_map(static fn (int $i) => 'field'.$i, range(1, $count)), 'replacement');
    }

    public static function createRefusals(): array
    {
        return [
            'Server off' => ['server_off', 'off', 'Chandler', self::FIELDS],
            'no target' => ['no_target', 'missing', 'Chandler', self::FIELDS],
            'revoked target' => ['no_target', 'revoked', 'Chandler', self::FIELDS],
            'other consumer' => ['consumer_not_allowed', 'live', 'OtherPlugin', self::FIELDS],
            'invalid field name' => ['payload_invalid', 'live', 'Chandler', ["bad\nname" => 'value']],
            'empty fields' => ['payload_invalid', 'live', 'Chandler', []],
            'oversized value' => ['payload_invalid', 'live', 'Chandler', ['password' => str_repeat('p', 8193)]],
            'too many fields' => ['payload_invalid', 'live', 'Chandler', self::namedFields(33)],
            'exactly 8192 bytes' => [null, 'live', 'Chandler', ['password' => str_repeat('p', 8192)]],
            'exactly 32 fields' => [null, 'live', 'Chandler', self::namedFields(32)],
            'title' => ['payload_invalid', 'live', 'Chandler', ['title' => 'value']],
            'tags' => ['payload_invalid', 'live', 'Chandler', ['tags' => 'value']],
            'expires_at' => ['payload_invalid', 'live', 'Chandler', ['expires_at' => 'value']],
            'fields' => ['payload_invalid', 'live', 'Chandler', ['fields' => 'value']],
            'non-string value' => ['payload_invalid', 'live', 'Chandler', ['password' => null]],
            'invalid UTF-8' => ['payload_invalid', 'live', 'Chandler', ['password' => "\xff"]],
        ];
    }

    /** @dataProvider createRefusals */
    #[DataProvider('createRefusals')]
    public function testCreateLimitsAndRefusals(?string $reason, string $state, string $consumer, array $fields): void
    {
        $groupId = $this->store()->createGroup($this->alice, null, ['name' => 'creation target']);
        if ($state !== 'missing') {
            $this->enableServer();
            $target = new ServerTarget($this->container, $this->clock());
            $target->designate($this->alice, $groupId, ['Chandler'], $this->aliceSk());
            if ($state === 'revoked') {
                $target->revoke($this->alice, $groupId, $this->aliceSk());
            }
            if ($state === 'off') {
                $this->server()->disable(self::ADMIN);
            }
        } else {
            $this->enableServer();
        }

        $before = $this->entryCount();
        if ($reason === null) {
            $entryId = $this->serverSecrets()->create($consumer, $groupId, self::TITLE, $fields);
            $this->assertSame($before + 1, $this->entryCount());
            $field = array_key_first($fields);
            $this->assertSame($fields[$field], $this->serverSecrets()->read($consumer, "vault://$entryId/$field")->reveal());
            return;
        }
        $this->assertRefused($reason, fn () => $this->serverSecrets()->create($consumer, $groupId, self::TITLE, $fields));
        $this->assertSame($before, $this->entryCount());
        $denied = $this->auditRows('server_create_denied');
        $this->assertCount(1, $denied);
        $this->assertSame([$reason, $consumer, 'server', 'group', $groupId],
            [$denied[0]['reason'], $denied[0]['consumer'], $denied[0]['actor_kind'], $denied[0]['object_type'], (int) $denied[0]['object_id']]);
        $this->assertStringNotContainsString(self::TITLE, json_encode($denied));
    }

    public function testCreateRefusesTargetGrantedByPreviousOwner(): void
    {
        $groupId = $this->designateTarget();
        (new VaultLock($this->container))->exclusive(function () use ($groupId): void {
            $db = new VaultDb($this->container);
            $db->execute('UPDATE vault_groups SET owner_id = ? WHERE id = ?', [$this->carol, $groupId]);
        });
        $this->assertCreateOrphaned($groupId);

        $targets = new ServerTarget($this->container, $this->clock());
        $targets->designate($this->carol, $groupId, ['Chandler'], $this->carolSk());
        $entryId = $this->serverSecrets()->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $this->assertSame($this->carol, (int) $this->row('SELECT owner_id FROM vault_entries WHERE id = ?', [$entryId])['owner_id']);
    }

    public function testCreateRefusesTargetWithDeletedOwner(): void
    {
        $groupId = $this->designateTarget();
        $this->assertTrue($this->container['userModel']->remove($this->alice));

        $this->assertCreateOrphaned($groupId);
    }

    public function testCreateRefusesGroupRemovedDuringReconciliation(): void
    {
        $groupId = $this->designateTarget();
        $db = new VaultDb($this->container);
        $api = new ServerSecrets($this->container, $this->freshProvider(), function () use ($db): int {
            // Simulate the owner's Kanboard user being deleted after the target check and before the orphan sweep.
            $db->execute('UPDATE vault_principals SET live_user_id = NULL WHERE user_id = ?', [$this->alice]);
            return $this->now;
        });

        $this->assertRefused('not_found', fn () => $api->create('Chandler', $groupId, self::TITLE, self::FIELDS));
        $this->assertNull($this->row('SELECT id FROM vault_groups WHERE id = ?', [$groupId]));
        $this->assertSame(0, $this->entryCount());
        $rows = $this->auditRows('server_create_denied');
        $this->assertCount(1, $rows);
        $this->assertSame('not_found', $rows[0]['reason']);
    }

    public function testOrphanSweepRevokesTargetOnRetainedGroup(): void
    {
        $groupId = $this->designateTarget();
        $this->serverSecrets()->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $this->assertTrue($this->container['userModel']->remove($this->alice));
        $purger = new Purger($this->container);
        $this->assertSame(1, $purger->sweepOrphans($this->now));
        $this->assertSame(0, $purger->sweepOrphans($this->now + 1));

        $row = $this->row('SELECT revoked_at FROM vault_server_targets WHERE group_id = ?', [$groupId]);
        $this->assertSame($this->now, (int) $row['revoked_at']);
        $rows = $this->auditRows('server_target_revoke');
        $this->assertCount(1, $rows);
        $this->assertSame(['system', null, 'group', $groupId, ['Chandler', 'OtherPlugin']], [
            $rows[0]['actor_kind'], $rows[0]['actor_user_id'], $rows[0]['object_type'], (int) $rows[0]['object_id'],
            ServerGrant::decodeList($rows[0]['consumers']),
        ]);
        $this->assertRefused('no_target', fn () => $this->serverSecrets()->create('Chandler', $groupId, self::TITLE, self::FIELDS));
    }

    public function testCreateDoesNotSealToDisabledAgentWithInheritedGrant(): void
    {
        $this->enrolDave();
        $rootId = $this->store()->createGroup($this->alice, null, ['name' => 'shared parent']);
        $groupId = $this->designateTarget($rootId);
        $this->grants()->grant($this->alice, 'group', $rootId, $this->dave, 'read', null, $this->aliceSk());
        $keys = "SELECT object_id FROM vault_keys WHERE object_type = 'entry' AND object_id = ? AND principal_id = ?";
        $api = $this->serverSecrets();
        $firstId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $this->assertNotNull($this->row($keys, [$firstId, $this->dave]));
        $this->assertTrue($this->container['userModel']->disable($this->dave));

        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $this->assertNull($this->row($keys, [$entryId, $this->dave]));
    }

    public function testCreateSealsToCurrentGroupOwnerAndRecipientsAndGrantsOnlyWrittenFields(): void
    {
        $groupId = $this->designateTarget();
        $this->grants()->grant($this->alice, 'group', $groupId, $this->carol, 'read', null, $this->aliceSk());
        $api = $this->serverSecrets();
        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS, 'job:1');

        $row = $this->row('SELECT owner_id, created_by, server_created FROM vault_entries WHERE id = ?', [$entryId]);
        $this->assertSame($this->alice, (int) $row['owner_id']);
        $this->assertNull($row['created_by']);
        $this->assertSame(1, (int) $row['server_created']);
        foreach (self::FIELDS as $field => $value) {
            $storeField = $field === 'password' ? $field : 'field:'.$field;
            $this->assertSame($value, $this->store()->readField($this->carol, $entryId, $storeField, $this->carolSk()));
            $this->assertSame($value, $this->store()->readField($this->alice, $entryId, $storeField, $this->aliceSk()));
            $this->assertSame($value, $api->read('Chandler', 'vault://'.$entryId.'/'.rawurlencode($field))->reveal());
        }
        $this->assertRefused('field_not_allowed', fn () => $api->read('Chandler', "vault://$entryId/title"));
        $this->assertRefused('consumer_not_allowed', fn () => $api->read('OtherPlugin', "vault://$entryId/password"));

        $rows = $this->auditRows('server_create');
        $this->assertCount(1, $rows);
        $row = $rows[0];
        $this->assertSame(['Chandler', 'entry', $entryId, 1, 'job:1', 'server'],
            [$row['consumer'], $row['object_type'], (int) $row['object_id'], (int) $row['entry_version'], $row['job_ref'], $row['actor_kind']]);
        $key = $this->freshProvider()->openFieldMacKey();
        try {
            $this->assertSame([ServerGrant::macField($key, 'API token'), 'password'], ServerGrant::decodeList($row['fields']));
        } finally {
            sodium_memzero($key);
        }
        foreach ([self::TITLE, 'API token', ...array_values(self::FIELDS)] as $plain) {
            $this->assertStringNotContainsString($plain, json_encode($row));
        }
    }

    public function testCreatePreservesCallerOwnedFieldReferences(): void
    {
        $groupId = $this->designateTarget();
        $password = self::FIELDS['password'];
        $fields = ['password' => &$password];

        $this->serverSecrets()->create('Chandler', $groupId, self::TITLE, $fields);

        $this->assertSame(self::FIELDS['password'], $password);
    }

    public function testHumanEntryKeepsItsCreatorAndIsNotMarkedServerCreated(): void
    {
        $groupId = $this->designateTarget();
        $entryId = $this->store()->createEntry($this->alice, $groupId, ['title' => 'human entry']);
        $row = $this->row('SELECT created_by, server_created FROM vault_entries WHERE id = ?', [$entryId]);

        $this->assertSame($this->alice, (int) $row['created_by']);
        $this->assertArrayHasKey('server_created', $row);
        $this->assertSame(0, (int) $row['server_created']);
    }

    public function testCreateDispatchesChangedAfterCommit(): void
    {
        $groupId = $this->designateTarget();
        $events = [];
        $this->container['dispatcher']->addListener(ServerEvents::CHANGED, function (GenericEvent $event) use (&$events) {
            $events[] = [$event->getAll(), $this->pdo()->inTransaction()];
        });

        $entryId = $this->serverSecrets()->create('Chandler', $groupId, self::TITLE, self::FIELDS);

        $this->assertSame([[['entry_id' => $entryId, 'version' => 1], false]], $events);
    }

    public function testAuditFailureRollsBackEntryGrantAndKeys(): void
    {
        $groupId = $this->designateTarget();
        unset($this->container['vaultAudit']);
        $this->container['vaultAudit'] = fn ($c) => new VaultFailingAudit($c, 'server_create', $this->clock());
        $before = $this->entryCount();
        try {
            $this->serverSecrets()->create('Chandler', $groupId, self::TITLE, self::FIELDS);
            $this->fail('Expected an audit failure');
        } catch (RuntimeException $e) {
            $this->assertSame('injected audit failure', $e->getMessage());
        }
        $this->assertSame($before, $this->entryCount());
        $this->assertNull($this->row("SELECT id FROM vault_grants WHERE subject_type = 'entry'"));
        $this->assertNull($this->row("SELECT object_id FROM vault_keys WHERE object_type = 'entry'"));
    }

    public static function writeLimits(): array
    {
        return [
            'exactly 8192 bytes' => [null, ['password' => str_repeat('p', 8192)], 'password'],
            'oversized value' => ['payload_invalid', ['password' => str_repeat('p', 8193)], 'password'],
            'exactly 32 fields' => [null, self::namedFields(32), 'field1'],
            'too many fields' => ['payload_invalid', self::namedFields(33), 'field1'],
            'empty fields' => ['payload_invalid', [], 'password'],
            'non-string value' => ['payload_invalid', ['password' => null], 'password'],
            'invalid UTF-8' => ['payload_invalid', ['password' => "\xff"], 'password'],
            'title' => ['payload_invalid', ['password' => 'replacement', 'title' => 'value'], 'password'],
            'tags' => ['payload_invalid', ['password' => 'replacement', 'tags' => 'value'], 'password'],
            'expires_at' => ['payload_invalid', ['password' => 'replacement', 'expires_at' => 'value'], 'password'],
            'fields' => ['payload_invalid', ['password' => 'replacement', 'fields' => 'value'], 'password'],
            'ungranted field' => ['field_not_allowed', ['password' => 'replacement', 'username' => 'value'], 'password'],
            'ref outside update' => ['payload_invalid', ['password' => 'replacement'], 'API token'],
            'ungranted ref' => ['field_not_allowed', ['password' => 'replacement'], 'username'],
        ];
    }

    /** @dataProvider writeLimits */
    #[DataProvider('writeLimits')]
    public function testWriteLimitsAndRefusals(?string $reason, array $fields, string $field): void
    {
        $groupId = $this->designateTarget();
        $api = $this->serverSecrets();
        $initial = $field === 'field1' ? array_fill_keys(array_keys(self::namedFields(32)), 'initial') : self::FIELDS;
        $entryId = $api->create('Chandler', $groupId, self::TITLE, $initial);
        $ref = "vault://$entryId/".rawurlencode($field);
        if ($reason !== null) {
            $this->assertWriteRefused($entryId, $reason, fn () => $api->write('Chandler', $ref, 1, $fields, 'job:2'));
            return;
        }
        $this->assertSame(2, $api->write('Chandler', $ref, 1, $fields));
        $this->assertSame($fields[$field], $api->read('Chandler', $ref)->reveal());
    }

    public function testWriteRefusesHumanEntryWithLiveServerGrant(): void
    {
        $groupId = $this->designateTarget();
        $entryId = $this->store()->createEntry($this->alice, $groupId, ['title' => self::TITLE, 'password' => self::FIELDS['password']]);
        $this->grants()->grantServer($this->alice, $entryId, ['Chandler'], ['password'], null, null, $this->aliceSk());
        $this->assertWriteRefused($entryId, 'not_found',
            fn () => $this->serverSecrets()->write('Chandler', "vault://$entryId/password", 1, ['password' => 'replacement'], 'job:2'));
    }

    public function testWriteRefusesTargetGrantedByPreviousOwner(): void
    {
        $groupId = $this->designateTarget();
        $api = $this->serverSecrets();
        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        (new VaultLock($this->container))->exclusive(function () use ($groupId): void {
            $db = new VaultDb($this->container);
            $db->execute('UPDATE vault_groups SET owner_id = ? WHERE id = ?', [$this->carol, $groupId]);
        });

        $this->assertWriteRefused($entryId, 'orphaned',
            fn () => $api->write('Chandler', "vault://$entryId/password", 1, ['password' => 'replacement'], 'job:2'));
    }

    public function testWriteRefusesRevokedTargetThenRevokedEntryGrant(): void
    {
        $groupId = $this->designateTarget();
        $api = $this->serverSecrets();
        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $write = fn () => $api->write('Chandler', "vault://$entryId/password", 1, ['password' => 'replacement'], 'job:2');
        $target = new ServerTarget($this->container, $this->clock());
        $target->revoke($this->alice, $groupId, $this->aliceSk());
        $this->assertWriteRefused($entryId, 'no_target', $write);
        $target->designate($this->alice, $groupId, ['OtherPlugin'], $this->aliceSk());
        $this->assertWriteRefused($entryId, 'consumer_not_allowed', $write);
        $target->designate($this->alice, $groupId, ['Chandler'], $this->aliceSk());
        $this->grants()->grantServer($this->alice, $entryId, ['OtherPlugin'], ['password'], null, null, $this->aliceSk());
        $this->assertWriteRefused($entryId, 'consumer_not_allowed', $write);
        $this->grants()->revoke($this->alice, 'entry', $entryId, ServerPrincipal::ID, $this->aliceSk());
        $this->assertWriteRefused($entryId, 'revoked', $write);
    }

    public function testWriteRefusesPendingRekeyUntilOwnerDrainsQueue(): void
    {
        $groupId = $this->designateTarget();
        $api = $this->serverSecrets();
        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $this->grants()->grant($this->alice, 'entry', $entryId, $this->carol, 'read', null, $this->aliceSk());
        $grant = $this->row("SELECT id FROM vault_grants WHERE subject_type = 'entry' AND subject_id = ? AND grantee_id = ?", [$entryId, $this->carol]);
        $this->grants()->removeSource((int) $grant['id']);
        $db = new VaultDb($this->container);
        $rekeyer = new Rekeyer($this->container, $this->clock());
        $this->assertTrue($rekeyer->isQueued($db, 'entry', $entryId));

        $write = fn () => $api->write('Chandler', "vault://$entryId/password", 1, ['password' => 'replacement'], 'job:2');
        $this->assertWriteRefused($entryId, 'conflict', $write);
        $this->assertTrue($rekeyer->isQueued($db, 'entry', $entryId));
        $this->assertSame(1, $rekeyer->drainQueue($this->alice, $this->aliceSk()));
        $this->assertSame(2, $write());
    }

    public function testWriteUpdatesOnlySuppliedFieldsAndRejectsStaleVersion(): void
    {
        $groupId = $this->designateTarget();
        $api = $this->serverSecrets();
        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $before = $this->store()->readEntry($this->alice, $entryId, $this->aliceSk());
        $events = [];
        $this->container['dispatcher']->addListener(ServerEvents::CHANGED, function (GenericEvent $event) use (&$events) {
            $events[] = [$event->getAll(), $this->pdo()->inTransaction()];
        });
        $ref = "vault://$entryId/API%20token";
        $replacement = 'replaced custom token';
        $fields = ['API token' => &$replacement];
        $this->assertSame(2, $api->write('Chandler', $ref, 1, $fields, 'job:2'));
        $this->assertSame('replaced custom token', $replacement);
        $this->assertWriteRefused($entryId, 'conflict',
            fn () => $api->write('Chandler', $ref, 1, ['API token' => 'stale replacement'], 'job:2'));
        $this->assertSame([[['entry_id' => $entryId, 'version' => 2], false]], $events);
        $after = $this->store()->readEntry($this->alice, $entryId, $this->aliceSk());
        $expected = $before['payload'];
        $expected['fields'][0]['value'] = $replacement;
        $this->assertSame($expected, $after['payload']);
        $this->assertSame(2, $after['version']);
        $this->assertSame($before['key_epoch'], $after['key_epoch']);
        $this->assertSame($replacement, $api->read('Chandler', $ref)->reveal());

        $rows = $this->auditRows('server_write');
        $this->assertCount(1, $rows);
        $row = $rows[0];
        $this->assertSame(['Chandler', 'entry', $entryId, 2, 'job:2', 'server'],
            [$row['consumer'], $row['object_type'], (int) $row['object_id'], (int) $row['entry_version'], $row['job_ref'], $row['actor_kind']]);
        $key = $this->freshProvider()->openFieldMacKey();
        try {
            $this->assertSame([ServerGrant::macField($key, 'API token')], ServerGrant::decodeList($row['fields']));
        } finally {
            sodium_memzero($key);
        }
        foreach ([self::TITLE, 'API token', $replacement] as $plain) {
            $this->assertStringNotContainsString($plain, json_encode($row));
        }
    }

    public function testWriteAuditFailureRollsBackCiphertextAndVersionAndSuppressesEvent(): void
    {
        $groupId = $this->designateTarget();
        $api = $this->serverSecrets();
        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS);
        $before = $this->entryCiphertext($entryId);
        $events = [];
        $this->container['dispatcher']->addListener(ServerEvents::CHANGED, function (GenericEvent $event) use (&$events) {
            $events[] = $event->getAll();
        });
        unset($this->container['vaultAudit']);
        $this->container['vaultAudit'] = fn ($c) => new VaultFailingAudit($c, 'server_write', $this->clock());
        try {
            $api->write('Chandler', "vault://$entryId/password", 1, ['password' => 'replacement']);
            $this->fail('Expected an audit failure');
        } catch (RuntimeException $e) {
            $this->assertSame('injected audit failure', $e->getMessage());
        }
        $this->assertSame($before, $this->entryCiphertext($entryId));
        $this->assertSame([], $events);
    }

    private function entryCiphertext(int $entryId): array
    {
        return $this->row('SELECT version, key_epoch, nonce, ciphertext FROM vault_entries WHERE id = ?', [$entryId]);
    }

    private function assertWriteRefused(int $entryId, string $reason, callable $call): void
    {
        $before = $this->entryCiphertext($entryId);
        $this->assertRefused($reason, $call);
        $this->assertSame($before, $this->entryCiphertext($entryId));
        $denied = $this->auditRows('server_write_denied');
        $row = end($denied);
        $this->assertSame([$reason, 'Chandler', 'server', 'entry', $entryId, 'job:2'],
            [$row['reason'], $row['consumer'], $row['actor_kind'], $row['object_type'], (int) $row['object_id'], $row['job_ref']]);
    }

    private function designateTarget(?int $parentId = null): int
    {
        $this->enableServer();
        $groupId = $this->store()->createGroup($this->alice, $parentId, ['name' => 'creation target']);
        (new ServerTarget($this->container, $this->clock()))->designate($this->alice, $groupId, ['Chandler', 'OtherPlugin'], $this->aliceSk());
        return $groupId;
    }

    private function entryCount(): int
    {
        return (int) $this->row('SELECT COUNT(*) AS n FROM vault_entries')['n'];
    }

    private function assertCreateOrphaned(int $groupId): void
    {
        $before = $this->entryCount();
        $this->assertRefused('orphaned', fn () => $this->serverSecrets()->create('Chandler', $groupId, self::TITLE, self::FIELDS));
        $this->assertSame($before, $this->entryCount());
        $rows = $this->auditRows('server_create_denied');
        $this->assertCount(1, $rows);
        $this->assertSame(['orphaned', 'Chandler', 'group', $groupId], [
            $rows[0]['reason'], $rows[0]['consumer'], $rows[0]['object_type'], (int) $rows[0]['object_id'],
        ]);
    }

    private function assertRefused(string $reason, callable $call): void
    {
        try {
            $call();
            $this->fail('Expected refusal '.$reason);
        } catch (ServiceSecretException $e) {
            $this->assertSame($reason, $e->reason());
            $this->assertSame($reason, $e->getMessage());
        }
    }
}

<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/ServerFixture.php';
require_once __DIR__.'/Support/VaultFailingAudit.php';

use Kanboard\Event\GenericEvent;
use Kanboard\Plugin\Vault\Model\ServerEvents;
use Kanboard\Plugin\Vault\Model\ServerGrant;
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

    public function testCreateSealsToCurrentGroupOwnerAndRecipientsAndGrantsOnlyWrittenFields(): void
    {
        $groupId = $this->designateTarget();
        $this->grants()->grant($this->alice, 'group', $groupId, $this->carol, 'read', null, $this->aliceSk());
        (new VaultLock($this->container))->exclusive(function () use ($groupId): void {
            $db = new VaultDb($this->container);
            $db->execute('UPDATE vault_groups SET owner_id = ? WHERE id = ?', [$this->carol, $groupId]);
            $db->execute("UPDATE vault_grants SET grantee_id = ? WHERE subject_type = 'group' AND subject_id = ?", [$this->alice, $groupId]);
        });
        $this->assertSame($this->alice, (int) $this->row('SELECT owner_id FROM vault_server_targets WHERE group_id = ?', [$groupId])['owner_id']);
        $api = $this->serverSecrets();
        $entryId = $api->create('Chandler', $groupId, self::TITLE, self::FIELDS, 'job:1');

        $row = $this->row('SELECT owner_id, created_by, server_created FROM vault_entries WHERE id = ?', [$entryId]);
        $this->assertSame($this->carol, (int) $row['owner_id']);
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

    private function designateTarget(): int
    {
        $this->enableServer();
        $groupId = $this->store()->createGroup($this->alice, null, ['name' => 'creation target']);
        (new ServerTarget($this->container, $this->clock()))->designate($this->alice, $groupId, ['Chandler', 'OtherPlugin'], $this->aliceSk());
        return $groupId;
    }

    private function entryCount(): int
    {
        return (int) $this->row('SELECT COUNT(*) AS n FROM vault_entries')['n'];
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

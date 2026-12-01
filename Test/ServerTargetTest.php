<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/ServerFixture.php';

use Kanboard\Plugin\Vault\Model\AgentVault;
use Kanboard\Plugin\Vault\Model\AuditModel;
use Kanboard\Plugin\Vault\Model\Correlation;
use Kanboard\Plugin\Vault\Model\ServerGrant;
use Kanboard\Plugin\Vault\Model\ServerTarget;
use Kanboard\Plugin\Vault\Test\Support\Fixtures;
use KanboardTests\units\Base;
use PHPUnit\Framework\Attributes\DataProvider;

class ServerTargetTest extends Base
{
    use ServerFixture;

    private int $groupId;

    protected function setUp(): void
    {
        parent::setUp();
        $this->container['vaultAudit'] = fn () => new AuditModel($this->container, 'human', 'ui', $this->clock());
        $this->setUpAgents();
        $this->setUpServer();
        $this->groupId = $this->store()->createGroup($this->alice, null, ['name' => 'Credentials']);
    }

    protected function tearDown(): void
    {
        $this->tearDownServer();
        $this->tearDownVault();
        parent::tearDown();
    }

    public function testDesignateChecksServerAndOwnership(): void
    {
        $targets = new ServerTarget($this->container, $this->clock());
        $aliceSk = $this->aliceSk();
        $this->assertNull($targets->live($this->groupId));
        $this->assertVaultError('server_off', fn () => $targets->designate($this->alice, $this->groupId, ['Chandler'], $aliceSk));
        $this->enableServer();
        $this->principals()->enrolHuman($this->bob, Fixtures::BOB_PASSPHRASE);
        $this->grants()->grant($this->alice, 'group', $this->groupId, $this->bob, 'edit', null, $aliceSk);
        $bobSk = $this->skFor($this->bob, Fixtures::BOB_PASSPHRASE);
        $this->assertVaultError('not_found', fn () => $targets->designate($this->bob, $this->groupId, ['Chandler'], $bobSk));
        $this->assertNull($targets->live($this->groupId));
        $this->assertSame([], $this->auditRows('server_target_grant'));

        $targets->designate($this->alice, $this->groupId, ['Deploy', 'Chandler', 'Deploy'], $aliceSk);
        $live = $targets->live($this->groupId);
        $this->assertSame([$this->groupId, $this->alice, $this->alice, $this->now, null, '["Chandler","Deploy"]'], [
            (int) $live['group_id'], (int) $live['owner_id'], (int) $live['created_by'], (int) $live['created_at'], $live['revoked_at'], $live['consumers'],
        ]);
        $this->assertTargetAudit('server_target_grant');
    }

    public static function invalidConsumers(): array
    {
        return [
            'empty' => [[]],
            'invalid name' => [['invalid name']],
            'sparse list' => [[0 => 'Chandler', 2 => 'Deploy']],
            'non-string name' => [[42]],
            'Vault itself' => [['Chandler', 'Vault']],
            'too many' => [array_map(static fn (int $i): string => 'Plugin'.$i, range(0, ServerGrant::MAX_CONSUMERS))],
        ];
    }

    /** @dataProvider invalidConsumers */
    #[DataProvider('invalidConsumers')]
    public function testDesignateRefusesInvalidConsumers(array $consumers): void
    {
        $targets = new ServerTarget($this->container, $this->clock());
        $this->enableServer();
        $this->assertVaultError('payload_invalid', fn () => $targets->designate($this->alice, $this->groupId, $consumers, $this->aliceSk()));
        $this->assertNull($targets->live($this->groupId));
        $this->assertSame([], $this->auditRows('server_target_grant'));
    }

    public function testAgentGroupCannotBeDesignated(): void
    {
        $targets = new ServerTarget($this->container, $this->clock());
        $this->enableServer();
        $group = $this->store()->createGroup($this->alice, null, ['name' => 'Agent data'], AgentVault::KIND);
        $this->assertVaultError('not_found', fn () => $targets->designate($this->alice, $group, ['Chandler'], $this->aliceSk()));
        $this->assertNull($targets->live($group));
        $this->assertSame([], $this->auditRows('server_target_grant'));
    }

    public function testRevokePreservesExistingEntryGrants(): void
    {
        $targets = new ServerTarget($this->container, $this->clock());
        $this->enableServer();
        $sk = $this->aliceSk();
        $entry = $this->store()->createEntry($this->alice, $this->groupId, Fixtures::fullEntry());
        $this->grants()->grantServer($this->alice, $entry, ['Chandler'], ['password'], null, null, $sk);
        $query = "SELECT * FROM vault_grants WHERE subject_type = 'entry' AND subject_id = ?";
        $grant = $this->row($query, [$entry]);
        $this->assertNotNull($grant);
        $targets->designate($this->alice, $this->groupId, ['Chandler'], $sk);
        $original = $targets->live($this->groupId);
        $this->now++;
        $targets->revoke($this->alice, $this->groupId, $sk);

        $this->assertNull($targets->live($this->groupId));
        $this->assertSame($this->now, (int) $this->row('SELECT revoked_at FROM vault_server_targets WHERE id = ?', [$original['id']])['revoked_at']);
        $this->assertSame($grant, $this->row($query, [$entry]));
        $this->assertTargetAudit('server_target_revoke');

        $targets->designate($this->alice, $this->groupId, ['Deploy'], $sk);
        $this->assertNotSame($original['id'], $targets->live($this->groupId)['id']);
    }

    public function testAgentOwnedSubgroupCannotBeDesignated(): void
    {
        $targets = new ServerTarget($this->container, $this->clock());
        $this->enableServer();
        $this->asDave($this->enrolDave());
        $auth = $this->agentVault()->authenticate();
        try {
            $group = $this->store()->createGroup($this->dave, $this->agentGroup($this->dave), ['name' => 'Agent subgroup']);
            $this->assertFalse($targets->eligible($group));
            $this->assertVaultError('not_found', fn () => $targets->designate($this->dave, $group, ['Chandler'], $auth['sk']));
            $this->assertNull($targets->live($group));
        } finally {
            sodium_memzero($auth['sk']);
        }
    }

    private function assertTargetAudit(string $action): void
    {
        $rows = $this->auditRows($action);
        $this->assertCount(1, $rows);
        $this->assertSame([$this->alice, 'group', $this->groupId], [
            (int) $rows[0]['actor_user_id'], $rows[0]['object_type'], (int) $rows[0]['object_id'],
        ]);
        $this->assertSame(Correlation::id(), $rows[0]['correlation_id']);
        $this->assertSame(['human', 'ui'], [$rows[0]['actor_kind'], $rows[0]['via']]);
    }
}

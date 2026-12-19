<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/ServerFixture.php';

use JsonRPC\Exception\AccessDeniedException;
use Kanboard\Core\Security\Role;
use Kanboard\Plugin\Vault\Model\AuditModel;
use Kanboard\Plugin\Vault\Plugin;
use Kanboard\Plugin\Vault\Test\Support\Fixtures;
use KanboardTests\units\Base;
use PHPUnit\Framework\Attributes\DataProvider;

// The MCP tools (docs/security.md, "MCP"): read-only metadata, and no decrypted text, title, key, path or secret, for
// anyone. Handlers are called directly, as McpServer does after it signed the token's user in, so a tool's profile is
// never the only gate.
class McpVaultTest extends Base
{
    use ServerFixture;

    private const ADMIN_PASSPHRASE = 'VaultFixtureSecret-adminphrase-Vq3mK8';
    private const ACCESS = ['vaultStatus', 'vaultAgents'];
    private const HEALTH = ['vaultChecks', 'vaultPolicy', 'vaultAtRisk', 'vaultOrphans', 'vaultIntegrity'];
    private const PROXY = '198.51.100.0/24';
    private const FORWARDED = '192.0.2.77';

    protected function setUp(): void
    {
        parent::setUp();
        $this->setUpAgents();
        $this->principals()->enrolHuman(self::ADMIN, self::ADMIN_PASSPHRASE);
        $this->setUpServer();
        $this->container['vaultPrincipals'] = fn () => $this->principals();
    }

    protected function tearDown(): void
    {
        $this->tearDownServer();
        $this->tearDownVault();
        parent::tearDown();
    }

    private function call(string $handler, array $args = []): array
    {
        return (new Plugin($this->container))->getMcpHandlers()[$handler]($args);
    }

    private function callAs(int $userId, string $handler, array $args = []): array
    {
        $this->loginAs($userId);
        return $this->call($handler, $args);
    }

    private function assertDenied(callable $fn, string $message): void
    {
        try {
            $fn();
        } catch (AccessDeniedException) {
            $this->addToAssertionCount(1);
            return;
        }
        $this->fail('expected AccessDeniedException: '.$message);
    }

    private function user(string $name, string $role = Role::APP_USER): int
    {
        return (int) $this->container['userModel']->create(['username' => $name, 'password' => $name.' password 1', 'role' => $role]);
    }

    // ---- vault_access ----------------------------------------------------------------------------------------------

    // Kills: reporting another user's principal; a cap for a human; the cap missing for an enrolled agent.
    public function testStatusTellsTheCallersOwnVault(): void
    {
        $this->enrolDave();
        $this->assertSame(['vault' => 'human', 'agents_available' => true], $this->callAs($this->alice, 'vaultStatus'));
        $this->assertSame(['vault' => 'none', 'agents_available' => true], $this->callAs($this->bob, 'vaultStatus'));
        $this->assertSame(['vault' => 'agent', 'agents_available' => true, 'reads_per_hour' => 60], $this->callAs($this->dave, 'vaultStatus'));
        $this->assertSame(['vault' => 'none', 'agents_available' => true], $this->callAs($this->bob, 'vaultStatus', ['user_id' => $this->alice]), 'an id in the arguments changes nothing');

        $this->roster([], false);
        $this->assertSame(['vault' => 'human', 'agents_available' => false], $this->callAs($this->alice, 'vaultStatus'));
    }

    // A deleted owner's principal can hold a reused id: first unswept (state active, no live user), then as a tombstone.
    // Kills: checking only that a row exists; checking only the orphaned state.
    public function testStatusIsNoneForAPrincipalOfADeletedOwner(): void
    {
        $this->pdo()->prepare('UPDATE vault_principals SET live_user_id = NULL WHERE user_id = ?')->execute([$this->alice]);
        $this->assertSame('none', $this->callAs($this->alice, 'vaultStatus')['vault']);
        $this->pdo()->prepare("UPDATE vault_principals SET state = 'orphaned' WHERE user_id = ?")->execute([$this->alice]);
        $this->assertSame('none', $this->callAs($this->alice, 'vaultStatus')['vault']);
    }

    // Kills: listing the whole roster for an admin; taking the owner from the arguments; showing the owner's setting
    // where the admin maximum is lower (and the reverse).
    public function testAgentsListsOnlyTheCallersOwnWithTheEffectiveCap(): void
    {
        $this->enrolDave();
        $row = ['id' => $this->dave, 'username' => 'dave.bot', 'state' => 'enrolled', 'reads_per_hour' => 60];
        $this->assertSame(['agents' => [$row], 'next_offset' => null], $this->callAs($this->alice, 'vaultAgents'));

        $this->agentVault()->setReadCap($this->alice, $this->dave, 40);
        $this->assertSame(40, $this->callAs($this->alice, 'vaultAgents')['agents'][0]['reads_per_hour']);
        $this->settings()->set('vault_agent_cap_max', 25, self::ADMIN);
        $this->assertSame(25, $this->callAs($this->alice, 'vaultAgents')['agents'][0]['reads_per_hour']);
        $this->assertSame(25, $this->callAs($this->dave, 'vaultStatus')['reads_per_hour']);

        $none = ['agents' => [], 'next_offset' => null];
        foreach ([$this->bob, $this->carol, $this->dave, self::ADMIN] as $other) {
            $this->assertSame($none, $this->callAs($other, 'vaultAgents', ['owner_id' => $this->alice, 'user_id' => $this->alice]));
        }
        $this->roster([], false);
        $this->assertSame($none, $this->callAs($this->alice, 'vaultAgents'));
    }

    // Kills: a missing login check on either action.
    public function testAccessNeedsALogin(): void
    {
        session_flush();
        foreach (self::ACCESS as $handler) {
            $this->assertDenied(fn () => $this->call($handler), $handler);
        }
    }

    // ---- vault_health ----------------------------------------------------------------------------------------------

    public static function healthHandlers(): array
    {
        return array_combine(self::HEALTH, array_map(static fn (string $h): array => [$h], self::HEALTH));
    }

    // Every role below app admin, for every action. Kills: the check missing from any one handler; isLogged() or a
    // manager role in place of the admin rule.
    /** @dataProvider healthHandlers */
    #[DataProvider('healthHandlers')]
    public function testHealthIsForAppAdminsOnly(string $handler): void
    {
        $this->enrolDave();
        $manager = $this->user('mia', Role::APP_MANAGER);
        foreach (['manager' => $manager, 'user' => $this->bob, 'vault owner' => $this->alice, 'agent' => $this->dave] as $who => $id) {
            $this->loginAs($id);
            $this->assertDenied(fn () => $this->call($handler), $who.' on '.$handler);
        }
        session_flush();
        $this->assertDenied(fn () => $this->call($handler), 'anonymous on '.$handler);
        $this->assertNotSame([], $this->callAs(self::ADMIN, $handler));
    }

    // Kills: server_sharing fixed to one value; the checks' names or order lost.
    public function testChecks(): void
    {
        $off = $this->callAs(self::ADMIN, 'vaultChecks');
        $this->assertSame(['server_sharing', 'checks'], array_keys($off));
        $this->assertFalse($off['server_sharing']);
        $this->assertSame(
            ['https', 'plugin_installer', 'plugin_dir_writable', 'proxy_headers', 'sodium', 'post_quantum', 'lock_dir', 'server_sharing', 'key_provider', 'entries_at_risk'],
            array_column($off['checks'], 'name')
        );
        foreach ($off['checks'] as $check) {
            $this->assertSame(['name', 'ok', 'message'], array_keys($check));
            $this->assertIsBool($check['ok']);
            $this->assertNotSame('', $check['message']);
        }
        $this->enableServer();
        $this->assertTrue($this->callAs(self::ADMIN, 'vaultChecks')['server_sharing']);
    }

    // Kills: a setting added without a decision (the trusted proxy addresses above all); a value read from the wrong key.
    public function testPolicyIsAnAllowlist(): void
    {
        $this->settings()->set('vault_trusted_proxy_cidrs', self::PROXY, self::ADMIN);
        foreach (['vault_hw_required' => 1, 'vault_idle_timeout' => 11, 'vault_share_max_expiry' => 86400, 'vault_reveal_limit' => 12,
            'vault_agent_cap_max' => 13, 'vault_server_rate_max' => 14, 'vault_server_burst_max' => 15, 'vault_audit_retention_days' => 16] as $key => $value) {
            $this->settings()->set($key, $value, self::ADMIN);
        }
        $this->assertSame([
            'recovery_policy' => 'none',
            'hardware_keys_required' => true,
            'idle_lock_minutes' => 11,
            'link_max_expiry_seconds' => 86400,
            'link_reveals_per_ip_10_minutes' => 12,
            'agent_reads_per_hour_max' => 13,
            'server_reads_per_hour_max' => 14,
            'server_read_burst_max' => 15,
            'audit_retention_days' => 16,
        ], $this->callAs(self::ADMIN, 'vaultPolicy'));
    }

    // Kills: an empty or swapped list; can_claim lost.
    public function testAtRiskThenOrphans(): void
    {
        $e = $this->serverShare(['CveHunter'], ['password']);
        $this->assertSame(
            ['entries' => [['entry_id' => $e, 'owner_id' => $this->alice, 'reason' => 'no_successor']], 'next_offset' => null],
            $this->callAs(self::ADMIN, 'vaultAtRisk')
        );
        $this->assertSame(['entries' => [], 'next_offset' => null], $this->callAs(self::ADMIN, 'vaultOrphans'));

        $this->assertTrue($this->container['userModel']->remove($this->alice));
        $this->assertSame(
            ['entries' => [['entry_id' => $e, 'old_owner_id' => $this->alice, 'consumers' => ['CveHunter'], 'can_claim' => false]], 'next_offset' => null],
            $this->callAs(self::ADMIN, 'vaultOrphans')
        );
        $this->assertSame(['entries' => [], 'next_offset' => null], $this->callAs(self::ADMIN, 'vaultAtRisk'));
    }

    private function fault(int $entryId): void
    {
        AuditModel::of($this->container, $this->clock())->record('integrity_error', ['object_type' => 'entry', 'object_id' => $entryId]);
    }

    // The time follows the caller's own Kanboard timezone. Kills: the server's timezone; a bare epoch.
    public function testIntegrity(): void
    {
        $this->assertSame(['count' => 0, 'objects' => [], 'truncated' => false], $this->callAs(self::ADMIN, 'vaultIntegrity'));
        $this->fault(7);
        $at = (int) $this->row('SELECT MAX(created_at) AS at FROM vault_audit')['at'];
        $zone = date_default_timezone_get();
        $this->pdo()->prepare('UPDATE users SET timezone = ? WHERE id = ?')->execute(['Asia/Tokyo', self::ADMIN]);
        try {
            $tokyo = (new DateTimeImmutable('@'.$at))->setTimezone(new DateTimeZone('Asia/Tokyo'))->format(DATE_ATOM);
            $this->assertSame(
                ['count' => 1, 'objects' => [['object_type' => 'entry', 'object_id' => 7, 'last_at' => $tokyo]], 'truncated' => false],
                $this->callAs(self::ADMIN, 'vaultIntegrity')
            );
        } finally {
            date_default_timezone_set($zone);
        }
    }

    // ---- Bounds ----------------------------------------------------------------------------------------------------

    // 51 rows through every list. Kills: an unclamped limit (either end), a negative offset counting from the end, a
    // next_offset on the last page, an off-by-one between two pages.
    public function testEveryListIsBoundedAndPaged(): void
    {
        $agents = [];
        for ($i = 1; $i <= 51; $i++) {
            $this->serverShare(['CveHunter'], ['password']);
            $this->fault($i);
            $this->container['db']->table('users')->insert(['username' => 'bot-'.$i]);
            $agents[(int) $this->container['userModel']->getIdByUsername('bot-'.$i)] = $this->carol;
        }
        $this->roster($agents);
        $this->assertPaged($this->carol, 'vaultAgents', 'agents', 'id');
        $this->assertPaged(self::ADMIN, 'vaultAtRisk', 'entries', 'entry_id');
        $this->assertTrue($this->container['userModel']->remove($this->alice));
        $this->assertPaged(self::ADMIN, 'vaultOrphans', 'entries', 'entry_id');

        foreach ([[[], 50], [['limit' => 0], 1], [['limit' => -5], 1], [['limit' => 51], 50], [['limit' => 10000], 50]] as [$args, $rows]) {
            $page = $this->callAs(self::ADMIN, 'vaultIntegrity', $args);
            $this->assertCount($rows, $page['objects'], json_encode($args));
            $this->assertSame(51, $page['count']);
            $this->assertTrue($page['truncated']);
        }
    }

    private function assertPaged(int $userId, string $handler, string $list, string $id): void
    {
        $this->loginAs($userId);
        foreach ([[[], 50, 50], [['limit' => 0], 1, 1], [['limit' => -5], 1, 1], [['limit' => 51], 50, 50], [['limit' => 10000], 50, 50],
            [['limit' => 2, 'offset' => -3], 2, 2], [['limit' => 2, 'offset' => 49], 2, null], [['offset' => 50], 1, null], [['offset' => 51], 0, null],
            [['offset' => 99999], 0, null]] as [$args, $rows, $next]) {
            $page = $this->call($handler, $args);
            $this->assertCount($rows, $page[$list], $handler.' '.json_encode($args));
            $this->assertSame($next, $page['next_offset'], $handler.' '.json_encode($args));
        }
        $ids = [...array_column($this->call($handler)[$list], $id), ...array_column($this->call($handler, ['offset' => 50])[$list], $id)];
        $this->assertCount(51, array_unique($ids), $handler.': two pages hold every row once');
    }

    // ---- Nothing secret leaves, nothing is written ------------------------------------------------------------------

    // A vault with a marker in every slot a tool could leak from, an unswept deleted owner, an expired grant and an
    // integrity fault, so that a purge or an audit row in any handler would show. Returns the strings no output may hold.
    /** @return list<string> */
    private function seedCanaries(): array
    {
        $vaultKey = $this->enrolDave();
        $g = $this->store()->createGroup($this->alice, null, ['name' => Fixtures::GROUP_NAME, 'notes' => Fixtures::GROUP_NOTES]);
        $shared = $this->store()->createEntry($this->alice, $g, Fixtures::fullEntry());
        $this->grants()->grant($this->alice, 'group', $g, $this->dave, 'read', null, $this->aliceSk());
        $this->enableServer();
        $this->grants()->grantServer($this->alice, $shared, ['CveHunter'], ['password', Fixtures::FIELD_NAME], null, null, $this->aliceSk());
        $this->grants()->grant($this->alice, 'entry', $shared, $this->carol, 'read', $this->now + 60, $this->aliceSk());
        $this->pdo()->prepare('UPDATE vault_grants SET expires_at = 1 WHERE subject_id = ? AND grantee_id = ?')->execute([$shared, $this->carol]);
        $g2 = $this->store()->createGroup($this->carol, null, ['name' => Fixtures::GROUP_NAME]);
        $orphan = $this->store()->createEntry($this->carol, $g2, Fixtures::fullEntry());
        $this->grants()->grantServer($this->carol, $orphan, ['CveHunter'], ['password'], null, null, $this->carolSk());
        $this->assertTrue($this->container['userModel']->remove($this->carol));
        $this->fault($shared);
        $this->settings()->set('vault_trusted_proxy_cidrs', self::PROXY, self::ADMIN);
        $this->request(['HTTP_HOST' => 'kb.example', 'REMOTE_ADDR' => self::IP, 'HTTP_X_FORWARDED_FOR' => self::FORWARDED, 'HTTP_X_KANBOARD_VAULT_KEY' => $vaultKey]);

        $sealed = [];
        foreach (['vault_entries' => ['nonce', 'ciphertext'], 'vault_groups' => ['nonce', 'ciphertext'], 'vault_wraps' => ['nonce', 'wrapped_sk', 'kdf_salt'],
            'vault_keys' => ['sealed_dek'], 'vault_principals' => ['public_key'], 'vault_meta' => ['server_wrap_nonce', 'server_wrapped_sk', 'server_field_mac_sealed'],
            'vault_grants' => ['fields']] as $table => $columns) {
            foreach ($this->pdo()->query('SELECT '.implode(', ', $columns).' FROM '.$table)->fetchAll(\PDO::FETCH_NUM) as $row) {
                array_push($sealed, ...array_filter($row, static fn ($v): bool => (string) $v !== ''));
            }
        }
        $this->assertGreaterThan(10, count($sealed));
        return [...Fixtures::SECRETS, ...$sealed, $vaultKey, self::ADMIN_PASSPHRASE, $this->serverDir, 'server.key', $this->slotDir,
            self::PROXY, explode('/', self::PROXY)[0], self::FORWARDED, self::IP];
    }

    /** @return array<string, array> handler => its answer, for the caller with the widest view of it */
    private function everyAnswer(): array
    {
        $out = [];
        foreach ([...self::ACCESS, ...self::HEALTH] as $handler) {
            foreach (in_array($handler, self::ACCESS, true) ? [$this->alice, $this->dave, self::ADMIN] : [self::ADMIN] as $user) {
                $out[$handler.' as '.$user] = $this->callAs($user, $handler);
            }
        }
        return $out;
    }

    // Kills: any title, username, URL, group or custom field name, secret, key, ciphertext, path or address in an answer,
    // also inside a check's message. The non-empty checks kill a canary that only passes because nothing was listed.
    public function testNoAnswerHoldsACanary(): void
    {
        $canaries = $this->seedCanaries();
        $answers = $this->everyAnswer();
        $this->assertCount(1, $answers['vaultAtRisk as '.self::ADMIN]['entries']);
        $this->assertCount(1, $answers['vaultOrphans as '.self::ADMIN]['entries']);
        $this->assertCount(1, $answers['vaultIntegrity as '.self::ADMIN]['objects']);
        $this->assertCount(1, $answers['vaultAgents as '.$this->alice]['agents']);
        foreach ($answers as $who => $answer) {
            $json = json_encode($answer, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            foreach ($canaries as $i => $canary) {
                $this->assertFalse(stripos($json, $canary), $who.' leaks canary #'.$i);
            }
        }
    }

    /** @return array<string, list<string>> every vault table and Kanboard's settings and users, rows as JSON */
    private function database(): array
    {
        $tables = $this->pdo()->query(match ($this->pdo()->getAttribute(\PDO::ATTR_DRIVER_NAME)) {
            'sqlite' => "SELECT name FROM sqlite_master WHERE type = 'table'",
            'mysql' => 'SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()',
            'pgsql' => 'SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()',
        })->fetchAll(\PDO::FETCH_COLUMN);
        $out = [];
        foreach (array_filter($tables, static fn (string $t): bool => str_starts_with($t, 'vault_') || in_array($t, ['settings', 'users'], true)) as $table) {
            $rows = array_map('json_encode', $this->pdo()->query('SELECT * FROM '.$table)->fetchAll(\PDO::FETCH_ASSOC));
            sort($rows);
            $out[$table] = $rows;
        }
        return $out;
    }

    // Kills: a purge, an audit row, a rate bucket, a session or a setting written by any action, allowed or refused. The
    // first pass compares the database; the second, on SQLite, has the connection refuse writes, so one that is undone
    // later is caught too. Both are needed: the purge swallows its own errors, so the second pass alone would miss it.
    public function testNoActionWritesAnything(): void
    {
        $this->seedCanaries();
        $before = $this->database();
        $this->assertGreaterThan(8, count($before));
        $this->assertNotSame([], $before['vault_audit']);
        $keyFile = [hash_file('sha256', $this->keyPath), fileperms($this->keyPath), filemtime($this->keyPath)];
        $this->everyActionLeaves($before);
        if ($this->pdo()->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'sqlite') {
            $this->pdo()->exec('PRAGMA query_only = ON');
            try {
                $this->everyActionLeaves($before);
            } finally {
                $this->pdo()->exec('PRAGMA query_only = OFF');
            }
        }
        clearstatcache();
        $this->assertSame($keyFile, [hash_file('sha256', $this->keyPath), fileperms($this->keyPath), filemtime($this->keyPath)]);
    }

    /** @param array<string, list<string>> $before */
    private function everyActionLeaves(array $before): void
    {
        foreach ([...self::ACCESS, ...self::HEALTH] as $handler) {
            foreach ([$this->alice, $this->dave, self::ADMIN] as $user) {
                try {
                    $this->callAs($user, $handler, ['limit' => 5]);
                } catch (AccessDeniedException) {
                    $this->assertNotSame(self::ADMIN, $user);
                }
                $this->assertSame($before, $this->database(), $handler.' as '.$user);
            }
        }
    }

    // The methods that decrypt, write or hand out the consumer API. AgentVault::createEntry and the consumer API need no
    // private key and check no user, so a handler naming one would let a bare MCP token reach a vault.
    // Kills: any of them reaching the handlers.
    public function testTheHandlersNameNothingThatDecryptsOrWrites(): void
    {
        $source = file_get_contents(__DIR__.'/../Model/McpVault.php');
        $this->assertIsString($source);
        foreach (['readSecret', 'readField', 'readEntry', 'entries(', 'createEntry', 'updateEntry', 'exportFor', 'vaultSecrets', 'ServerSecrets', 'secretKey',
            'call(', 'authenticate', 'Housekeeping', 'Purger', 'ObjectStore', 'UnlockService', 'VaultAgentProcedure', 'sodium_', '->record(', '->set(',
            '->write(', '->path()', 'trustedProxies', 'vault_trusted_proxy_cidrs', 'VaultDb'] as $name) {
            $this->assertFalse(stripos($source, $name), 'McpVault.php names '.$name);
        }
    }
}

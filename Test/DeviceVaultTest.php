<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/ServerFixture.php';
require_once __DIR__.'/Support/DeviceFixture.php';

use Kanboard\Plugin\Vault\Model\DeviceVault;
use Kanboard\Plugin\Vault\Model\Purger;
use Kanboard\Plugin\Vault\Model\Rekeyer;
use Kanboard\Plugin\Vault\Model\VaultDb;
use Kanboard\Plugin\Vault\Model\VaultLock;
use KanboardTests\units\Base;

// Paired devices: what a device is given, what it may change and what it loses. The device's side of the encryption is
// done here with its own key (DeviceFixture), so every read proves the key that was sealed to it really opens the object.
class DeviceVaultTest extends Base
{
    use ServerFixture;
    use DeviceFixture;

    private int $work;
    private int $sub;
    private int $private;

    protected function setUp(): void
    {
        parent::setUp();
        $this->setUpAgents();
        $this->setUpServer();
        $this->settings()->set('vault_devices_enabled', 1, self::ADMIN);
        $this->bobSk();
        $this->work = $this->store()->createGroup($this->alice, null, ['name' => 'Work']);
        $this->sub = $this->store()->createGroup($this->alice, $this->work, ['name' => 'Servers']);
        $this->private = $this->store()->createGroup($this->alice, null, ['name' => 'Private']);
    }

    protected function tearDown(): void
    {
        $this->tearDownServer();
        $this->tearDownVault();
        parent::tearDown();
    }

    private function add(int $group, string $title, string $password = 'pw'): int
    {
        return $this->store()->createEntry($this->alice, $group, ['title' => $title, 'password' => $password]);
    }

    // Pairing

    public function testPairingGivesTheDeviceItsGroupsAndNothingElse(): void
    {
        $a = $this->add($this->work, 'a', 'first');
        $b = $this->add($this->sub, 'b', 'second');
        $c = $this->add($this->private, 'c');

        $d = $this->pair([$this->work => 'write']);
        $m = $this->devices()->manifest($d['id'], null);

        $this->assertTrue($m['changed']);
        $this->assertSame([$this->work, $this->sub], array_column($m['groups'], 'id'));
        $this->assertSame(['write', 'write'], array_column($m['groups'], 'permission'));
        $this->assertSame([null, $this->work], array_column($m['groups'], 'parent_id'));
        $this->assertSame([$a, $b], array_column($m['entries'], 'id'));
        $this->assertSame('Work', $this->openAs($d, 'group', $m['groups'][0], $m['owner_id'])['name']);

        $got = $this->devices()->entries($d['id'], [$a, $b, $c, 99999]);
        $this->assertSame([$c, 99999], $got['missing'], 'out of scope and unknown look the same');
        $this->assertSame(['first', 'second'], array_map(fn (array $e): string => $this->openAs($d, 'entry', $e)['password'], $got['entries']));
        $this->assertSame(0, $this->countRows("SELECT COUNT(*) FROM vault_device_keys WHERE object_type = 'entry' AND object_id = ?", [$c]));
        $this->assertCount(1, $this->auditRows('device_add'));
        $sync = $this->auditRows('device_sync');
        $this->assertSame([1, 2, $this->alice, $d['id'], 'api'], [count($sync), (int) $sync[0]['count'], (int) $sync[0]['actor_user_id'], (int) $sync[0]['device_id'], $sync[0]['via']]);
    }

    public function testACodeWorksOnceAndRunsOut(): void
    {
        $code = $this->devices()->startPairing($this->alice)['code'];
        $this->claim($code);
        $this->assertVaultError('bad_code', fn () => $this->claim($code));
        $this->assertVaultError('bad_code', fn () => $this->claim('nonsense'));

        $late = $this->devices()->startPairing($this->alice)['code'];
        $this->now += DeviceVault::CODE_TTL;
        $this->assertVaultError('bad_code', fn () => $this->claim($late));
    }

    public function testClaimsAreLimitedPerAddress(): void
    {
        for ($i = 0; $i < 10; $i++) {
            $this->assertVaultError('bad_code', fn () => $this->claim('nonsense'));
        }
        $this->assertVaultError('rate_limited', fn () => $this->claim($this->devices()->startPairing($this->alice)['code']));
        $this->claim($this->devices()->startPairing($this->alice)['code'], ip: '198.51.100.9');
    }

    public function testClaimRefusesABadKeyNameOrToken(): void
    {
        foreach ([['public_key' => base64_encode('short')], ['public_key' => '%%'], ['name' => ''], ['name' => str_repeat('n', 101)],
            ['name' => "a\nb"], ['token_hash' => 'abc'], ['token_hash' => str_repeat('G', 64)]] as $bad) {
            $this->assertVaultError('payload_invalid', fn () => $this->claim($this->devices()->startPairing($this->alice)['code'], $bad, '198.51.100.'.count($bad).random_int(1, 200)));
        }
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_devices'));
    }

    public function testAPendingDeviceReadsNothingAndExpires(): void
    {
        $d = $this->claim($this->devices()->startPairing($this->alice)['code']);
        $this->assertVaultError('device_pending', fn () => $this->devices()->authenticate($d['header'], self::IP));
        $this->assertVaultError('bad_device', fn () => $this->devices()->manifest($d['id'], null));

        $this->now += DeviceVault::PENDING_TTL;
        $this->assertVaultError('bad_device', fn () => $this->devices()->authenticate($d['header'], self::IP));
        $this->assertVaultError('not_found', fn () => $this->approve($d, [$this->work => 'read']));
    }

    public function testApprovalNeedsTheShownKeyOwnedGroupsAndTheOwner(): void
    {
        $d = $this->claim($this->devices()->startPairing($this->alice)['code']);
        $bobs = $this->store()->createGroup($this->bob, null, ['name' => 'Bob']);
        $this->grants()->grant($this->bob, 'group', $bobs, $this->alice, 'edit', null, $this->bobSk());

        $this->assertVaultError('device_changed', fn () => $this->devices()->approve($this->alice, $d['id'], str_repeat('0', 64), [$this->work => 'read'], $this->aliceSk()));
        $this->assertVaultError('payload_invalid', fn () => $this->approve($d, []));
        $this->assertVaultError('payload_invalid', fn () => $this->approve($d, [$this->work => 'owner']));
        $this->assertVaultError('not_found', fn () => $this->approve($d, [$bobs => 'read']));
        $this->assertVaultError('not_found', fn () => $this->devices()->approve($this->bob, $d['id'], $d['key_hash'], [$bobs => 'read'], $this->bobSk()));
        $this->assertVaultError('not_found', fn () => $this->devices()->approve($this->alice, $d['id'], $d['key_hash'], [$this->work => 'read'], $this->bobSk()));
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_device_keys'));

        $this->approve($d, [$this->work => 'read']);
        $this->assertSame($d['id'], $this->devices()->authenticate($d['header'], self::IP));
        $this->assertVaultError('not_found', fn () => $this->approve($d, [$this->work => 'write']));
    }

    public function testDeviceLimits(): void
    {
        for ($i = 0; $i < DeviceVault::MAX_PENDING; $i++) {
            $this->claim($this->devices()->startPairing($this->alice)['code']);
        }
        $this->assertVaultError('device_limit', fn () => $this->claim($this->devices()->startPairing($this->alice)['code']));
    }

    public function testOnlyAPersonWithAVaultCanPair(): void
    {
        $this->assertVaultError('not_enrolled', fn () => $this->devices()->startPairing($this->dave));
        $this->settings()->set('vault_devices_enabled', 0, self::ADMIN);
        $this->assertVaultError('devices_off', fn () => $this->devices()->startPairing($this->alice));
    }

    // Authentication

    public function testAWrongTokenIsRefusedCountedAndRecorded(): void
    {
        $d = $this->pair([$this->work => 'read']);
        $wrong = $d['id'].'.'.str_repeat('A', 43);
        $reasons = [];
        for ($i = 0; $i < 6; $i++) {
            try {
                $this->devices()->authenticate($wrong, self::IP);
            } catch (\Kanboard\Plugin\Vault\Model\VaultException $e) {
                $reasons[] = $e->errorCode();
            }
        }
        $this->assertSame([...array_fill(0, 5, 'bad_device'), 'rate_limited'], $reasons);
        $this->assertVaultError('rate_limited', fn () => $this->devices()->authenticate($d['header'], self::IP));
        $this->assertSame($d['id'], $this->devices()->authenticate($d['header'], '198.51.100.7'), 'another address is not held up');
        $rows = $this->auditRows('bad_device_token');
        $this->assertCount(5, $rows);
        $this->assertSame([$this->alice, $d['id'], '203.0.113.0/24'], [(int) $rows[0]['target_user_id'], (int) $rows[0]['device_id'], $rows[0]['ip_trunc']]);
        foreach (['', 'x', '0.'.str_repeat('A', 43), $d['id'].'.', $d['id'].'.short', '9999.'.str_repeat('A', 43)] as $bad) {
            $this->assertVaultError('bad_device', fn () => $this->devices()->authenticate($bad, '192.0.2.'.strlen($bad)));
        }
    }

    public function testNothingWorksOnceDevicesAreOffOrTheOwnerIsDisabled(): void
    {
        $d = $this->pair([$this->work => 'write']);
        $this->settings()->set('vault_devices_enabled', 0, self::ADMIN);
        $this->assertVaultError('devices_off', fn () => $this->devices()->authenticate($d['header'], self::IP));
        $this->settings()->set('vault_devices_enabled', 1, self::ADMIN);
        $this->pdo()->prepare('UPDATE users SET is_active = ? WHERE id = ?')->execute([0, $this->alice]);
        $this->assertVaultError('bad_device', fn () => $this->devices()->authenticate($d['header'], self::IP));
        $this->assertVaultError('bad_device', fn () => $this->devices()->manifest($d['id'], null));
    }

    // Reading

    public function testTheCursorSaysWhenNothingChanged(): void
    {
        $a = $this->add($this->work, 'a');
        $d = $this->pair([$this->work => 'read']);
        $first = $this->devices()->manifest($d['id'], null);
        $this->now += 100;
        $this->assertSame(['changed' => false, 'cursor' => $first['cursor']], $this->devices()->manifest($d['id'], $first['cursor']));

        $seen = [$first['cursor']];
        $step = function (string $what) use ($d, &$seen): void {
            $m = $this->devices()->manifest($d['id'], end($seen));
            $this->assertTrue($m['changed'], $what);
            $seen[] = $m['cursor'];
        };
        $this->store()->updateEntry($this->alice, $a, 1, ['title' => 'a2'], $this->aliceSk());
        $step('an edit');
        $b = $this->add($this->sub, 'b');
        $step('a new entry');
        $this->grants()->move($this->alice, 'entry', $b, $this->work, $this->aliceSk());
        $step('a move');
        $this->store()->updateGroup($this->alice, $this->sub, ['name' => 'Renamed'], $this->aliceSk());
        $step('a rename');
        $this->store()->deleteObject($this->alice, 'entry', $a, $this->aliceSk());
        $step('a deletion');
        $this->assertCount(6, array_unique($seen));
    }

    public function testADeletedObjectLeavesATombstoneAMovedOneDoesNot(): void
    {
        $a = $this->add($this->work, 'a');
        $b = $this->add($this->work, 'b');
        $c = $this->add($this->sub, 'c');
        $d = $this->pair([$this->work => 'read']);
        $uuid = array_column($this->devices()->manifest($d['id'], null)['entries'], 'uuid', 'id');

        $this->grants()->move($this->alice, 'entry', $b, $this->private, $this->aliceSk());
        $this->store()->deleteObject($this->alice, 'entry', $a, $this->aliceSk());
        $this->store()->deleteObject($this->alice, 'group', $this->sub, $this->aliceSk());

        $m = $this->devices()->manifest($d['id'], null);
        $this->assertSame([], $m['entries']);
        $gone = array_map(static fn (array $t): array => [$t['type'], $t['id']], $m['tombstones']);
        sort($gone);
        $this->assertSame([['entry', $a], ['entry', $c], ['group', $this->sub]], $gone);
        $this->assertContains($uuid[$a], array_column($m['tombstones'], 'uuid'));
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_device_keys WHERE object_id = ? AND object_type = ?', [$b, 'entry']));
    }

    public function testNewAndMovedInEntriesReachTheDeviceWhileItIsAway(): void
    {
        $x = $this->add($this->private, 'x', 'moved in');
        $d = $this->pair([$this->work => 'read']);
        $this->grants()->move($this->alice, 'entry', $x, $this->sub, $this->aliceSk());
        $y = $this->add($this->sub, 'y', 'made later');
        $got = $this->devices()->entries($d['id'], [$x, $y]);
        $this->assertSame(['moved in', 'made later'], array_map(fn (array $e): string => $this->openAs($d, 'entry', $e)['password'], $got['entries']));
    }

    public function testMovingAnEntryOutQueuesANewKey(): void
    {
        $x = $this->add($this->work, 'x');
        $this->pair([$this->work => 'read']);
        $this->grants()->move($this->alice, 'entry', $x, $this->private, $this->aliceSk());
        $this->assertTrue((new Rekeyer($this->container, $this->clock()))->isQueued(new VaultDb($this->container), 'entry', $x));
    }

    public function testADeviceKeepsReadingAcrossTheOwnersKeyRotation(): void
    {
        $x = $this->add($this->work, 'x', 'kept');
        $d = $this->pair([$this->work => 'read']);
        $this->rotateAlice();
        $e = $this->devices()->entries($d['id'], [$x])['entries'][0];
        $this->assertSame(2, $e['key_epoch']);
        $this->assertSame('kept', $this->openAs($d, 'entry', $e)['password']);
    }

    // Writing

    public function testCreateIsSafeToRepeat(): void
    {
        $d = $this->pair([$this->work => 'write']);
        $u = str_repeat('ab', 16);
        $send = fn (): array => $this->devices()->create($d['id'], $this->sub, [['uuid' => $u, 'payload' => ['title' => 'new', 'password' => 'from the laptop']]]);

        $first = $send()[0];
        $this->assertSame(['created', 1], [$first['status'], $first['version']]);
        $this->assertSame(['uuid' => $u, 'status' => 'exists', 'id' => $first['id'], 'version' => 1], $send()[0]);
        $this->assertSame('from the laptop', $this->store()->readEntry($this->alice, $first['id'], $this->aliceSk())['payload']['password']);
        $this->assertSame('from the laptop', $this->openAs($d, 'entry', $this->devices()->entries($d['id'], [$first['id']])['entries'][0])['password']);

        $this->devices()->delete($d['id'], $first['id'], 1);
        $this->assertSame('deleted', $send()[0]['status']);
        $rows = array_values(array_filter($this->auditRows(), static fn (array $r): bool => $r['device_id'] !== null && in_array($r['action'], ['create', 'delete'], true)));
        $this->assertSame([['create', $d['id'], 'api', 'human'], ['delete', $d['id'], 'api', 'human']],
            array_map(static fn (array $r): array => [$r['action'], (int) $r['device_id'], $r['via'], $r['actor_kind']], $rows));
    }

    public function testCreateIsAllOrNothing(): void
    {
        $d = $this->pair([$this->work => 'write']);
        $ok = ['uuid' => str_repeat('aa', 16), 'payload' => ['title' => 'ok']];
        $before = $this->countRows('SELECT COUNT(*) FROM vault_entries');
        foreach ([['uuid' => 'nope', 'payload' => ['title' => 'x']], ['uuid' => str_repeat('0', 32), 'payload' => ['title' => 'x']],
            ['uuid' => str_repeat('bb', 16), 'payload' => ['colour' => 'red']], ['uuid' => str_repeat('bb', 16)], 'text', $ok] as $bad) {
            $this->assertVaultError('payload_invalid', fn () => $this->devices()->create($d['id'], $this->work, [$ok, $bad]));
        }
        $this->assertVaultError('too_many', fn () => $this->devices()->create($d['id'], $this->work, array_fill(0, 101, $ok)));
        $this->assertSame($before, $this->countRows('SELECT COUNT(*) FROM vault_entries'));
    }

    public function testAUuidInAnotherGroupIsAConflictNotALeak(): void
    {
        $x = $this->add($this->private, 'x');
        $u = $this->row('SELECT uuid FROM vault_entries WHERE id = ?', [$x])['uuid'];
        $d = $this->pair([$this->work => 'write']);
        $this->assertVaultError('uuid_conflict', fn () => $this->devices()->create($d['id'], $this->work, [['uuid' => $u, 'payload' => ['title' => 'x']]]));
    }

    public function testUpdateGivesTheEntryANewKeyAndChecksTheVersion(): void
    {
        $x = $this->add($this->work, 'x', 'old');
        $d = $this->pair([$this->work => 'write']);
        $this->assertSame(['ok' => true, 'version' => 2, 'key_epoch' => 2], $this->devices()->update($d['id'], $x, 1, $this->work, ['title' => 'x', 'password' => 'new']));
        $this->assertSame(['ok' => false, 'reason' => 'conflict', 'version' => 2], $this->devices()->update($d['id'], $x, 1, $this->work, ['title' => 'x', 'password' => 'late']));
        $this->assertSame('new', $this->store()->readEntry($this->alice, $x, $this->aliceSk())['payload']['password']);
        $this->assertSame('new', $this->openAs($d, 'entry', $this->devices()->entries($d['id'], [$x])['entries'][0])['password']);
    }

    public function testUpdateMovesInsideWriteGroupsOnly(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write', $this->private => 'read']);
        $this->assertVaultError('read_only', fn () => $this->devices()->update($d['id'], $x, 1, $this->private, ['title' => 'x']));
        $this->devices()->update($d['id'], $x, 1, $this->sub, ['title' => 'x']);
        $this->assertSame($this->sub, (int) $this->row('SELECT group_id FROM vault_entries WHERE id = ?', [$x])['group_id']);
    }

    public function testAnUpdateClearsAQueuedKeyChange(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write']);
        $this->grants()->grant($this->alice, 'entry', $x, $this->bob, 'read', $this->now + 10, $this->aliceSk());
        $this->now += 20; // bob's access runs out
        $this->devices()->update($d['id'], $x, 1, $this->work, ['title' => 'x', 'password' => 'after']);
        $this->assertFalse((new Rekeyer($this->container, $this->clock()))->isQueued(new VaultDb($this->container), 'entry', $x));
        $this->assertSame(0, $this->countRows("SELECT COUNT(*) FROM vault_keys WHERE object_type = 'entry' AND object_id = ? AND principal_id = ?", [$x, $this->bob]));
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_grants WHERE grantee_id = ?', [$this->bob]), 'the access that ran out is cleared');
    }

    public function testAnUpdateDuringTheOwnersRotationIsSealedToTheNextKey(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write']);
        $sk1 = $this->aliceSk();
        $sk2 = $this->startRotationForAlice();
        $this->devices()->update($d['id'], $x, 1, $this->work, ['title' => 'x', 'password' => 'mid-rotation']);
        $this->assertSame([2], array_map('intval', array_column($this->all("SELECT principal_key_gen FROM vault_keys WHERE object_type = 'entry' AND object_id = ".$x.' AND principal_id = '.$this->alice), 'principal_key_gen')));
        $this->rotation()->complete($this->alice, $sk1, $sk2);
        $this->assertSame('mid-rotation', $this->store()->readEntry($this->alice, $x, $sk2)['payload']['password']);
    }

    public function testAReadOnlyDeviceWritesNothing(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'read']);
        $u = str_repeat('cd', 16);
        $this->assertVaultError('read_only', fn () => $this->devices()->create($d['id'], $this->work, [['uuid' => $u, 'payload' => ['title' => 'n']]]));
        $this->assertVaultError('read_only', fn () => $this->devices()->update($d['id'], $x, 1, $this->work, ['title' => 'n']));
        $this->assertVaultError('read_only', fn () => $this->devices()->delete($d['id'], $x, 1));
        $this->assertVaultError('read_only', fn () => $this->devices()->createGroup($d['id'], $u, $this->work, ['name' => 'n']));
    }

    public function testOutOfScopeLooksMissing(): void
    {
        $x = $this->add($this->private, 'x');
        $d = $this->pair([$this->work => 'write']);
        foreach ([$x, 99999] as $id) {
            $this->assertVaultError('not_found', fn () => $this->devices()->update($d['id'], $id, 1, $this->work, ['title' => 'n']));
            $this->assertVaultError('not_found', fn () => $this->devices()->delete($d['id'], $id, 1));
        }
        foreach ([$this->private, 99999] as $group) {
            $this->assertVaultError('not_found', fn () => $this->devices()->create($d['id'], $group, [['uuid' => str_repeat('cd', 16), 'payload' => ['title' => 'n']]]));
        }
    }

    public function testMovingIntoAGroupMorePeopleReadIsForAPerson(): void
    {
        $x = $this->add($this->work, 'x');
        $this->grants()->grant($this->alice, 'group', $this->sub, $this->bob, 'read', null, $this->aliceSk());
        $d = $this->pair([$this->work => 'write']);
        $this->assertVaultError('human_only', fn () => $this->devices()->update($d['id'], $x, 1, $this->sub, ['title' => 'x']));
        $shared = array_column($this->devices()->manifest($d['id'], null)['groups'], 'shared', 'id');
        $this->assertSame([$this->work => false, $this->sub => true], $shared);

        $y = $this->add($this->sub, 'y');
        $this->devices()->update($d['id'], $y, 1, $this->work, ['title' => 'y']);
        $this->assertSame(0, $this->countRows("SELECT COUNT(*) FROM vault_keys WHERE object_type = 'entry' AND object_id = ? AND principal_id = ?", [$y, $this->bob]), 'moved out: bob lost it');
    }

    public function testDeleteChecksTheVersionAndTheServerShare(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write']);
        $this->assertSame(['ok' => false, 'reason' => 'conflict', 'version' => 1], $this->devices()->delete($d['id'], $x, 5));
        $this->assertSame(['ok' => true], $this->devices()->delete($d['id'], $x, 1));
        $this->assertSame(['ok' => true], $this->devices()->delete($d['id'], $x, 1), 'a lost answer can be asked again');

        $this->enableServer();
        $y = $this->add($this->work, 'y');
        $this->grants()->grantServer($this->alice, $y, ['CveHunter'], ['password'], null, null, $this->aliceSk());
        $this->assertVaultError('human_only', fn () => $this->devices()->delete($d['id'], $y, 1));
    }

    public function testDeletesHaveALowCap(): void
    {
        $d = $this->pair([$this->work => 'write']);
        $new = [];
        for ($i = 0; $i <= DeviceVault::DELETE_BURST; $i++) {
            $new[] = ['uuid' => bin2hex(random_bytes(16)), 'payload' => ['title' => 'n'.$i]];
        }
        $made = $this->devices()->create($d['id'], $this->work, $new);
        foreach (array_slice($made, 0, DeviceVault::DELETE_BURST) as $e) {
            $this->devices()->delete($d['id'], $e['id'], 1);
        }
        $this->assertVaultError('rate_limited', fn () => $this->devices()->delete($d['id'], $made[DeviceVault::DELETE_BURST]['id'], 1));
    }

    public function testCreateGroup(): void
    {
        $d = $this->pair([$this->work => 'write']);
        $u = str_repeat('ef', 16);
        $g = $this->devices()->createGroup($d['id'], $u, $this->sub, ['name' => 'Backups']);
        $this->assertSame('created', $g['status']);
        $this->assertSame(['status' => 'exists', 'id' => $g['id']], $this->devices()->createGroup($d['id'], $u, $this->sub, ['name' => 'Backups']));
        $this->assertSame('Backups', $this->store()->readGroup($this->alice, $g['id'], $this->aliceSk())['payload']['name']);
        $this->assertContains($g['id'], array_column($this->devices()->manifest($d['id'], null)['groups'], 'id'));
        $this->assertVaultError('not_found', fn () => $this->devices()->createGroup($d['id'], str_repeat('ee', 16), $this->private, ['name' => 'n']));
    }

    public function testOneDeviceMovingAnEntryTakesItFromAnother(): void
    {
        $x = $this->add($this->work, 'x');
        $one = $this->pair([$this->work => 'write', $this->private => 'write']);
        $two = $this->pair([$this->work => 'read']);
        $this->devices()->update($one['id'], $x, 1, $this->private, ['title' => 'x']);
        $this->assertSame([$x], $this->devices()->entries($two['id'], [$x])['missing']);
        $this->devices()->delete($one['id'], $x, 2);
        $this->assertCount(1, $this->devices()->manifest($one['id'], null)['tombstones']);
        $this->assertSame([], $this->devices()->manifest($two['id'], null)['tombstones'], 'it learns nothing about what it lost');
    }

    // Taking access away

    public function testRevokeWorksWhileTheVaultIsLockedAndQueuesNewKeys(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write']);
        $this->assertVaultError('not_found', fn () => $this->devices()->revoke($this->bob, $d['id'], null));
        $this->devices()->revoke($this->alice, $d['id'], null);

        $this->assertVaultError('bad_device', fn () => $this->devices()->authenticate($d['header'], '198.51.100.1'));
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_device_keys'));
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_device_groups'));
        $this->assertSame(3, $this->countRows('SELECT COUNT(*) FROM vault_rekey_queue'));
        (new Rekeyer($this->container, $this->clock()))->drainQueue($this->alice, $this->aliceSk());
        $this->assertSame(2, (int) $this->row('SELECT key_epoch FROM vault_entries WHERE id = ?', [$x])['key_epoch']);
        $this->assertCount(1, $this->auditRows('device_revoke'));
    }

    public function testRevokeWhileUnlockedChangesTheKeysAtOnce(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write']);
        $this->devices()->revoke($this->alice, $d['id'], $this->aliceSk());
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_rekey_queue'));
        $this->assertSame(2, (int) $this->row('SELECT key_epoch FROM vault_entries WHERE id = ?', [$x])['key_epoch']);
    }

    public function testChangingTheGroupsAddsAndTakesAway(): void
    {
        $x = $this->add($this->work, 'x');
        $y = $this->add($this->private, 'y', 'now mine');
        $d = $this->pair([$this->work => 'write']);
        $this->devices()->setGroups($this->alice, $d['id'], [$this->private => 'read'], $this->aliceSk());
        $m = $this->devices()->manifest($d['id'], null);
        $this->assertSame([[$this->private], ['read'], [$y], []], [array_column($m['groups'], 'id'), array_column($m['groups'], 'permission'), array_column($m['entries'], 'id'), $m['tombstones']]);
        $this->assertSame('now mine', $this->openAs($d, 'entry', $this->devices()->entries($d['id'], [$y])['entries'][0])['password']);
        $this->assertSame(2, (int) $this->row('SELECT key_epoch FROM vault_entries WHERE id = ?', [$x])['key_epoch'], 'what it lost has a new key');
    }

    public function testARecoveryAndADeletedUserTakeTheDevicesAway(): void
    {
        $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write']);
        $this->recoverAlice();
        $this->assertVaultError('bad_device', fn () => $this->devices()->authenticate($d['header'], self::IP));
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_device_keys'));

        $e = $this->pairBob([$this->store()->createGroup($this->bob, null, ['name' => 'B']) => 'read']);
        $this->container['userModel']->remove($this->bob);
        $this->assertVaultError('bad_device', fn () => $this->devices()->manifest($e['id'], null));
        (new Purger($this->container))->run($this->now, true);
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_devices WHERE owner_id = ?', [$this->bob]));
    }

    // The owner is gone but their Server-shared entry waits for an administrator, so their principal stays.
    public function testAnOrphansOldDevicesGo(): void
    {
        $this->enableServer();
        $g = $this->store()->createGroup($this->bob, null, ['name' => 'B']);
        $e = $this->store()->createEntry($this->bob, $g, ['title' => 'e', 'password' => 'p']);
        $this->grants()->grantServer($this->bob, $e, ['CveHunter'], ['password'], null, null, $this->bobSk());
        $this->pairBob([$g => 'read']);
        $this->container['userModel']->remove($this->bob);
        (new Purger($this->container))->run($this->now, true);
        $this->assertSame([1, 0, 0], [$this->countRows('SELECT COUNT(*) FROM vault_entries WHERE id = ?', [$e]), $this->countRows('SELECT COUNT(*) FROM vault_devices'), $this->countRows('SELECT COUNT(*) FROM vault_device_keys')]);
    }

    public function testThePurgeClearsWhatIsLeftOver(): void
    {
        $x = $this->add($this->work, 'x');
        $d = $this->pair([$this->work => 'write']);
        $this->claim($this->devices()->startPairing($this->alice)['code']);
        $this->store()->deleteObject($this->alice, 'entry', $x, $this->aliceSk());
        (new Purger($this->container))->run($this->now, true);
        $this->assertSame([2, 1], [$this->countRows('SELECT COUNT(*) FROM vault_devices'), $this->countRows('SELECT COUNT(*) FROM vault_device_tombstones')]);
        $this->now += DeviceVault::PENDING_TTL;
        (new Purger($this->container))->run($this->now, true);
        $this->assertSame(1, $this->countRows('SELECT COUNT(*) FROM vault_devices'));
        $this->now += DeviceVault::TOMBSTONE_TTL;
        (new Purger($this->container))->run($this->now, true);
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_device_tombstones'));
        $this->devices()->revoke($this->alice, $d['id'], $this->aliceSk());
        $this->now += DeviceVault::REVOKED_TTL;
        (new Purger($this->container))->run($this->now, true);
        $this->assertSame(0, $this->countRows('SELECT COUNT(*) FROM vault_devices'));
    }

    public function testAnotherPersonsRevokeLeavesTheDeviceKeyCurrent(): void
    {
        $x = $this->add($this->work, 'x', 'still here');
        $d = $this->pair([$this->work => 'read']);
        $this->grants()->grant($this->alice, 'group', $this->work, $this->bob, 'read', null, $this->aliceSk());
        $this->grants()->revoke($this->alice, 'group', $this->work, $this->bob, $this->aliceSk());
        $this->assertSame('still here', $this->openAs($d, 'entry', $this->devices()->entries($d['id'], [$x])['entries'][0])['password']);
    }

    // A request that was let in before an administrator turned devices off must not finish its work after that.
    public function testTurningDevicesOffStopsARequestThatWasLetIn(): void
    {
        $x = $this->add($this->work, 'x', 'original');
        $d = $this->pair([$this->work => 'write']);
        $id = $this->devices()->authenticate($d['header'], self::IP);
        $this->settings()->set('vault_devices_enabled', 0, self::ADMIN);
        foreach ([
            'manifest' => fn () => $this->devices()->manifest($id, null),
            'entries' => fn () => $this->devices()->entries($id, [$x]),
            'create' => fn () => $this->devices()->create($id, $this->work, [['uuid' => str_repeat('ab', 16), 'payload' => ['title' => 'late']]]),
            'createGroup' => fn () => $this->devices()->createGroup($id, str_repeat('ab', 16), $this->work, ['name' => 'late']),
            'update' => fn () => $this->devices()->update($id, $x, 1, $this->work, ['title' => 'x', 'password' => 'late']),
            'delete' => fn () => $this->devices()->delete($id, $x, 1),
        ] as $late) {
            $this->assertVaultError('devices_off', $late);
        }
        $this->assertSame('original', $this->store()->readEntry($this->alice, $x, $this->aliceSk())['payload']['password']);
        $this->devices()->revoke($this->alice, $id, null); // removing one always works
    }
}

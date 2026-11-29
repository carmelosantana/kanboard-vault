<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/ServerFixture.php';
require_once __DIR__.'/Support/VaultTestResponse.php';

use Kanboard\Core\Http\Request;
use Kanboard\Core\Security\Role;
use Kanboard\Plugin\Vault\Controller\OrphanController;
use Kanboard\Plugin\Vault\Controller\VaultSettingsController;
use Kanboard\Plugin\Vault\Model\AuditModel;
use Kanboard\Plugin\Vault\Model\FailedGuess;
use Kanboard\Plugin\Vault\Model\ServerPrincipal;
use Kanboard\Plugin\Vault\Model\VaultDb;
use Kanboard\Plugin\Vault\Model\VaultSession;
use Kanboard\Plugin\Vault\Model\VaultSettings;
use Kanboard\Plugin\Vault\Plugin;
use Kanboard\Plugin\Vault\Test\Support\Fixtures;
use KanboardTests\units\Base;

// Spec: Admin settings, Audit (policy_change), Hardware keys (the bound rp_id is read-only), Unlocked sessions (the
// effective idle cap); carries T9 (the policy only through setPolicy), R37 (integrity faults shown to the admin).
class SettingsTest extends Base
{
    use ServerFixture;

    private array $cookies = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->container['logger'] = $this->createMock(\Psr\Log\LoggerInterface::class);
        (new Plugin($this->container))->initialize();
        $this->setUpVault();
        // A web request's audit context (the suite runs under the CLI SAPI, which would record via = cli).
        unset($this->container['vaultAudit'], $this->container['vaultSession']);
        $this->container['vaultAudit'] = fn () => new AuditModel($this->container, null, 'ui', $this->clock());
        $this->container['vaultSession'] = fn () => new class($this->container, $this->jar, fn () => $this->sid, $this->clock(), $this) extends VaultSession {
            public function __construct($c, $jar, $sid, $clock, private SettingsTest $t)
            {
                parent::__construct($c, $jar, $sid, $clock);
            }

            public function sessionLifetimeSeconds(): int
            {
                return $this->t->lifetime ?? parent::sessionLifetimeSeconds();
            }
        };
        $this->setUpServer();
        $this->loginAs(self::ADMIN);
    }

    public ?int $lifetime = null;

    protected function tearDown(): void
    {
        $this->tearDownServer();
        $this->tearDownVault();
        parent::tearDown();
    }

    private function token(): string
    {
        return $this->container['token']->getReusableCSRFToken();
    }

    // One request to the settings controller, over HTTPS. POSTs are fetches (X-Requested-With) unless $ajax is false.
    private function call(string $action, string $method = 'GET', array $post = [], ?bool $ajax = null, array $get = []): VaultTestResponse
    {
        $server = ['REQUEST_METHOD' => $method, 'HTTPS' => 'on', 'HTTP_HOST' => 'kb.example', 'SCRIPT_NAME' => '/index.php', 'REMOTE_ADDR' => '203.0.113.7'];
        if ($ajax ?? $method === 'POST') {
            $server['HTTP_X_REQUESTED_WITH'] = 'XMLHttpRequest';
        }
        // The cookie the last unlock set, if any (the vault session).
        $last = $this->jar->last();
        $cookies = $last === null || $last['value'] === '' ? [] : [$last['name'] => $last['value']];
        $this->container['request'] = new Request($this->container, $server, $get, $post, [], $cookies);
        $response = new VaultTestResponse($this->container);
        $this->container['response'] = $response;
        $controller = $action === 'deleteConfirm'
            ? new OrphanController($this->container)
            : new VaultSettingsController($this->container);
        $controller->$action();
        return $response;
    }

    private function save(array $values, ?bool $ajax = null): VaultTestResponse
    {
        return $this->call('save', 'POST', $values + ['csrf_token' => $this->token()], $ajax);
    }

    private function settings(): VaultSettings
    {
        return new VaultSettings($this->container);
    }

    private function assertHardened(VaultTestResponse $r, string $what): void
    {
        $this->assertTrue($r->sent, "$what: sent");
        $this->assertSame('DENY', $r->headers['X-Frame-Options'] ?? null, "$what: X-Frame-Options");
        $this->assertStringContainsString("frame-ancestors 'none';", $r->headers['Content-Security-Policy'] ?? '', "$what: frame-ancestors");
        $this->assertSame('no-store', $r->headers['Cache-Control'] ?? null, "$what: no-store");
    }

    private function dom(string $html): \DOMXPath
    {
        $doc = new \DOMDocument();
        @$doc->loadHTML('<?xml encoding="utf-8"?>'.$html);
        return new \DOMXPath($doc);
    }

    // Spec: the settings are an admin page. A user, and an app manager, get the generic forbidden answer through the
    // hardened handler on the page and on save (fetch and native form alike), and nothing is written or audited.
    // Kills: no admin check; an admin check on the page only; a check that admits app managers.
    public function testNonAdminForbidden(): void
    {
        $manager = (int) $this->container['userModel']->create(['username' => 'manager', 'password' => 'manager password 1', 'role' => Role::APP_MANAGER]);
        foreach (['user' => $this->bob, 'app manager' => $manager] as $who => $id) {
            $this->loginAs($id);
            $page = $this->call('index');
            $this->assertHardened($page, "$who page");
            $this->assertSame(403, $page->status, "$who page");
            $this->assertStringNotContainsString('vault_idle_timeout', $page->body);
            $this->assertStringContainsString('Something went wrong', $page->body, 'the generic page');

            $r = $this->save(['vault_idle_timeout' => '30', 'vault_recovery_policy' => 'code']);
            $this->assertHardened($r, "$who save");
            $this->assertSame([403, ['ok' => false, 'reason' => 'forbidden']], [$r->status, $r->json_()], $who);
            $native = $this->save(['vault_idle_timeout' => '30'], false);
            $this->assertStringEndsWith('vault_error=forbidden', $native->headers['Location'] ?? '', "$who native");
        }
        $this->assertSame(15, $this->settings()->get('vault_idle_timeout'));
        $this->assertSame('none', $this->settings()->get('vault_recovery_policy'));
        $this->assertSame([], $this->auditRows('policy_change'));
    }

    // Spec: "Every change writes a policy_change row", with only the allowlisted columns (actor_user_id). One row per
    // changed setting; a save that changes nothing writes none; an invalid value refuses the whole form (nothing
    // written). Lowering the policy from this page goes through setPolicy, so the wraps go too (T9).
    // Kills: no audit; one row per form instead of per change; auditing unchanged keys; a partial write before the
    // invalid value; writing the policy with a plain config save (wraps left behind); a CSRF check dropped.
    public function testEveryChangeAuditsPolicyChange(): void
    {
        $this->principals()->enrolHuman($this->alice, $this->alicePassphrase);
        $this->recovery()->setPolicy('code', self::ADMIN);
        $this->recovery()->createCode($this->alice, $this->skFor($this->alice, $this->alicePassphrase));
        $this->pdo()->exec('DELETE FROM vault_audit');

        $changes = [
            'vault_hw_required' => '1',
            'vault_idle_timeout' => '30',
            'vault_share_max_expiry' => '86400',
            'vault_reveal_limit' => '40',
            'vault_agent_cap_max' => '120',
            'vault_audit_retention_days' => '90',
            'vault_trusted_proxy_cidrs' => "127.0.0.1/32\n172.16.0.0/12",
        ];
        $n = 0;
        foreach ($changes as $key => $value) {
            $r = $this->save([$key => $value]);
            $this->assertSame(['ok' => true], $r->json_(), $key);
            $this->assertCount(++$n, $this->auditRows('policy_change'), "$key: one row");
        }
        $this->assertSame(30, $this->settings()->get('vault_idle_timeout'));
        $this->assertSame('127.0.0.1/32,172.16.0.0/12', $this->settings()->get('vault_trusted_proxy_cidrs'));

        // The same values again, as the full form posts them: nothing changed, nothing audited.
        $form = $changes + ['vault_recovery_policy' => 'code'];
        $this->assertSame(['ok' => true], $this->save($form)->json_());
        $this->assertCount($n, $this->auditRows('policy_change'));

        // An invalid value refuses the whole form: the valid change beside it is not written either.
        $r = $this->save(['vault_reveal_limit' => '50', 'vault_idle_timeout' => '4']);
        $this->assertSame([400, ['ok' => false, 'reason' => 'payload_invalid']], [$r->status, $r->json_()]);
        $this->assertSame(40, $this->settings()->get('vault_reveal_limit'));
        $this->assertCount($n, $this->auditRows('policy_change'));
        $this->assertSame(403, $this->call('save', 'POST', ['vault_reveal_limit' => '50'])->status, 'no CSRF token');
        $this->assertSame(40, $this->settings()->get('vault_reveal_limit'));

        // The policy, lowered from this page: setPolicy deletes the recovery wrap and queues the rotation.
        $this->assertSame(1, $this->countRows("SELECT COUNT(*) FROM vault_wraps WHERE method = 'recovery'"));
        $r = $this->save(['vault_recovery_policy' => 'none'], false);
        $this->assertStringEndsWith('vault_notice=saved', $r->headers['Location'] ?? '', 'native save: back to the page');
        $this->assertSame(0, $this->countRows("SELECT COUNT(*) FROM vault_wraps WHERE method = 'recovery'"));
        $this->assertSame('1', (string) $this->row('SELECT rotate_requested FROM vault_principals WHERE user_id = ?', [$this->alice])['rotate_requested']);
        $rows = $this->auditRows('policy_change');
        $this->assertCount($n + 1, $rows);
        foreach ($rows as $row) {
            foreach ($row as $col => $value) {
                if (in_array($col, ['id', 'created_at', 'action', 'actor_kind', 'via'], true)) {
                    continue;
                }
                $this->assertSame($col === 'actor_user_id' ? (string) self::ADMIN : null, $value === null ? null : (string) $value, "policy_change.$col");
            }
            $this->assertSame(['human', 'ui'], [$row['actor_kind'], $row['via']]);
        }
        $this->assertSame(['actor_user_id'], AuditModel::ALLOW['policy_change']);
    }

    // Spec, Unlocked sessions: "the admin page shows the effective value": min(setting, session lifetime), where the
    // lifetime is SESSION_DURATION, or gc_maxlifetime when that is 0. Kills: showing the setting alone, and a cap
    // from the wrong source.
    public function testEffectiveIdleCapShown(): void
    {
        $this->save(['vault_idle_timeout' => '60']);
        $real = VaultSession::sessionLifetime((int) SESSION_DURATION, (int) ini_get('session.gc_maxlifetime'));
        $x = $this->dom($this->call('index')->body);
        $this->assertSame((string) intdiv(min(3600, $real), 60), trim((string) $x->query('//*[@data-vault-effective-idle]')->item(0)?->textContent), "this install's lifetime");

        $this->lifetime = $lifetime = 600; // a 10-minute Kanboard session
        $expected = intdiv(min(3600, $lifetime), 60);
        $x = $this->dom($this->call('index')->body);
        $this->assertSame('60', $x->query('//input[@name="vault_idle_timeout"]/@value')->item(0)?->nodeValue);
        $this->assertSame('5', $x->query('//input[@name="vault_idle_timeout"]/@min')->item(0)?->nodeValue);
        $this->assertSame('60', $x->query('//input[@name="vault_idle_timeout"]/@max')->item(0)?->nodeValue);
        $this->assertSame((string) $expected, trim((string) $x->query('//*[@data-vault-effective-idle]')->item(0)?->textContent));
        $this->assertSame(10, $expected, 'the session lifetime caps it');
        $this->assertSame(600, $this->container['vaultSession']->idleTimeout(), 'and the vault session uses the same cap');

        $this->save(['vault_idle_timeout' => '5']);
        $x = $this->dom($this->call('index')->body);
        $this->assertSame((string) intdiv(min(300, $lifetime), 60), trim((string) $x->query('//*[@data-vault-effective-idle]')->item(0)?->textContent));
    }

    // Spec, Hardware keys: "The admin page shows the bound rp_id" read-only; it comes from Kanboard's Application URL.
    // The page shows it as text, with no field for it, and a save carrying rp_id, origin or application_url changes
    // nothing. Kills: an editable rp_id field; a save that writes posted keys it doesn't own.
    public function testRpIdReadOnly(): void
    {
        $this->container['configModel']->save(['application_url' => 'https://kb.example:8443/kanboard/']);
        $this->container['memoryCache']->flush();
        $body = $this->call('index')->body;
        $x = $this->dom($body);
        $this->assertSame('kb.example', trim((string) $x->query('//*[@data-vault-rp-id]')->item(0)?->textContent));
        $this->assertSame('https://kb.example:8443', trim((string) $x->query('//*[@data-vault-origin]')->item(0)?->textContent));
        foreach (['rp_id', 'vault_rp_id', 'origin', 'application_url'] as $name) {
            $this->assertSame(0, $x->query('//*[@name="'.$name.'"]')->length, "no field named $name");
        }

        $r = $this->save(['rp_id' => 'evil.example', 'vault_rp_id' => 'evil.example', 'origin' => 'https://evil.example', 'application_url' => 'https://evil.example/']);
        $this->assertSame(['ok' => true], $r->json_());
        $this->container['memoryCache']->flush();
        $this->assertSame('https://kb.example:8443/kanboard/', $this->container['configModel']->get('application_url'));
        $this->assertSame(0, $this->countRows("SELECT COUNT(*) FROM settings WHERE \"option\" IN ('rp_id', 'vault_rp_id', 'origin')"));
        $this->assertSame([], $this->auditRows('policy_change'));

        // Not https: hardware keys can't be enrolled, and the page says so instead of showing an rp_id.
        $this->container['configModel']->save(['application_url' => 'http://kb.example/']);
        $this->container['memoryCache']->flush();
        $x = $this->dom($this->call('index')->body);
        $this->assertSame(0, $x->query('//*[@data-vault-rp-id]')->length);
        $this->assertSame(1, $x->query('//*[@data-vault-rp-unset]')->length);
    }

    // R8/R31/R37: integrity faults reach the admin as a count plus object type and id, nothing else. The page also
    // lists every deployment check and flags an IPv4-mapped trusted CIDR (T4 minor). Kills: faults not surfaced;
    // a fault listed once per row instead of per object; a check missing from the page.
    public function testPageListsIntegrityFaultsAndChecks(): void
    {
        $audit = new AuditModel($this->container, 'system', 'ui', fn () => $this->now);
        foreach ([['entry', 5], ['entry', 5], ['group', 2]] as [$type, $id]) {
            $audit->record('integrity_error', ['actor_user_id' => $this->alice, 'object_type' => $type, 'object_id' => $id]);
        }
        $this->container['db']->table('settings')->insert(['option' => 'vault_trusted_proxy_cidrs', 'value' => '::ffff:10.0.0.0/104']);
        $body = $this->call('index')->body;
        $x = $this->dom($body);
        $this->assertSame('2', trim((string) $x->query('//*[@data-vault-integrity-count]')->item(0)?->textContent));
        $items = [];
        foreach ($x->query('//*[@data-vault-integrity-object]') as $li) {
            $items[] = trim(preg_replace('/\s+/', ' ', $li->textContent));
        }
        sort($items);
        $this->assertSame(['entry #5', 'group #2'], $items);
        foreach (['https', 'plugin_installer', 'plugin_dir_writable', 'proxy_headers', 'sodium', 'lock_dir'] as $key) {
            $this->assertSame(1, $x->query('//*[@data-vault-check="'.$key.'"]')->length, "check $key listed");
        }
        $this->assertSame(1, $x->query('//*[@data-vault-mapped-cidr]')->length, 'the mapped CIDR is flagged');
        $this->assertStringContainsString('Vault/Assets/css/vault.css', $body);
        $this->assertStringNotContainsString('<script', preg_replace('~<script[^>]*src="[^"]*"[^>]*></script>~', '', $body), 'no inline script');
    }

    public function testNativeSaveShowsInlineCidrErrorsWithoutEchoingInput(): void
    {
        $invalid = '/srv/fixture-secret-path';
        $r = $this->save(['vault_trusted_proxy_cidrs' => $invalid, 'vault_idle_timeout' => '30'], false);
        $this->assertSame(303, $r->status);
        $location = $r->headers['Location'];
        $this->assertStringNotContainsString($invalid, $location);
        parse_str(parse_url($location, PHP_URL_QUERY), $query);
        $page = $this->call('index', 'GET', [], false, $query);
        $this->assertStringNotContainsString($invalid, $page->body);
        $x = $this->dom($page->body);
        $input = $x->query('//textarea[@name="vault_trusted_proxy_cidrs" and @aria-invalid="true"]')->item(0);
        $this->assertNotNull($input);
        $error = $x->query('//*[@id="vault-s-proxies-error"][@data-part="error" and not(@hidden)]')->item(0);
        $this->assertNotNull($error);
        $this->assertStringContainsString('CIDR', $error->textContent);
        $this->assertStringContainsString($error->getAttribute('id'), $input->getAttribute('aria-describedby'));
        $this->assertSame('1 field needs fixing', trim($x->query('//*[@data-slot="save-bar"]//*[@data-part="state"]')->item(0)?->textContent));
        $this->assertSame('', $this->settings()->get('vault_trusted_proxy_cidrs'));
        $this->assertSame(15, $this->settings()->get('vault_idle_timeout'));
    }

    private function server_(array $post, bool $csrf = true, ?bool $ajax = null): VaultTestResponse
    {
        return $this->call('server', 'POST', $post + ($csrf ? ['csrf_token' => $this->token()] : []), $ajax);
    }

    // Spec amendment, Server sharing on and off; R2 (step-up). On: admin, CSRF, an unlocked vault and the admin's vault
    // passphrase re-entered, checked by the throttled passphrase check (a wrong one is a failed guess and changes
    // nothing). Off: admin and CSRF only, with the "off deletes every Server share" confirm.
    // Kills: no admin check; no CSRF check; on without unlock or without the passphrase; a wrong passphrase not counted;
    // off without the confirm; off demanding an unlocked vault.
    public function testServerToggle(): void
    {
        unset($this->container['vaultRotation']);
        $this->container['vaultRotation'] = fn () => $this->rotation();
        $this->principals()->enrolHuman(self::ADMIN, Fixtures::PASSPHRASE);
        $this->principals()->enrolHuman($this->bob, Fixtures::BOB_PASSPHRASE);
        $on = fn (): bool => $this->server()->isOn();

        $this->unlockAs($this->bob, Fixtures::BOB_PASSPHRASE, 'sid-bob');
        $r = $this->server_(['enabled' => '1', 'passphrase' => Fixtures::BOB_PASSPHRASE]);
        $this->assertHardened($r, 'non-admin');
        $this->assertSame([403, ['ok' => false, 'reason' => 'forbidden']], [$r->status, $r->json_()], 'non-admin');
        $this->assertFalse($on());

        $this->jar->sets = [];
        $this->loginAs(self::ADMIN);
        $r = $this->server_(['enabled' => '1', 'passphrase' => Fixtures::PASSPHRASE]);
        $this->assertSame([401, ['ok' => false, 'reason' => 'locked']], [$r->status, $r->json_()], 'admin, vault locked');
        $this->assertFalse($on());

        $this->unlockAs(self::ADMIN, Fixtures::PASSPHRASE, 'sid-admin');
        $this->assertSame(403, $this->server_(['enabled' => '1', 'passphrase' => Fixtures::PASSPHRASE], false)->status, 'no CSRF token');
        $this->assertSame(403, $this->call('server', 'GET', [], false, ['enabled' => '1', 'passphrase' => Fixtures::PASSPHRASE, 'csrf_token' => $this->token()])->status, 'GET');
        $this->assertFalse($on());

        $streak = fn (): int => FailedGuess::streak(new VaultDb($this->container), self::ADMIN);
        foreach (['no passphrase' => [], 'wrong passphrase' => ['passphrase' => Fixtures::WRONG_PASSPHRASE]] as $what => $body) {
            $s0 = $streak();
            $failed = count($this->auditRows('unlock_failed'));
            $r = $this->server_(['enabled' => '1'] + $body);
            $this->assertSame([401, ['ok' => false, 'reason' => 'unlock_failed']], [$r->status, $r->json_()], $what);
            $this->assertSame($s0 + 1, $streak(), "$what: a failed guess on the streak");
            $this->assertCount($failed + 1, $this->auditRows('unlock_failed'), "$what: audited");
            $this->assertFalse($on(), $what);
            $this->assertFileDoesNotExist($this->keyPath, "$what: nothing created");
        }
        $this->assertSame([], $this->auditRows('policy_change'));

        $r = $this->server_(['enabled' => '1', 'passphrase' => Fixtures::PASSPHRASE]);
        $this->assertHardened($r, 'on');
        $this->assertSame(['ok' => true], $r->json_());
        $this->assertTrue($on());
        $this->assertSame(0, $streak(), 'the right passphrase resets the streak');
        $this->assertCount(1, $this->auditRows('policy_change'));
        foreach ([$r->body, implode('', $r->headers)] as $out) {
            $this->assertStringNotContainsString(Fixtures::PASSPHRASE, $out);
        }

        $group = $this->store()->createGroup($this->bob, null, ['name' => Fixtures::GROUP_NAME]);
        $entry = $this->store()->createEntry($this->bob, $group, Fixtures::entry(Fixtures::ENTRY_TITLE));
        $this->grants()->grantServer($this->bob, $entry, ['CveHunter'], ['password'], null, null, $this->skFor($this->bob, Fixtures::BOB_PASSPHRASE));
        $grants = fn (): int => $this->countRows('SELECT COUNT(*) FROM vault_grants WHERE grantee_id = ?', [ServerPrincipal::ID]);

        // Off requires the literal phrase, admin and CSRF. It works with the vault locked.
        $this->jar->sets = [];
        foreach ([[], ['confirm' => '1'], ['confirmation' => 'wrong', 'confirm' => '1'], ['confirmation' => ['turn off']]] as $invalid) {
            $r = $this->server_(['enabled' => '0'] + $invalid);
            $this->assertSame([400, ['ok' => false, 'reason' => 'payload_invalid']], [$r->status, $r->json_()]);
            $this->assertTrue($on());
            $this->assertSame(1, $grants());
            $this->assertFileExists($this->keyPath);
        }
        $off = ['enabled' => '0', 'confirmation' => 'turn off'];
        $this->assertSame(403, $this->server_($off, false)->status, 'off without CSRF');
        $this->loginAs($this->bob);
        $this->assertSame(403, $this->server_($off)->status, 'off as a non-admin');
        $this->assertSame(403, $this->call('serverOffConfirm')->status, 'confirmation as a non-admin');
        $this->assertTrue($on());
        $this->assertSame(1, $grants());
        $this->loginAs(self::ADMIN);
        $x = $this->dom($this->call('index')->body);
        $this->assertSame('on', $x->query('//*[@data-vault-server-state]')->item(0)?->getAttribute('data-vault-server-state'));
        $this->assertSame($this->keyPath, $x->query('//code[@data-vault-server-key-path]')->item(0)?->textContent);
        $confirm = $this->call('serverOffConfirm');
        $this->assertHardened($confirm, 'off confirmation');
        $x = $this->dom($confirm->body);
        $form = $x->query('//form[@method="post" and contains(@action,"action=server")]')->item(0);
        $this->assertNotNull($form);
        $this->assertSame(1, $x->query('.//input[@name="confirmation"][@required]', $form)->length);
        $this->assertSame(1, $x->query('.//input[@name="enabled"][@value="0"]', $form)->length);
        $this->assertStringContainsString('turn off', $form->textContent);
        $this->assertTrue($this->container['token']->validateReusableCSRFToken($x->query('.//input[@name="csrf_token"]/@value', $form)->item(0)?->nodeValue));
        $r = $this->server_(['enabled' => '0', 'settings_modal' => '1', 'confirmation' => 'wrong']);
        $this->assertSame(400, $r->status);
        $this->assertArrayHasKey('message', $r->json_(), 'Kanboard can display a failed modal POST');
        $this->assertSame(1, $grants());
        $r = $this->server_($off + ['settings_modal' => '1']);
        $this->assertStringEndsWith('vault_notice=saved', $r->headers['X-Ajax-Redirect'] ?? '', 'modal off: back to the page');
        $this->assertFalse($on());
        $this->assertSame(0, $grants());
        $this->assertCount(2, $this->auditRows('policy_change'));

        // Off, the page offers the on form with the passphrase field.
        $x = $this->dom($this->call('index')->body);
        $this->assertSame('off', $x->query('//*[@data-vault-server-state]')->item(0)?->getAttribute('data-vault-server-state'));
        $form = $x->query('//form[@data-vault-form="server"]')->item(0);
        $this->assertSame(1, $x->query('.//input[@name="enabled"][@value="1"]', $form)->length);
        $in = $x->query('.//input[@name="passphrase"]', $form)->item(0);
        $this->assertSame(['password', 'off'], [$in?->getAttribute('type'), $in?->getAttribute('autocomplete')]);
        $this->assertTrue($this->container['token']->validateReusableCSRFToken($x->query('.//input[@name="csrf_token"]/@value', $form)->item(0)?->nodeValue));
    }

    // Task 7: the admin maximum of a Server grant's rate and burst. Each validates its range, saves from the form
    // (one policy_change per change) and the page shows it with its bounds. Kills: a missing FIELDS entry; a wrong
    // range; no input on the page.
    public function testServerRateMaximums(): void
    {
        $this->assertSame([60, 10], [$this->settings()->get('vault_server_rate_max'), $this->settings()->get('vault_server_burst_max')]);
        foreach (['vault_server_rate_max' => [1, 10000], 'vault_server_burst_max' => [1, 1000]] as $key => [$min, $max]) {
            foreach ([$min - 1, $max + 1, 'x', '1.5'] as $bad) {
                $r = $this->save([$key => (string) $bad]);
                $this->assertSame([400, ['ok' => false, 'reason' => 'payload_invalid']], [$r->status, $r->json_()], "$key = $bad");
            }
            $x = $this->dom($this->call('index')->body);
            $this->assertSame([(string) $min, (string) $max], [$x->query('//input[@name="'.$key.'"]/@min')->item(0)?->nodeValue, $x->query('//input[@name="'.$key.'"]/@max')->item(0)?->nodeValue], $key);
        }
        $this->assertSame([], $this->auditRows('policy_change'));
        $this->assertSame(['ok' => true], $this->save(['vault_server_rate_max' => '10000', 'vault_server_burst_max' => '1'])->json_());
        $this->assertSame([10000, 1], [$this->settings()->get('vault_server_rate_max'), $this->settings()->get('vault_server_burst_max')]);
        $this->assertCount(2, $this->auditRows('policy_change'));
        $x = $this->dom($this->call('index')->body);
        $this->assertSame('10000', $x->query('//input[@name="vault_server_rate_max"]/@value')->item(0)?->nodeValue);
        $this->assertSame('1', $x->query('//input[@name="vault_server_burst_max"]/@value')->item(0)?->nodeValue);
    }

    // Spec amendment, requirement 14 (orphans) and the at-risk warning: Settings → Vault lists the quarantined orphans
    // and the entries at risk by entry id only (no title, no group name of another user), with a claim form whose group
    // <select> is filled only while the admin's vault is unlocked (their own groups, decrypted) and a step-up destroy form.
    // Kills: the lists missing; a title or group name of the owner in the page; the select filled while locked; the
    // destroy passphrase input without the password-manager opt-outs.
    public function testPageListsOrphansAndEntriesAtRisk(): void
    {
        $this->principals()->enrolHuman($this->alice, $this->alicePassphrase);
        $this->principals()->enrolHuman($this->bob, Fixtures::BOB_PASSPHRASE);
        $this->principals()->enrolHuman(self::ADMIN, Fixtures::PASSPHRASE);
        $this->enableServer();
        $share = function (int $owner, string $sk): int {
            $g = $this->store()->createGroup($owner, null, ['name' => Fixtures::GROUP_NAME]);
            $e = $this->store()->createEntry($owner, $g, Fixtures::entry(Fixtures::ENTRY_TITLE));
            $this->grants()->grantServer($owner, $e, ['CveHunter'], ['password'], null, null, $sk);
            return $e;
        };
        $orphan = $share($this->alice, $this->skFor($this->alice, $this->alicePassphrase));
        $this->grants()->grant($this->alice, 'entry', $orphan, self::ADMIN, 'read', null, $this->skFor($this->alice, $this->alicePassphrase));
        $atRisk = $share($this->bob, $this->skFor($this->bob, Fixtures::BOB_PASSPHRASE));
        $this->assertTrue($this->container['userModel']->remove($this->alice));
        (new \Kanboard\Plugin\Vault\Model\Purger($this->container))->run($this->now, true);
        $adminGroup = $this->store()->createGroup(self::ADMIN, null, ['name' => 'AdminOwnClaimTarget']);

        $ids = fn (\DOMXPath $x, string $attr): array => array_map(static fn ($n): int => (int) $n->getAttribute($attr), iterator_to_array($x->query('//*[@'.$attr.']')));

        // Locked: the lists, no group select.
        $body = $this->call('index')->body;
        $x = $this->dom($body);
        $this->assertSame([$orphan], $ids($x, 'data-vault-orphan'));
        $this->assertSame([$atRisk], $ids($x, 'data-vault-at-risk'));
        $this->assertSame(0, $x->query('//select[@name="group_id"]')->length, 'no select while locked');
        $this->assertStringContainsString('Unlock your vault to claim', $body);
        $this->assertSame(0, $x->query('//*[@data-vault-check="entries_at_risk"][contains(@class, "vault-check-ok")]')->length, 'the at-risk check warns');
        foreach (['server_sharing', 'key_provider', 'entries_at_risk'] as $key) {
            $this->assertSame(1, $x->query('//*[@data-vault-check="'.$key.'"]')->length, "check $key listed");
        }
        foreach ([Fixtures::ENTRY_TITLE, Fixtures::GROUP_NAME, Fixtures::ENTRY_PASSWORD, 'AdminOwnClaimTarget'] as $secret) {
            $this->assertStringNotContainsString($secret, $body);
        }

        // The admin opens a confirmation for this entry before posting its number and passphrase.
        $this->assertSame(1, $x->query('//a[contains(@href, "action=deleteConfirm") and contains(@href, "entry_id='.$orphan.'")]')->length);
        $this->assertSame(404, $this->call('deleteConfirm', 'GET', [], false, ['entry_id' => (string) $atRisk])->status);
        $confirm = $this->call('deleteConfirm', 'GET', [], false, ['entry_id' => (string) $orphan]);
        $this->assertHardened($confirm, 'orphan confirmation');
        $xConfirm = $this->dom($confirm->body);
        $destroy = $xConfirm->query('//form[@data-vault-form="orphan-destroy"]')->item(0);
        $this->assertSame('post', $destroy?->getAttribute('method'));
        $this->assertStringContainsString('action=destroy', $destroy->getAttribute('action'));
        $this->assertStringContainsString('controller=OrphanController', $destroy->getAttribute('action'));
        $this->assertSame((string) $orphan, $xConfirm->query('.//input[@name="entry_id"]/@value', $destroy)->item(0)?->nodeValue);
        $this->assertSame(1, $xConfirm->query('.//input[@name="confirmation"][@required]', $destroy)->length);
        $this->assertTrue($this->container['token']->validateReusableCSRFToken($xConfirm->query('.//input[@name="csrf_token"]/@value', $destroy)->item(0)?->nodeValue));
        $in = $xConfirm->query('.//input[@name="passphrase"]', $destroy)->item(0);
        $this->assertSame(['password', 'off', 'true'], [$in?->getAttribute('type'), $in?->getAttribute('autocomplete'), $in?->getAttribute('data-lpignore')]);
        $this->assertTrue($in->hasAttribute('data-1p-ignore') && $in->hasAttribute('data-bwignore'), 'A9');

        // Unlocked: the claim form offers the admin's own groups by their decrypted names.
        $this->unlockAs(self::ADMIN, Fixtures::PASSPHRASE, 'sid-admin');
        $body = $this->call('index')->body;
        $x = $this->dom($body);
        $claim = $x->query('//form[@data-vault-form="orphan-claim"]')->item(0);
        $this->assertStringContainsString('action=claim', $claim?->getAttribute('action'));
        $this->assertSame((string) $orphan, $x->query('.//input[@name="entry_id"]/@value', $claim)->item(0)?->nodeValue);
        $options = [];
        foreach ($x->query('.//select[@name="group_id"]/option', $claim) as $o) {
            $options[(int) $o->getAttribute('value')] = trim($o->textContent);
        }
        $this->assertSame([$adminGroup => 'AdminOwnClaimTarget'], $options);
        $this->assertStringNotContainsString('Unlock your vault to claim', $body);
        foreach ([Fixtures::ENTRY_TITLE, Fixtures::GROUP_NAME] as $secret) {
            $this->assertStringNotContainsString($secret, $body);
        }

        // A native claim or destroy comes back here with its notice.
        $x = $this->dom($this->call('index', 'GET', [], null, ['vault_notice' => 'orphan_claimed'])->body);
        $this->assertSame(1, $x->query('//*[@data-vault-orphan-notice]')->length);
    }

    // Alice's entry, shared with Server and read-shared with the admin; alice deleted and purged (a tombstone). The
    // admin owns the group AdminOwnClaimTarget.
    /** @return array{0:int, 1:int} [orphan entry, admin group] */
    private function orphanFixture(): array
    {
        $this->principals()->enrolHuman($this->alice, $this->alicePassphrase);
        $this->principals()->enrolHuman(self::ADMIN, Fixtures::PASSPHRASE);
        $this->enableServer();
        $aliceSk = $this->skFor($this->alice, $this->alicePassphrase);
        $g = $this->store()->createGroup($this->alice, null, ['name' => Fixtures::GROUP_NAME]);
        $e = $this->store()->createEntry($this->alice, $g, Fixtures::entry(Fixtures::ENTRY_TITLE));
        $this->grants()->grantServer($this->alice, $e, ['CveHunter'], ['password'], null, null, $aliceSk);
        $this->grants()->grant($this->alice, 'entry', $e, self::ADMIN, 'read', null, $aliceSk);
        $this->assertTrue($this->container['userModel']->remove($this->alice));
        (new \Kanboard\Plugin\Vault\Model\Purger($this->container))->run($this->now, true);
        return [$e, $this->store()->createGroup(self::ADMIN, null, ['name' => 'AdminOwnClaimTarget'])];
    }

    // Important 4: a user who now holds a tombstoned id (SQLite reuses the newest deleted id) is named on the page,
    // since they can't enrol until the orphans are resolved. Kills: no flag.
    public function testPageFlagsAUserIdHeldByATombstone(): void
    {
        $this->orphanFixture();
        $x = $this->dom($this->call('index')->body);
        $this->assertSame(0, $x->query('//*[@data-vault-blocked-id]')->length, 'nobody holds the id yet');
        $this->container['userModel']->create(['id' => $this->alice, 'username' => 'reuses-alices-id', 'password' => 'reuser login password 1']);
        $x = $this->dom($this->call('index')->body);
        $this->assertSame([(string) $this->alice], array_map(static fn ($n): string => $n->getAttribute('data-vault-blocked-id'), iterator_to_array($x->query('//*[@data-vault-blocked-id]'))));
    }

    // Important 2: an admin who must still enrol hardware keys is locked on every other page, so Settings → Vault
    // doesn't decrypt their vault either (requireUnlocked's predicate). Kills: the tree decrypted from the bare session key.
    public function testAnAdminWhoMustEnrolHardwareKeysIsTreatedAsLocked(): void
    {
        $this->orphanFixture();
        $this->unlockAs(self::ADMIN, Fixtures::PASSPHRASE, 'sid-admin');
        $this->assertSame(1, $this->dom($this->call('index')->body)->query('//select[@name="group_id"]')->length, 'unlocked: the select');
        $this->settings()->set('vault_hw_required', '1', self::ADMIN);
        $body = $this->call('index')->body;
        $this->assertSame(0, $this->dom($body)->query('//select[@name="group_id"]')->length);
        $this->assertStringContainsString('Unlock your vault to claim', $body);
        $this->assertStringNotContainsString('AdminOwnClaimTarget', $body);
    }

    // Important 2: the admin's tree is decrypted only when there is an orphan to claim. Kills: tree() on every load.
    public function testTheTreeIsDecryptedOnlyWhenThereAreOrphans(): void
    {
        $calls = 0;
        unset($this->container['vaultStore']);
        $this->container['vaultStore'] = function ($c) use (&$calls) {
            return new class($c, $calls) extends \Kanboard\Plugin\Vault\Model\ObjectStore {
            public function __construct($c, private int &$calls)
            {
                parent::__construct($c);
            }

            public function tree(int $actorId, #[\SensitiveParameter] string $sk): array
            {
                $this->calls++;
                return parent::tree($actorId, $sk);
            }
        };
        };
        $this->principals()->enrolHuman(self::ADMIN, Fixtures::PASSPHRASE);
        $this->unlockAs(self::ADMIN, Fixtures::PASSPHRASE, 'sid-admin');
        $this->call('index');
        $this->assertSame(0, $calls, 'no orphans, no decrypt');
        $this->call('index');
        $this->assertSame(0, $calls);
    }

    // Minor 2: Claim is offered only to an admin who holds a grant on the orphan; another admin sees why not, and the
    // delete form. Kills: the claim form for every admin.
    public function testClaimIsOfferedOnlyToAGrantHolder(): void
    {
        [$e] = $this->orphanFixture();
        $this->unlockAs(self::ADMIN, Fixtures::PASSPHRASE, 'sid-admin');
        $this->pdo()->prepare("DELETE FROM vault_grants WHERE subject_type = 'entry' AND subject_id = ? AND grantee_id = ?")->execute([$e, self::ADMIN]);
        $body = $this->call('index')->body;
        $x = $this->dom($body);
        $this->assertSame(0, $x->query('//form[@data-vault-form="orphan-claim"]')->length);
        $this->assertSame(1, $x->query('//*[@data-vault-no-claim="'.$e.'"]')->length);
        $this->assertSame(1, $x->query('//a[contains(@href, "action=deleteConfirm")]')->length);
    }
}

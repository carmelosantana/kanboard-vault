<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/AgentFixture.php';
require_once __DIR__.'/Support/DeviceFixture.php';
require_once __DIR__.'/Support/VaultTestResponse.php';

use Kanboard\Core\Http\Request;
use Kanboard\Core\Security\Role;
use Kanboard\Plugin\Vault\Controller\VaultController;
use Kanboard\Plugin\Vault\Controller\VaultDeviceApiController;
use Kanboard\Plugin\Vault\Controller\VaultDeviceController;
use Kanboard\Plugin\Vault\Model\Housekeeping;
use Kanboard\Plugin\Vault\Plugin;
use Kanboard\Plugin\Vault\Test\Support\Fixtures;
use KanboardTests\units\Base;

// php://input can't be set from a test.
class VaultDeviceTestRequest extends Request
{
    public string $body = '';

    public function getBody()
    {
        return $this->body;
    }
}

// Paired devices over HTTP: the owner's page and the API a device calls.
class VaultDeviceControllerTest extends Base
{
    use AgentFixture;
    use DeviceFixture;

    private int $work;

    protected function setUp(): void
    {
        parent::setUp();
        $this->container['logger'] = $this->createMock(\Psr\Log\LoggerInterface::class);
        $this->container['api'] = new \JsonRPC\Server('{}', []);
        (new Plugin($this->container))->initialize();
        $this->setUpAgents();
        foreach (['vaultUnlock' => fn () => $this->unlockService(), 'vaultRotation' => fn () => $this->rotation(), 'vaultDevices' => fn () => $this->devices(),
            'vaultHousekeeping' => fn () => new Housekeeping($this->container, $this->clock(), $this->rotation())] as $name => $make) {
            unset($this->container[$name]);
            $this->container[$name] = $make;
        }
        $this->settings()->set('vault_devices_enabled', 1, self::ADMIN);
        $this->container['configModel']->save(['application_url' => 'http://kb.example/board/']);
        $this->container['memoryCache']->flush();
        $this->work = $this->store()->createGroup($this->alice, null, ['name' => 'Work <b>']);
        $this->loginAs($this->alice);
    }

    protected function tearDown(): void
    {
        session_flush();
        $this->tearDownVault();
        parent::tearDown();
    }

    // The page

    private function page(string $action, string $method = 'POST', array $post = [], bool $ajax = true, array $server = []): VaultTestResponse
    {
        $last = $this->jar->last();
        $cookies = $last === null || $last['value'] === '' ? [] : [$last['name'] => $last['value']];
        if ($ajax && $method === 'POST') {
            $server += ['HTTP_X_REQUESTED_WITH' => 'XMLHttpRequest'];
        }
        if ($method === 'POST') {
            $post += ['csrf_token' => $this->container['token']->getReusableCSRFToken()];
        }
        $this->container['request'] = new Request($this->container, $server + [
            'REQUEST_METHOD' => $method, 'HTTPS' => 'on', 'HTTP_HOST' => 'kb.example', 'SCRIPT_NAME' => '/index.php', 'REMOTE_ADDR' => self::IP,
        ], [], $post, [], $cookies);
        $response = new VaultTestResponse($this->container);
        $this->container['response'] = $response;
        $controller = $action === 'unlock' ? VaultController::class : VaultDeviceController::class;
        (new $controller($this->container))->$action();
        return $response;
    }

    private function unlockAlice(): void
    {
        $this->assertSame(['ok' => true], $this->page('unlock', 'POST', ['passphrase' => Fixtures::PASSPHRASE])->json_());
    }

    private function dom(string $html): \DOMXPath
    {
        $doc = new \DOMDocument();
        @$doc->loadHTML('<?xml encoding="utf-8"?>'.$html);
        return new \DOMXPath($doc);
    }

    public function testPairingFromTheBrowserToTheFirstRead(): void
    {
        $this->assertSame('locked', $this->page('start')->json_()['reason']);
        $this->unlockAlice();
        $this->assertSame('https_required', $this->page('start', server: ['HTTPS' => 'off'])->json_()['reason']);
        $started = $this->page('start')->json_();
        $this->assertSame(['ok', 'link', 'expires_at'], array_keys($started));
        parse_str((string) parse_url($started['link'], PHP_URL_QUERY), $q);
        $this->assertSame('https://kb.example/board/', $q['u']);

        $d = $this->claim($q['c']);
        $x = $this->dom($this->page('index', 'GET')->body);
        $this->assertSame($d['fingerprint'], $x->query('//*[@data-vault-fingerprint]')->item(0)?->textContent);
        $form = $x->query('//form[@data-vault-form="device-approve"]')->item(0);
        $this->assertSame($d['key_hash'], $x->query('.//input[@name="key_hash"]/@value', $form)->item(0)?->nodeValue);
        $this->assertSame('Work <b>', trim((string) $x->query('.//label', $form)->item(0)?->textContent));
        $this->assertSame('', $x->query('.//option[@selected]/@value', $form)->item(0)?->nodeValue, 'nothing is chosen for the person');

        $send = ['device_id' => $d['id'], 'key_hash' => $d['key_hash'], 'groups' => json_encode([$this->work => 'write'])];
        $this->assertSame('unlock_failed', $this->page('approve', 'POST', $send + ['passphrase' => 'wrong'])->json_()['reason']);
        $this->assertSame('device_groups_needed', $this->page('approve', 'POST', ['groups' => '{}'] + $send)->json_()['reason']);
        $this->assertSame('forbidden', $this->page('approve', 'POST', $send + ['csrf_token' => 'x', 'passphrase' => Fixtures::PASSPHRASE])->json_()['reason']);
        $this->assertSame(['ok' => true], $this->page('approve', 'POST', $send + ['passphrase' => Fixtures::PASSPHRASE])->json_());

        $body = $this->page('index', 'GET')->body;
        $this->assertStringNotContainsString('Work <b>', $body);
        $this->assertStringContainsString('Work &lt;b&gt;', $body);
        $this->assertSame(['manifest' => 200], ['manifest' => $this->device($d, 'manifest')->status]);
    }

    public function testNativeFormsWorkWithoutScripts(): void
    {
        $this->unlockAlice();
        $r = $this->page('start', 'POST', [], false);
        $this->assertSame([200, 'no-store'], [$r->status, $r->headers['Cache-Control']]);
        $link = (string) $this->dom($r->body)->query('//*[@data-vault-pair-link]')->item(0)?->textContent;
        parse_str((string) parse_url($link, PHP_URL_QUERY), $q);
        $d = $this->claim($q['c']);
        $ok = $this->page('approve', 'POST', ['device_id' => (string) $d['id'], 'key_hash' => $d['key_hash'], 'groups' => [$this->work => 'read'], 'passphrase' => Fixtures::PASSPHRASE], false);
        $this->assertSame(303, $ok->status);
        $this->assertStringContainsString('vault_notice=device_added', $ok->headers['Location']);
        $x = $this->dom($this->page('index', 'GET')->body);
        foreach ($x->query('//script') as $s) {
            $this->assertNotSame('', $s->getAttribute('src'), 'no inline script');
        }
        $this->assertSame(0, $x->query('//*[@data-vault-devices]//*[@style]')->length, 'no inline style');
    }

    public function testRemoveWorksWhileLocked(): void
    {
        $d = $this->pair([$this->work => 'read']);
        $x = $this->dom($this->page('index', 'GET')->body);
        $this->assertSame([1, 0, 0], [$x->query('//form[@data-vault-form="device-revoke"]')->length, $x->query('//form[@data-vault-form="device-groups"]')->length, $x->query('//form[@data-vault-form="device-start"]')->length]);
        $this->assertSame(['ok' => true], $this->page('revoke', 'POST', ['device_id' => $d['id']])->json_());
        $this->assertSame('not_found', $this->page('revoke', 'POST', ['device_id' => $d['id']])->json_()['reason']);
        $this->assertSame([401, 'bad_device'], [($r = $this->device($d, 'manifest'))->status, $r->json_()['reason']]);
    }

    public function testChangingGroupsNeedsThePassphrase(): void
    {
        $d = $this->pair([$this->work => 'read']);
        $this->loginAs($this->alice);
        $this->unlockAlice();
        $send = ['device_id' => $d['id'], 'groups' => json_encode([$this->work => 'write'])];
        $this->assertSame('unlock_failed', $this->page('groupsSave', 'POST', $send)->json_()['reason']);
        $this->assertSame(['ok' => true], $this->page('groupsSave', 'POST', $send + ['passphrase' => Fixtures::PASSPHRASE])->json_());
        $this->assertSame('write', $this->device($d, 'manifest')->json_()['groups'][0]['permission']);
    }

    // The API

    private function device(?array $d, string $action, array|string $body = [], array $server = []): VaultTestResponse
    {
        $raw = is_string($body) ? $body : json_encode($body, JSON_FORCE_OBJECT & ($body === [] ? -1 : 0));
        $request = new VaultDeviceTestRequest($this->container, $server + ($d === null ? [] : [VaultDeviceApiController::HEADER => $d['header']]) + [
            'REQUEST_METHOD' => 'POST', 'HTTPS' => 'on', 'HTTP_HOST' => 'kb.example', 'SCRIPT_NAME' => '/index.php', 'REMOTE_ADDR' => self::IP, 'CONTENT_TYPE' => 'application/json; charset=utf-8', 'CONTENT_LENGTH' => (string) strlen($raw),
        ]);
        $request->body = $raw;
        $this->container['request'] = $request;
        $response = new VaultTestResponse($this->container);
        $this->container['response'] = $response;
        (new VaultDeviceApiController($this->container))->$action();
        return $response;
    }

    public function testADevicesDayOverHttp(): void
    {
        $code = $this->devices()->startPairing($this->alice)['code'];
        [$sk, $pk] = \Kanboard\Plugin\Vault\Crypto\KeyAlg::generate();
        $token = str_repeat('Ab3-', 10).'xyz';
        $claimed = $this->device(null, 'claim', ['code' => $code, 'name' => 'Laptop', 'public_key' => base64_encode($pk), 'token_hash' => bin2hex(sodium_crypto_generichash($token, '', 32))])->json_();
        $this->assertSame(['device_id', 'fingerprint', 'expires_at', 'ok'], array_keys($claimed));
        $d = ['id' => $claimed['device_id'], 'sk' => $sk, 'header' => $claimed['device_id'].'.'.$token, 'key_hash' => bin2hex(sodium_crypto_generichash($pk, '', 32))];
        $this->assertSame([403, 'device_pending'], [($r = $this->device($d, 'manifest'))->status, $r->json_()['reason']]);
        $this->approve($d, [$this->work => 'write']);

        $g = $this->device($d, 'createGroup', ['uuid' => str_repeat('12', 16), 'parent_id' => $this->work, 'payload' => ['name' => 'New']])->json_();
        $this->assertSame([true, 'created'], [$g['ok'], $g['status']]);
        $made = $this->device($d, 'create', ['group_id' => $g['id'], 'entries' => [['uuid' => str_repeat('34', 16), 'payload' => ['title' => 'T', 'password' => 'secret from the laptop']]]])->json_()['results'][0];
        $r = $this->device($d, 'update', ['id' => $made['id'], 'expected_version' => 7, 'group_id' => $g['id'], 'payload' => ['title' => 'T']]);
        $this->assertSame([409, ['ok' => false, 'reason' => 'conflict', 'version' => 1]], [$r->status, $r->json_()]);
        $this->assertTrue($this->device($d, 'update', ['id' => $made['id'], 'expected_version' => 1, 'group_id' => $g['id'], 'payload' => ['title' => 'Renamed title', 'password' => 'secret from the laptop']])->json_()['ok']);

        $m = $this->device($d, 'manifest', ['cursor' => null]);
        $this->assertStringNotContainsString('Renamed title', $m->body);
        $this->assertSame('no-store', $m->headers['Cache-Control']);
        $this->assertFalse($this->device($d, 'manifest', ['cursor' => $m->json_()['cursor']])->json_()['changed']);
        $e = $this->device($d, 'entries', ['ids' => [$made['id']]]);
        $this->assertStringNotContainsString('secret from', $e->body);
        $this->assertSame('secret from the laptop', $this->openAs($d, 'entry', $e->json_()['entries'][0])['password']);
        $this->assertSame(['ok' => true], $this->device($d, 'delete', ['id' => $made['id'], 'expected_version' => 2])->json_());
        $this->assertFalse(isset($this->container['vaultAuditDevice']), 'the device context ends with the call');
    }

    public function testBadRequestsAreRefusedTheSameWay(): void
    {
        $d = $this->pair([$this->work => 'write']);
        $ask = fn (string $action, array|string $body, array $server = []): array => [($r = $this->device($d, $action, $body, $server))->status, $r->json_()['reason'] ?? null];
        $this->assertSame([403, 'https_required'], $ask('manifest', [], ['HTTPS' => 'off']));
        $this->assertSame([400, 'payload_invalid'], $ask('manifest', [], ['REQUEST_METHOD' => 'GET']));
        $this->assertSame([400, 'payload_invalid'], $ask('manifest', [], ['CONTENT_TYPE' => 'text/plain']));
        $this->assertSame([400, 'payload_invalid'], $ask('manifest', '{'));
        $this->assertSame([400, 'payload_invalid'], $ask('manifest', '"text"'));
        $this->assertSame([413, 'payload_too_large'], $ask('manifest', [], ['CONTENT_LENGTH' => '8388609']));
        $this->assertSame([401, 'bad_device'], $ask('manifest', [], [VaultDeviceApiController::HEADER => '']));
        foreach ([['entries', ['ids' => 'all']], ['entries', ['ids' => ['1']]], ['entries', ['ids' => ['a' => 1]]], ['create', ['group_id' => '1', 'entries' => []]],
            ['update', ['id' => 1, 'expected_version' => 1, 'group_id' => $this->work, 'payload' => 'x']], ['delete', ['id' => -1, 'expected_version' => 1]], ['createGroup', ['parent_id' => $this->work, 'payload' => ['name' => 'x']]]] as [$action, $body]) {
            $this->assertSame([400, 'payload_invalid'], $ask($action, $body), $action);
        }
        $this->assertSame([400, 'too_many'], $ask('entries', ['ids' => range(1, 101)]));
        $this->settings()->set('vault_devices_enabled', 0, self::ADMIN);
        $this->assertSame([403, 'devices_off'], $ask('manifest', []));
        $this->assertSame([403, 'devices_off'], $ask('claim', ['code' => 'x', 'name' => 'x', 'public_key' => 'x', 'token_hash' => 'x']));
    }

    public function testRateLimitedSaysWhenToComeBack(): void
    {
        $d = $this->pair([$this->work => 'read']);
        for ($i = 0; $i < 30; $i++) {
            $this->assertSame(200, $this->device($d, 'manifest')->status);
        }
        $r = $this->device($d, 'manifest');
        $this->assertSame([429, 'rate_limited', '60'], [$r->status, $r->json_()['reason'], $r->headers['Retry-After'] ?? null]);
    }

    // Only the API is open to a visitor; a device's token opens no page.
    public function testOnlyTheApiIsPublic(): void
    {
        $may = fn (string $controller, string $action): bool => $this->container['applicationAuthorization']->isAllowed($controller, $action, Role::APP_PUBLIC);
        $this->assertTrue($may('VaultDeviceApiController', 'manifest'));
        foreach (['index', 'start', 'approve', 'groupsSave', 'revoke'] as $action) {
            $this->assertFalse($may('VaultDeviceController', $action), $action);
        }
    }
}

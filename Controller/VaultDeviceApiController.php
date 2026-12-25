<?php
namespace Kanboard\Plugin\Vault\Controller;

use JsonException;
use Kanboard\Core\Http\Response;
use Kanboard\Plugin\Vault\Model\DeviceVault;
use Kanboard\Plugin\Vault\Model\VaultException;

// The API of a paired device (README: Paired devices). Open to anyone at Kanboard's door, like a one-time link, because a
// device has no Kanboard login: every action but claim needs the device's own token, and claim needs a one-use code.
//
//   POST ?controller=VaultDeviceApiController&action=<action>&plugin=Vault   Content-Type: application/json
//   X-Kanboard-Vault-Device: <device id>.<token>
//
//   claim         {code, name, public_key, token_hash}            manifest  {cursor}
//   entries       {ids}                                           create    {group_id, entries: [{uuid, payload}]}
//   update        {id, expected_version, group_id, payload}       delete    {id, expected_version}
//   createGroup   {uuid, parent_id, payload}
//
// Not JSON-RPC: that would need the person's Kanboard API token on the device, which reaches far beyond Vault. No session
// or cookie is read, so there is nothing for another site to ride on. Every answer is JSON and no-store, and a refusal is
// {ok: false, reason} with VaultFailure's fixed reason.
class VaultDeviceApiController extends BaseVaultController
{
    public const MAX_BODY = 8388608;
    public const HEADER = 'HTTP_X_KANBOARD_VAULT_DEVICE';

    public function claim(): void
    {
        $this->call(null, fn (array $in): array => $this->devices()->claim(
            self::text($in, 'code'), self::text($in, 'name'), self::text($in, 'public_key'), self::text($in, 'token_hash'), $this->clientIp()
        ));
    }

    public function manifest(): void
    {
        $this->asDevice(fn (int $id, array $in): array => $this->devices()->manifest($id, isset($in['cursor']) ? self::text($in, 'cursor') : null));
    }

    public function entries(): void
    {
        $this->asDevice(fn (int $id, array $in): array => $this->devices()->entries($id, self::items($in, 'ids')));
    }

    public function create(): void
    {
        $this->asDevice(fn (int $id, #[\SensitiveParameter] array $in): array => [
            'results' => $this->devices()->create($id, self::number($in, 'group_id'), self::items($in, 'entries')),
        ]);
    }

    public function update(): void
    {
        $this->asDevice(fn (int $id, #[\SensitiveParameter] array $in): array => $this->devices()->update(
            $id, self::number($in, 'id'), self::number($in, 'expected_version'), self::number($in, 'group_id'), self::object($in, 'payload')
        ));
    }

    public function delete(): void
    {
        $this->asDevice(fn (int $id, array $in): array => $this->devices()->delete($id, self::number($in, 'id'), self::number($in, 'expected_version')));
    }

    public function createGroup(): void
    {
        $this->asDevice(fn (int $id, #[\SensitiveParameter] array $in): array => $this->devices()->createGroup(
            $id, $in['uuid'] ?? null, self::number($in, 'parent_id'), self::object($in, 'payload')
        ));
    }

    private function asDevice(callable $action): void
    {
        $this->call(
            fn (): int => $this->devices()->authenticate((string) $this->request->getServerVariable(self::HEADER), $this->clientIp()),
            $action
        );
    }

    // HTTPS, then the device, then the body: nothing is read from a caller who has not proved anything yet.
    private function call(?callable $authenticate, callable $action): void
    {
        $this->handle(function () use ($authenticate, $action): void {
            if (! $this->request->isPost()) {
                throw new VaultException('payload_invalid');
            }
            $this->requireTransport();
            $out = $authenticate === null ? $action($this->body()) : $action($authenticate(), $this->body());
            $this->respond()->json($out + ['ok' => true], ($out['ok'] ?? true) ? 200 : 409);
        });
    }

    /** @return array<string,mixed> */
    private function body(): array
    {
        if (strtolower(trim(explode(';', (string) $this->request->getServerVariable('CONTENT_TYPE'))[0])) !== 'application/json') {
            throw new VaultException('payload_invalid');
        }
        if ((int) $this->request->getServerVariable('CONTENT_LENGTH') > self::MAX_BODY) {
            throw new VaultException('payload_too_large');
        }
        $raw = $this->request->getBody();
        if (strlen($raw) > self::MAX_BODY) {
            throw new VaultException('payload_too_large');
        }
        try {
            $in = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new VaultException('payload_invalid');
        }
        return self::check(is_array($in), $in);
    }

    // Always JSON: a device is neither a page nor a form.
    protected function fail(int $status, string $reason): void
    {
        $response = $this->respond();
        if ($status === 429 || $status === 503) {
            $response->withHeader('Retry-After', $status === 429 ? '60' : '2');
        }
        $response->json(['ok' => false, 'reason' => $reason], $status);
    }

    protected function respond(): Response
    {
        return parent::respond()->withHeader('X-Robots-Tag', 'noindex, nofollow');
    }

    private static function text(array $in, string $key): string
    {
        return self::check(is_string($in[$key] ?? null), $in[$key] ?? null);
    }

    private static function number(array $in, string $key): int
    {
        return self::check(is_int($in[$key] ?? null) && $in[$key] > 0, $in[$key] ?? null);
    }

    private static function items(array $in, string $key): array
    {
        return self::check(is_array($in[$key] ?? null) && array_is_list($in[$key]), $in[$key] ?? null);
    }

    private static function object(array $in, string $key): array
    {
        return self::check(is_array($in[$key] ?? null), $in[$key] ?? null);
    }

    private static function check(bool $ok, #[\SensitiveParameter] mixed $value): mixed
    {
        return $ok ? $value : throw new VaultException('payload_invalid');
    }

    private function devices(): DeviceVault
    {
        return DeviceVault::of($this->container);
    }
}

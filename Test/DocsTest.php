<?php
require_once 'tests/units/Base.php';
require_once __DIR__.'/Support/ServerFixture.php';

use Kanboard\Plugin\Vault\Secrets\ServiceSecretException;
use Kanboard\Plugin\Vault\Test\Support\Fixtures;
use KanboardTests\units\Base;

// Task 13: the frozen consumer contract stays documented. The README's Server sharing section names the key-file
// constant, the container service, the ref format, the rate bucket, both events and every refusal reason; its consumer
// example is real PHP that runs against the API; docs/security.md names the Server audit action and lists, under its
// metadata-leakage heading, what Server sharing leaves in plaintext. Kills: a reason (or any frozen string) deleted
// from the README; the example drifting from the API; the leakage list losing an item.
class DocsTest extends Base
{
    use ServerFixture;

    private static function doc(string $path): string
    {
        $text = file_get_contents(__DIR__.'/../'.$path);
        self::assertIsString($text);
        return $text;
    }

    // The text from $heading (a whole line) to the next heading of the same or a higher level.
    private static function section(string $text, string $heading): string
    {
        $level = strspn($heading, '#');
        $start = strpos($text, "\n".$heading."\n");
        self::assertNotFalse($start, "heading $heading");
        $body = substr($text, $start + strlen($heading) + 2);
        if (preg_match('/^#{1,'.$level.'} /m', $body, $m, PREG_OFFSET_CAPTURE) === 1) {
            $body = substr($body, 0, $m[0][1]);
        }
        return $body;
    }

    public function testChangelogNamesServerWriteMigrations(): void
    {
        $changelog = self::doc('CHANGELOG.md');
        $this->assertSame(1, preg_match('/^## 1\.3\.0 - \d{4}-\d{2}-\d{2}$/m', $changelog, $match));
        $release = self::section($changelog, $match[0]);

        $this->assertMatchesRegularExpression('/Schema v6[^.]*`vault_server_targets`/', $release);
        $this->assertMatchesRegularExpression('/Schema v7[^.]*`vault_entries\.server_created`/', $release);
        $this->assertStringContainsString('Both migrations run automatically on upgrade.', $release);
    }

    // The MCP rule stays written down, and the README names every action. Kills: the rule softened or dropped; an action
    // added to mcp-tools.json without a README entry.
    public function testDocsStateTheMcpRule(): void
    {
        $this->assertStringContainsString('**No MCP tool reveals, stores or lists a secret, in any profile, with any token scope or approval.**', self::section(self::doc('docs/security.md'), '### MCP'));
        $readme = self::section(self::doc('README.md'), '## MCP tools');
        foreach (json_decode(self::doc('mcp-tools.json'), true, flags: JSON_THROW_ON_ERROR)['tools'] as $tool) {
            foreach ([$tool['name'], ...array_column($tool['actions'], 'name')] as $name) {
                $this->assertStringContainsString('`'.$name.'`', $readme, $name);
            }
        }
    }

    // Every action and refusal of the device API is in the README. Kills: one added without a word.
    public function testReadmeDocumentsTheDeviceApi(): void
    {
        $api = self::section(self::doc('README.md'), '### The device API');
        foreach ((new ReflectionClass(\Kanboard\Plugin\Vault\Controller\VaultDeviceApiController::class))->getMethods(ReflectionMethod::IS_PUBLIC) as $m) {
            if ($m->class === \Kanboard\Plugin\Vault\Controller\VaultDeviceApiController::class) {
                $this->assertStringContainsString('| `'.$m->name.'`', $api, $m->name);
            }
        }
        preg_match_all("/new VaultException\\('(\w+)'\\)/", self::doc('Model/DeviceVault.php').self::doc('Controller/VaultDeviceApiController.php'), $m);
        foreach (array_diff(array_unique($m[1]), ['device_changed', 'not_enrolled']) as $reason) { // the last two are the page's
            $this->assertStringContainsString('`'.$reason.'`', $api, $reason);
        }
    }

    public function testReadmeDocumentsServerSharing(): void
    {
        $server = self::section(self::doc('README.md'), '## Server sharing');
        foreach (['VAULT_SERVER_KEY_FILE', 'vaultSecrets', 'vault://<entry_id>/<field>', 'srvread:', 'vault.secret.changed', 'vault.secret.revoked'] as $s) {
            $this->assertStringContainsString($s, $server, $s);
        }
        $this->assertCount(12, ServiceSecretException::REASONS);
        $refusals = self::section($server, '### Refusals');
        foreach (ServiceSecretException::REASONS as $reason) {
            $this->assertStringContainsString('| `'.$reason.'` |', $refusals, $reason);
        }
    }

    // Minor 1 / T13-1: the behaviours a consumer plugin author relies on, stated as the code has them. Markdown wraps
    // lines, so whitespace runs compare as one space. Kills: the queued-re-key wording back; the InvalidArgumentException
    // for a bad job ref, describe()'s skipped steps, the decrypt case of not_found or the retention caveat dropped.
    public function testReadmeStatesTheConsumerEdges(): void
    {
        $server = (string) preg_replace('/\s+/', ' ', self::section(self::doc('README.md'), '## Server sharing'));
        foreach (['re-keys the entry at once', 'throws `InvalidArgumentException`', 'skips the consumer step and the rate step',
            "or it doesn't decrypt", 'they last only as long as its rows', 'direct grant on it goes', 'never an orphan'] as $s) {
            $this->assertStringContainsString($s, $server, $s);
        }
        $this->assertStringNotContainsString('queues the entry for re-key. Then', $server);
        $this->assertStringNotContainsString('in the same transaction as the spent token', $server);
    }

    public function testSecurityPageListsMetadataLeakage(): void
    {
        $security = self::doc('docs/security.md');
        $this->assertStringContainsString('server_read_denied', $security);
        // Markdown wraps lines, so whitespace runs compare as one space.
        $leakage = strtolower((string) preg_replace('/\s+/', ' ', self::section($security, '### Metadata leakage')));
        // Complete against AuditModel::ALLOW (every column an action may write) and the per-row columns. Kills: any
        // item deleted from the list.
        foreach (['consumer names', 'field names', 'rates', 'read times', 'correlation ids', 'refusal reasons and counts',
            'key epochs of claimed orphans', 'old and new owner ids', 'entry versions', 'job refs', 'actor ids', 'target user ids',
            'object types and ids', 'one-time-link id hashes', 'truncated ips', 'browser and os family', 'actor kind', 'channel', 'device id'] as $item) {
            $this->assertStringContainsString($item, $leakage, $item);
        }
    }

    public function testSecurityPageListsServerWriteActions(): void
    {
        $security = self::section(self::doc('docs/security.md'), '### Server writes');
        foreach (['server_target_grant', 'server_target_revoke', 'server_create', 'server_create_denied', 'server_write', 'server_write_denied'] as $action) {
            $this->assertStringContainsString('| `'.$action.'` |', $security);
        }
    }

    // The README's consumer example (the first php block under The consumer API), run as written: it reads a shared field, returns null on a refusal, and never
    // runs without the service.
    public function testReadmeConsumerExampleRuns(): void
    {
        $api = self::section(self::section(self::doc('README.md'), '## Server sharing'), '### The consumer API');
        $this->assertSame(1, preg_match('/```php\n(.*?)```/s', $api, $m), 'a php block');
        $code = $m[1];
        $this->assertLessThanOrEqual(14, substr_count($code, "\n"), 'a short example');
        foreach (["isset(\$container['vaultSecrets'])", '->read(', '->reveal()', 'catch (ServiceSecretException'] as $s) {
            $this->assertStringContainsString($s, $code, $s);
        }
        $this->assertSame(1, preg_match('/^function (\w+)\(/m', $code, $fn), 'the example defines a function');
        if (! function_exists($fn[1])) {
            eval($code);
        }

        $this->setUpAgents();
        $this->setUpServer();
        try {
            $log = new class () extends \Psr\Log\AbstractLogger {
                public array $lines = [];

                public function log($level, $message, array $context = []): void
                {
                    $this->lines[] = $level.' '.$message;
                }
            };
            unset($this->container['logger']);
            $this->container['logger'] = $log;
            // T13-2: without the service the example returns at once, with nothing read or logged.
            $this->assertNull(($fn[1])($this->container, 'vault://1/password'), 'no service, no read');
            $this->assertSame([], $log->lines, 'no service, nothing logged');
            $e = $this->serverShare(['CveHunter'], ['password']);
            $this->container['vaultSecrets'] = $this->serverSecrets();
            $this->assertSame(Fixtures::ENTRY_PASSWORD, ($fn[1])($this->container, "vault://$e/password"));
            $this->assertNull(($fn[1])($this->container, "vault://$e/username"), 'a refusal is null');
            $this->assertSame(['warning CveHunter: Vault refused the key: field_not_allowed'], $log->lines, 'the reason is logged');
        } finally {
            $this->tearDownServer();
            $this->tearDownVault();
        }
    }
}

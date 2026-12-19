<?php
require_once 'tests/units/Base.php';

use Kanboard\Plugin\Vault\Plugin;
use KanboardTests\units\Base;

// mcp-tools.json against the MCP wave's description rules, and against what this plugin may ever offer.
class McpManifestTest extends Base
{
    private function manifest(): array
    {
        return json_decode(file_get_contents(__DIR__.'/../mcp-tools.json'), true, flags: JSON_THROW_ON_ERROR);
    }

    // Kills: a third tool, an action added without a decision, and any procedure (the agent API's four included).
    public function testExactlyTheseReadOnlyActionsAndNoProcedure(): void
    {
        $tools = [];
        foreach ($this->manifest()['tools'] as $tool) {
            $tools[$tool['name']] = array_column($tool['actions'], 'handler', 'name');
            $this->assertSame(['readOnlyHint' => true], $tool['annotations']);
            $this->assertTrue($tool['readTokens']);
        }
        $this->assertSame([
            'vault_access' => ['status' => 'vaultStatus', 'agents' => 'vaultAgents'],
            'vault_health' => ['checks' => 'vaultChecks', 'policy' => 'vaultPolicy', 'at_risk' => 'vaultAtRisk', 'orphans' => 'vaultOrphans', 'integrity' => 'vaultIntegrity'],
        ], $tools);
        $this->assertSame([['full', 'admin'], ['admin']], array_column($this->manifest()['tools'], 'profiles'));
        $source = file_get_contents(__DIR__.'/../mcp-tools.json');
        foreach (['"procedure"', 'getVaultEntries', 'getVaultSecret', 'createVaultEntry', 'updateVaultEntry'] as $banned) {
            $this->assertStringNotContainsString($banned, $source);
        }
    }

    // Kills: a handler renamed on one side only; one offered without a manifest entry; a version bump that forgets the manifest.
    public function testEveryHandlerExistsAndTheVersionMatches(): void
    {
        $manifest = $this->manifest();
        $plugin = new Plugin($this->container);
        $this->assertSame('Vault', $manifest['plugin']);
        $this->assertSame(json_decode(file_get_contents(__DIR__.'/../plugin.json'), true)['version'], $manifest['version']);
        $handlers = $plugin->getMcpHandlers();
        $named = array_merge(...array_map(static fn (array $t): array => array_column($t['actions'], 'handler'), $manifest['tools']));
        sort($named);
        $offered = array_keys($handlers);
        sort($offered);
        $this->assertSame($named, $offered);
        foreach ($handlers as $handler) {
            $this->assertInstanceOf(\Closure::class, $handler);
        }
    }

    // Kills: tools offered on an install where Vault registered nothing but its notice.
    public function testNoProviderWithoutSodium(): void
    {
        foreach ([true, false] as $supported) {
            $plugin = new class($this->container, $supported) extends Plugin {
                public function __construct($container, private bool $supported) { parent::__construct($container); }
                public function isSupported(): bool { return $this->supported; }
            };
            $this->assertSame($supported, $plugin->isMcpProviderEnabled());
        }
    }

    // The wave contract's numbers. Kills: a name, title, description or argument text outside the budget, an action the
    // description never mentions, an argument without a schema.
    public function testDescriptionRules(): void
    {
        $words = [
            'status' => 'status', 'agents' => 'agents', 'checks' => 'deployment checks', 'policy' => 'security policy',
            'at_risk' => 'entries at risk', 'orphans' => 'orphaned entries', 'integrity' => 'integrity faults',
        ];
        $tools = $this->manifest()['tools'];
        $this->assertLessThanOrEqual(3, count($tools));
        foreach ($tools as $tool) {
            $name = $tool['name'];
            $this->assertMatchesRegularExpression('/^vault_[a-z]+$/D', $name);
            $this->assertLessThanOrEqual(32, strlen($name));
            $this->assertMatchesRegularExpression('/^Vault [a-z ]+$/D', $tool['title']);
            $this->assertLessThanOrEqual(64, strlen($tool['title']));

            $description = $tool['description'];
            $sentences = preg_split('/(?<=[.!?])\s+/', $description);
            $this->assertGreaterThanOrEqual(200, strlen($description), $name);
            $this->assertLessThanOrEqual(600, strlen($description), $name);
            $this->assertGreaterThanOrEqual(2, count($sentences), $name);
            $this->assertLessThanOrEqual(5, count($sentences), $name);
            $this->assertLessThan(250, strlen($sentences[0]), $name);
            $this->assertStringContainsString('Vault', $sentences[0]);
            $this->assertStringNotContainsString("\u{2014}", $description);
            $this->assertLessThanOrEqual(8, count($tool['actions']));

            $properties = ['action' => ['type' => 'string', 'enum' => array_column($tool['actions'], 'name'), 'description' => 'Action to run']];
            foreach ($tool['actions'] as $action) {
                $this->assertStringContainsString($words[$action['name']], $description, $name);
                foreach ([...$action['params']['required'], ...$action['params']['optional']] as $argument) {
                    $this->assertArrayHasKey($argument, $tool['argumentSchemas']);
                    $properties[$argument] ??= $tool['argumentSchemas'][$argument];
                    // McpServer appends "Used by …" for every action that takes the argument.
                    $properties[$argument]['description'] .= ' Used by '.$action['name'].' (required).';
                }
            }
            foreach ($tool['argumentSchemas'] as $argument => $schema) {
                $this->assertArrayHasKey($argument, $properties, $argument.' is used');
                $this->assertLessThanOrEqual(160, strlen($schema['description']));
            }
            $this->assertLessThan(5000, strlen(json_encode(['type' => 'object', 'properties' => $properties, 'required' => ['action']])), $name);
        }
    }
}

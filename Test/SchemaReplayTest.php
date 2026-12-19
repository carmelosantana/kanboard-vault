<?php

require_once 'tests/units/Base.php';

use KanboardTests\units\Base;
use const Kanboard\Plugin\Vault\Schema\VERSION;

final class SchemaReplayTest extends Base
{
    public function testRerunningEveryVersionOnAMigratedSchemaIsANoOp(): void
    {
        require_once __DIR__.'/../Schema/'.ucfirst(DB_DRIVER).'.php';
        $db = $this->container['db'];
        $pdo = $db->getConnection();
        $migrate = static function () use ($pdo): void {
            for ($version = 1; $version <= VERSION; $version++) {
                ('Kanboard\Plugin\Vault\Schema\version_'.$version)($pdo);
            }
        };
        $migrate();
        $pdo->exec("INSERT INTO vault_principals (user_id, kind, public_key, key_gen, state, created_at)
            VALUES (1, 'human', 'cGs=', 1, 'active', 10)");

        // A second first request can start at version zero before the first one commits.
        $migrate();

        $this->assertSame(1, (int) $pdo->query('SELECT COUNT(*) FROM vault_principals WHERE live_user_id IS NULL')->fetchColumn());
    }
}

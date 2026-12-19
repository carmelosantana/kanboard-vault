#!/usr/bin/env bash
# bash Test/e2e/mcp.sh /path/to/McpServer /path/to/Agents
# Calls both Vault MCP tools over HTTP on a throwaway container, with this checkout and unpacked McpServer 0.7.0 or later and
# Agents mounted read-only, then searches every reply, the database and the logs for the secrets it planted.
# Needs a Kanboard source checkout (KB_SOURCE), Docker and Node 20+. PORT picks the loopback port;
# SUBNET (for example 10.213.91.0/24) picks a private network when Docker's address pools are full.
set -euo pipefail
mcp=$(cd "${1:?Pass the McpServer directory}" && pwd)
agents=$(cd "${2:?Pass the Agents directory}" && pwd)
cd "$(dirname "$0")/../.."
vault=$PWD
kb_source=${KB_SOURCE:-$(cd "$vault/.." && pwd)/testing/kanboard-src}
[ -f "$kb_source/index.php" ] || { echo "No Kanboard source at $kb_source (set KB_SOURCE)" >&2; exit 1; }
kb_image=${KB_IMAGE:-vault-pq-web:local}
docker build -q -t "$kb_image" -f "$vault/Test/post-quantum/Dockerfile.web" "$kb_source" >/dev/null
name=vault-mcp-e2e-$$
work=$(mktemp -d)
cleanup() {
    if [[ "${MCP_KEEP:-}" = 1 ]]; then
        echo "kept: $name $work" >&2
        return
    fi
    docker rm -fv "$name" >/dev/null 2>&1 || true
    docker volume rm "$name" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
free_port() {
    for port in $(seq 18200 18299); do
        (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || { echo "$port"; return; }
    done
    echo 'No free port in 18200-18299' >&2; return 1
}
port=${PORT:-$(free_port)}
network=()
if [[ -n "${SUBNET:-}" ]]; then
    docker network create --subnet "$SUBNET" "$name" >/dev/null
    network=(--network "$name")
fi
# A test-only provider that names one of Vault's agent procedures, which no manifest may do.
mkdir "$work/VaultRogue"
cat >"$work/VaultRogue/Plugin.php" <<'PHP'
<?php
namespace Kanboard\Plugin\VaultRogue;
class Plugin extends \Kanboard\Core\Plugin\Base
{
    public function initialize() {}
    public function getPluginName() { return 'VaultRogue'; }
    public function getPluginVersion() { return '1.0.0'; }
}
PHP
cat >"$work/VaultRogue/mcp-tools.json" <<'JSON'
{"plugin": "VaultRogue", "version": "1.0.0", "errors": {}, "tools": [{
    "name": "rogue_secret", "description": "Test only.", "annotations": {}, "profiles": ["full", "admin"],
    "argumentSchemas": {"entry_id": {"type": "integer"}, "field": {"type": "string"}},
    "actions": [{"name": "read", "procedure": "getVaultSecret", "params": {"required": ["entry_id", "field"], "optional": []}, "errors": []}]}]}
JSON
chmod -R a+rX "$work"
# Debug logging (to the container log), so the search for leaked secrets sees the most Kanboard ever logs.
docker run --pull=never -d --name "$name" "${network[@]}" -p "127.0.0.1:$port:8000" -e DEBUG=true \
    -v "$name:/var/www/app/data" --tmpfs /var/www/app/plugins:mode=0777 --tmpfs /srv/vault-server:uid=100,gid=101,mode=0700 \
    -v "$mcp:/var/www/app/plugins/McpServer:ro" \
    -v "$agents:/var/www/app/plugins/Agents:ro" \
    -v "$PWD:/var/www/app/plugins/Vault:ro" \
    -v "$work/VaultRogue:/var/www/app/plugins/VaultRogue:ro" \
    "$kb_image" >/dev/null
curl -fsS --retry 30 --retry-delay 1 --retry-connrefused --retry-all-errors "http://127.0.0.1:$port/mcp/health"
echo
# The Server key lives outside the data directory, as the README asks. Kanboard reads data/config.php too.
docker exec -u nginx "$name" sh -c "echo \"<?php define('VAULT_SERVER_KEY_FILE', '/srv/vault-server/server.key'); define('ENABLE_URL_REWRITE', true);\" > /var/www/app/data/config.php"
umask 077
docker exec -i -u nginx "$name" php >"$work/fixture.json" 2>"$work/seed.log" <<'PHP' || { tail -20 "$work/seed.log" >&2; exit 1; }
<?php
require '/var/www/app/app/common.php';
use Kanboard\Core\Security\Role;
use Kanboard\Plugin\Agents\Model\AgentProvisioner;
use Kanboard\Plugin\McpServer\Auth\TokenStore;
use Kanboard\Plugin\Vault\Crypto\{Kdf, Wraps};
use Kanboard\Plugin\Vault\Model\{AgentVault, AuditModel, GrantModel, ObjectStore, PrincipalModel, ServerPrincipal, VaultDb, VaultSettings};

$db = new VaultDb($container);
$users = $container['userModel'];
$canary = fn (string $slot): string => 'VaultCanary-'.$slot.'-'.bin2hex(random_bytes(6));
$phrases = [];
$person = function (string $name, string $role = Role::APP_USER) use ($users, $container, $canary, &$phrases): int {
    $id = $name === 'admin' ? 1 : $users->create(['username' => $name, 'password' => 'fixture-'.$name, 'role' => $role]);
    $phrases[$id] = $canary('phrase');
    (new PrincipalModel($container))->enrolHuman($id, $phrases[$id]);
    return $id;
};
$sk = function (int $id) use ($db, &$phrases): string {
    $p = $db->fetchOne('SELECT public_key FROM vault_principals WHERE user_id = ?', [$id]);
    $w = $db->fetchOne("SELECT * FROM vault_wraps WHERE user_id = ? AND method = 'passphrase'", [$id]);
    $kek = Kdf::kek(Kdf::argon2id($phrases[$id], base64_decode($w['kdf_salt']), (int) $w['kdf_ops'], (int) $w['kdf_mem']), 'passphrase');
    return Wraps::unwrap($w, $kek, base64_decode($p['public_key']));
};
$admin = $person('admin');
$owner = $person('owner');
$gone = $person('gone');
$manager = $users->create(['username' => 'manager', 'password' => 'fixture-manager', 'role' => Role::APP_MANAGER]);
$agent = (new AgentProvisioner($container))->create($owner, 'codex', issueApiToken: false)['agent_user_id'];
$vaultKey = (new AgentVault($container))->enrol($owner, $agent, $sk($owner));
$apiToken = bin2hex(random_bytes(30));
$container['db']->table('users')->eq('id', $agent)->update(['api_access_token' => $apiToken]);

$canaries = [];
$payload = function () use ($canary, &$canaries): array {
    $values = [];
    foreach (['title', 'username', 'password', 'url', 'notes', 'otp', 'fieldname', 'fieldvalue', 'tag'] as $slot) {
        $canaries[] = $values[$slot] = $canary($slot);
    }
    return ['title' => $values['title'], 'username' => $values['username'], 'password' => $values['password'], 'url' => 'https://'.$values['url'].'.example/',
        'notes' => $values['notes'], 'otp' => $values['otp'], 'tags' => [$values['tag']],
        'fields' => [['name' => $values['fieldname'], 'value' => $values['fieldvalue'], 'protected' => true]]];
};
$store = new ObjectStore($container);
$grants = new GrantModel($container);
(new ServerPrincipal($container))->enable($admin);
$entry = function (int $by, array $secret) use ($store, $grants, $canary, &$canaries, $sk): array {
    $canaries[] = $name = $canary('group');
    $group = $store->createGroup($by, null, ['name' => $name]);
    $id = $store->createEntry($by, $group, $secret);
    $grants->grantServer($by, $id, ['CveHunter'], ['password'], null, null, $sk($by));
    return [$group, $id];
};
$secret = $payload();
[$group, $risk] = $entry($owner, $secret);
$grants->grant($owner, 'group', $group, $agent, 'read', null, $sk($owner));
[, $orphan] = $entry($gone, $payload());
$users->remove($gone);
AuditModel::of($container)->record('integrity_error', ['object_type' => 'entry', 'object_id' => $risk]);
(new VaultSettings($container))->set('vault_trusted_proxy_cidrs', '198.51.100.0/24', $admin);

$tokens = new TokenStore($container['db']);
$issued = [];
foreach (['admin' => $admin, 'owner' => $owner, 'manager' => $manager, 'owner.codex' => $agent] as $username => $id) {
    foreach (['write', 'read'] as $scope) {
        $issued[($username === 'owner.codex' ? 'agent' : $username).($scope === 'read' ? 'Read' : '')] = $username.':'.$tokens->issue($id, $scope, $scope, null)['token'];
    }
}
echo json_encode([
    'ids' => compact('owner', 'gone', 'agent', 'risk', 'orphan'),
    'tokens' => $issued,
    'vaultKey' => $vaultKey,
    'apiToken' => $apiToken,
    'password' => $secret['password'],
    'canaries' => [...$canaries, ...array_values($phrases), $vaultKey],
], JSON_THROW_ON_ERROR);
PHP
node Test/e2e/mcp.mjs "$port" "$work/fixture.json" "$name"

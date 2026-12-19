// Launched by mcp.sh against a new loopback fixture. Never print a token, a vault key or a planted secret.
import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';

const origin = 'http://127.0.0.1:' + Number(process.argv[2]);
const {ids, tokens, vaultKey, apiToken, password, canaries} = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const container = process.argv[4];
const OURS = ['vault_access', 'vault_health'];
const ADMIN = '/mcp/admin';
const bodies = [];
let id = 0;

async function rpc(path, who, method, params, {status = 200, headers = {}} = {}) {
    const response = await fetch(origin + path, {
        method:'POST', redirect:'manual',
        headers:{Authorization:'Bearer ' + tokens[who], 'Content-Type':'application/json', Accept:'application/json, text/event-stream', ...headers},
        body:JSON.stringify({jsonrpc:'2.0', id:++id, method, params})
    });
    const text = await response.text();
    bodies.push(text);
    assert.equal(response.status, status, `${path} ${who} ${method}`);
    return status === 200 ? JSON.parse(text) : null;
}
const listed = async (path, who) => (await rpc(path, who, 'tools/list', {})).result.tools;
const call = (path, who, name, args, options) => rpc(path, who, 'tools/call', {name, arguments:args}, options);
async function ok(path, who, name, args, options) {
    const reply = await call(path, who, name, args, options);
    assert.ok(reply.result && !reply.result.isError, `${who} ${name} ${args.action}: ${JSON.stringify(reply.error ?? reply.result)}`);
    return JSON.parse(reply.result.content[0].text);
}
async function refused(path, who, name, args, pattern) {
    const reply = await call(path, who, name, args);
    assert.ok(reply.error || reply.result.isError, `${who} ${name} was not refused`);
    assert.match(reply.error?.message ?? reply.result.content[0].text, pattern);
}
const inside = php => execFileSync('docker', ['exec', '-u', 'nginx', container, 'php', '-r', php], {encoding:'utf8'});
// Every row of every Vault table, and each Kanboard setting by name. McpServer's own (when it last pruned its audit) may move.
const vaultState = () => inside(`$db = new PDO('sqlite:/var/www/app/data/db.sqlite');
    foreach ($db->query("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'vault%' ORDER BY name")->fetchAll(PDO::FETCH_COLUMN) as $t) {
        $rows = array_map('json_encode', $db->query('SELECT * FROM '.$t)->fetchAll(PDO::FETCH_ASSOC)); sort($rows);
        echo $t, ' ', count($rows), ' ', hash('sha256', implode("\\n", $rows)), "\\n";
    }
    foreach ($db->query('SELECT * FROM settings ORDER BY "option"')->fetchAll(PDO::FETCH_ASSOC) as $row) {
        echo 'setting ', $row['option'], ' ', hash('sha256', json_encode($row)), "\\n";
    }`).trim().split('\n').filter(row => !row.startsWith('setting mcpserver_'));

// tools/list
const before = vaultState();
assert.ok(before.some(row => row.startsWith('vault_entries 2 ')));
for (const who of ['owner', 'ownerRead', 'agent', 'agentRead', 'manager', 'admin', 'adminRead']) {
    assert.deepEqual((await listed('/mcp', who)).map(t => t.name).filter(n => OURS.includes(n)), ['vault_access'], who);
}
for (const who of ['admin', 'adminRead']) {
    const tools = (await listed(ADMIN, who)).filter(t => OURS.includes(t.name));
    assert.deepEqual(tools.map(t => t.name).sort(), OURS, who);
    for (const tool of tools) {
        const bytes = Buffer.byteLength(JSON.stringify(tool.inputSchema));
        assert.ok(bytes < 5000, `${tool.name} schema is ${bytes} bytes`);
        assert.equal(tool.annotations.readOnlyHint, true);
    }
}
for (const who of ['owner', 'ownerRead', 'agent', 'manager', 'managerRead']) await rpc(ADMIN, who, 'tools/list', {}, {status:403});
console.log('PASS tools/list: vault_access on /mcp, both on /mcp/admin, read tokens see the same, 403 for non-admins');

// vault_access
const ACCESS = {admin:'human', adminRead:'human', owner:'human', ownerRead:'human', manager:'none', agent:'agent', agentRead:'agent'};
for (const [who, vault] of Object.entries(ACCESS)) {
    const expected = {vault, agents_available:true, ...(vault === 'agent' ? {reads_per_hour:60} : {})};
    assert.deepEqual(await ok('/mcp', who, 'vault_access', {action:'status'}), expected, who);
    const mine = who.startsWith('owner') ? [{id:ids.agent, username:'owner.codex', state:'enrolled', reads_per_hour:60}] : [];
    assert.deepEqual(await ok('/mcp', who, 'vault_access', {action:'agents', limit:10, offset:0}), {agents:mine, next_offset:null}, who);
}
console.log('PASS vault_access status and agents: own data only, write and read tokens');

// vault_health
for (const who of ['admin', 'adminRead']) {
    const health = (action, args = {}) => ok(ADMIN, who, 'vault_health', {action, ...args});
    const checks = await health('checks');
    assert.equal(checks.server_sharing, true);
    assert.equal(checks.checks.length, 10);
    assert.equal(checks.checks.find(c => c.name === 'post_quantum').ok, true);
    assert.equal(checks.checks.find(c => c.name === 'https').ok, false);
    const policy = await health('policy');
    assert.equal(policy.recovery_policy, 'none');
    assert.equal(Object.keys(policy).length, 9);
    assert.deepEqual(await health('at_risk'), {entries:[{entry_id:ids.risk, owner_id:ids.owner, reason:'no_successor'}], next_offset:null});
    assert.deepEqual(await health('orphans', {limit:50}), {entries:[{entry_id:ids.orphan, old_owner_id:ids.gone, consumers:['CveHunter'], can_claim:false}], next_offset:null});
    const faults = await health('integrity');
    assert.deepEqual([faults.count, faults.objects.length, faults.truncated], [1, 1, false]);
    assert.deepEqual([faults.objects[0].object_type, faults.objects[0].object_id], ['entry', ids.risk]);
}
for (const who of ['owner', 'agent', 'manager', 'admin', 'ownerRead']) {
    await refused('/mcp', who, 'vault_health', {action:'checks'}, /unknown tool/i);
}
for (const who of ['owner', 'agent', 'manager', 'managerRead']) {
    await rpc(ADMIN, who, 'tools/call', {name:'vault_health', arguments:{action:'checks'}}, {status:403});
}
console.log('PASS vault_health: five actions for an admin with either scope, unknown on /mcp, 403 for everyone else');

// A valid vault key changes nothing.
const key = {headers:{'X-Kanboard-Vault-Key':vaultKey}};
for (const [path, who, name, action] of [['/mcp', 'agent', 'vault_access', 'status'], ['/mcp', 'agent', 'vault_access', 'agents'],
    ['/mcp', 'owner', 'vault_access', 'agents'], ...['checks', 'policy', 'at_risk', 'orphans', 'integrity'].map(a => [ADMIN, 'admin', 'vault_health', a])]) {
    assert.deepEqual(await ok(path, who, name, {action}, key), await ok(path, who, name, {action}), `${name} ${action}`);
}
console.log('PASS the same answers with and without a valid vault key');

// Another plugin naming getVaultSecret.
const rogue = (await listed('/mcp', 'agent')).some(t => t.name === 'rogue_secret');
if (rogue) {
    const reply = await call('/mcp', 'agent', 'rogue_secret', {action:'read', entry_id:ids.risk, field:'password'}, key);
    const text = reply.error?.message ?? reply.result.content[0].text;
    assert.match(text, /not_agent/);
    console.log('PASS a provider naming getVaultSecret loads, and answers not_agent with a valid vault key');
} else {
    await refused('/mcp', 'agent', 'rogue_secret', {action:'read', entry_id:ids.risk, field:'password'}, /unknown tool/i);
    console.log('PASS a provider naming getVaultSecret is refused at load');
}

assert.deepEqual(vaultState(), before);
console.log('PASS no Vault table and no setting changed');

// The agent API still serves scripts: checked last, because it writes an audit row and its reply holds the secret.
const api = await fetch(origin + '/jsonrpc.php', {
    method:'POST', headers:{Authorization:'Basic ' + Buffer.from('owner.codex:' + apiToken).toString('base64'), 'Content-Type':'application/json', ...key.headers},
    body:JSON.stringify({jsonrpc:'2.0', id:1, method:'getVaultSecret', params:{entry_id:ids.risk, field:'password'}})
});
const answer = await api.text();
assert.ok(answer.includes(password), 'JSON-RPC getVaultSecret returns the password: ' + (JSON.parse(answer).result?.reason ?? 'no reason'));
console.log('PASS JSON-RPC getVaultSecret still works with the API token and the vault key');

// Nothing planted may be in a reply, the database, or the container log with Kanboard's debug lines.
const replies = bodies.join('\n');
const database = execFileSync('docker', ['exec', container, 'sh', '-c', 'cat /var/www/app/data/db.sqlite*'], {encoding:'latin1', maxBuffer:1 << 28});
const output = spawnSync('docker', ['logs', container], {encoding:'utf8', maxBuffer:1 << 28});
const searched = {replies, database, log:output.stdout + output.stderr};
// Each text holds what it must if it is the real one, or an empty read would pass.
for (const [where, marker] of Object.entries({replies:'owner.codex', database:'vault_access', log:'[debug]'})) {
    assert.ok(searched[where].toLowerCase().includes(marker), `${where} is not the real text: no ${marker}`);
}
for (const [where, text] of Object.entries(searched)) {
    canaries.forEach((canary, i) => assert.ok(!text.toLowerCase().includes(canary.toLowerCase()), `${where} holds canary #${i}`));
}
for (const hidden of ['server.key', '/var/www', '198.51.100.', 'kbmcp_']) assert.ok(!replies.includes(hidden), `a reply holds ${hidden}`);
console.log(`PASS ${canaries.length} planted secrets: none in ${bodies.length} replies, the database or the debug log`);

for (const tool of (await listed(ADMIN, 'admin')).filter(t => OURS.includes(t.name))) {
    assert.ok(tool.title ?? tool.annotations?.title, `${tool.name} has no title`);
}
console.log('PASS both tools have a title');

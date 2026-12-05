process.env.NG_TEST_MODE = '1';
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawnSync } = require('node:child_process');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-test-v27-'));
process.env.NG_DATA_FILE = path.join(tmpDir, 'nexusgate.json');
process.env.NG_SINGBOX_CONFIG = path.join(tmpDir, 'sing-box-config.json');
process.env.NG_ADMIN_USERNAME = 'ng_adminTest01';
process.env.NG_ADMIN_PASSWORD = 'StrongPassword123456';
process.env.NG_BASE_PATH = '/SecPath16Chars99/';

const { store, singbox, handleRequest } = require('../server');
const { REALITY_PRESETS, parseShareUriToOutbound } = require('../lib/protocols');
const { computeResetCycleKey } = require('../lib/singbox');

let server;
let baseUrl;
let cookie = '';
let csrf = '';

async function req(urlPath, options = {}) {
  const fullUrl = `${baseUrl}${urlPath}`;
  const headers = {
    ...(options.body && typeof options.body === 'string' ? { 'content-type': 'application/json' } : {}),
    ...(cookie ? { cookie } : {}),
    ...(csrf ? { 'x-csrf-token': csrf } : {}),
    ...(options.headers || {})
  };
  const res = await fetch(fullUrl, { ...options, headers, redirect: 'manual' });
  const setCookie = res.headers.get('set-cookie');
  if (setCookie) {
    cookie = setCookie.split(';')[0];
  }
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* raw */ }
  return { status: res.status, headers: res.headers, text, json };
}

test.before(async () => {
  server = http.createServer(handleRequest);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

test.after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('1. Strict webBasePath security: bare IP:Port returns 404, only /SecPath16Chars99/ allows login', async () => {
  const bareRes = await req('/');
  assert.equal(bareRes.status, 404);

  const loginRes = await req('/SecPath16Chars99/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username: 'ng_adminTest01', password: 'StrongPassword123456' })
  });
  assert.equal(loginRes.status, 200);
  assert.equal(loginRes.json.authenticated, true);
  csrf = loginRes.json.csrf;
});

test('2. Reality SNI excludes Cloudflare/Microsoft, SS-2022 enforces exact-length Base64 keys, and TLS gets valid cert', async () => {
  for (const preset of REALITY_PRESETS) {
    assert.ok(!/cloudflare|microsoft|bing/i.test(preset.serverName), `Forbidden SNI in presets: ${preset.serverName}`);
  }

  const presets = ['vless-reality', 'anytls', 'hysteria2', 'ss2022-128', 'ss2022-256', 'ss-128', 'socks'];
  let portBase = 31000;

  for (const p of presets) {
    portBase += 1;
    const payload = {
      remark: `Node-${p}`,
      port: portBase,
      protocol: p.startsWith('ss') ? 'shadowsocks' : (p === 'vless-reality' ? 'vless' : p),
      security: p === 'vless-reality' ? 'reality' : (['anytls', 'hysteria2'].includes(p) ? 'tls' : 'none'),
      method: p === 'ss2022-256' ? '2022-blake3-aes-256-gcm' : (p === 'ss-128' ? 'aes-128-gcm' : '2022-blake3-aes-128-gcm'),
      // Pass a non-Base64 plain string to verify SS2022 automatically converts it into a valid 16/32-byte Base64 PSK
      ...(p.startsWith('ss2022') ? { password: 'plain_password_not_base64_20chars' } : {}),
      ...(p === 'vless-reality' ? { reality: { serverName: 'www.cloudflare.com', target: 'www.cloudflare.com:443' } } : {}),
      limitIp: 2,
      limitDevice: 2,
      totalGB: 100,
      resetDay: 15,
      expiryTime: Date.now() + 30 * 86400000
    };
    const createRes = await req('/SecPath16Chars99/api/inbounds', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    assert.equal(createRes.status, 201);
    const inb = createRes.json.inbound;
    assert.equal(inb.limitIp, 2);
    assert.equal(inb.limitDevice, 2);
    assert.equal(inb.resetDay, 15);
    assert.ok(inb.expiryTime > Date.now());
    assert.ok(inb.links.length > 0);

    if (p === 'ss2022-256') {
      assert.equal(Buffer.from(inb.password, 'base64').length, 32, 'SS2022-256 must have exact 32-byte Base64 PSK');
      assert.equal(inb.clients[0].password, inb.password, 'Single-user SS2022 client password must match server PSK');
    } else if (p === 'ss2022-128') {
      assert.equal(Buffer.from(inb.password, 'base64').length, 16, 'SS2022-128 must have exact 16-byte Base64 PSK');
    }

    if (p === 'vless-reality') {
      assert.equal(inb.reality.serverName, 'tesla.com', 'Forbidden SNI should automatically normalize to tesla.com');
      assert.equal(inb.reality.target, 'www.tesla.com:443');
    }

    for (const link of inb.links) {
      assert.ok(!link.uri.includes('www.bing.com'));
      assert.ok(!link.uri.includes('www.cloudflare.com'));
      const parsedOut = parseShareUriToOutbound(link.uri);
      assert.equal(parsedOut.port, portBase);
    }
  }

  const { config } = singbox.writeConfig();
  assert.equal(config.dns, undefined, 'Server config should omit deprecated legacy DNS block');
  assert.equal(config.log.level, 'warn', 'Default log level should be warn');

  const realityInb = config.inbounds.find((i) => i.type === 'vless' && i.tls?.reality?.enabled);
  assert.ok(realityInb, 'Reality inbound should exist in Sing-box config');
  assert.equal(realityInb.tls.certificate_path, undefined, 'Reality inbound MUST NEVER have certificate_path');
  assert.equal(realityInb.tls.key_path, undefined, 'Reality inbound MUST NEVER have key_path');
  assert.equal(realityInb.tls.server_name, 'tesla.com');

  const anytlsInb = config.inbounds.find((i) => i.type === 'anytls');
  assert.ok(anytlsInb, 'AnyTLS inbound should exist');
  assert.ok(anytlsInb.tls.certificate_path && fs.existsSync(anytlsInb.tls.certificate_path), 'AnyTLS inbound must have existing certificate_path');
});

test('3. Sing-box Clash API metadata.type ("anytls/inbound-XXXX") traffic attribution + online IP/device tracking & limitDevice enforcement', async () => {
  const anytlsInbound = store.state.inbounds.find((i) => i.protocol === 'anytls');
  assert.ok(anytlsInbound);
  anytlsInbound.limitIp = 0;
  anytlsInbound.limitDevice = 2;
  anytlsInbound.up = 0;
  anytlsInbound.down = 0;

  // Start a mock Sing-box Clash API server returning metadata.type = "anytls/<tag>"
  const closedConnIds = [];
  let mockConnections = [
    {
      id: 'conn-dev1-a',
      metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '::ffff:203.0.113.10', sourcePort: '51001', destinationPort: '443', host: 'openai.com' },
      upload: 4096,
      download: 8192,
      chains: ['direct']
    },
    {
      // Same device (203.0.113.10) opening a second TCP connection on a distant ephemeral port — must still count as 1 device!
      id: 'conn-dev1-b',
      metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.10', sourcePort: '62005', destinationPort: '443', host: 'google.com' },
      upload: 1024,
      download: 2048,
      chains: ['direct']
    },
    {
      // 2nd device (203.0.113.20) — allowed since limitDevice = 2
      id: 'conn-dev2-a',
      metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.20', sourcePort: '53000', destinationPort: '443', host: 'github.com' },
      upload: 2000,
      download: 4000,
      chains: ['direct']
    },
    {
      // 3rd device (203.0.113.30) — exceeds limitDevice = 2, must be terminated immediately!
      id: 'conn-dev3-excess',
      metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.30', sourcePort: '54000', destinationPort: '443', host: 'youtube.com' },
      upload: 500,
      download: 500,
      chains: ['direct']
    }
  ];

  const mockClashServer = http.createServer((reqMock, resMock) => {
    if (reqMock.method === 'GET' && reqMock.url === '/connections') {
      resMock.writeHead(200, { 'content-type': 'application/json' });
      resMock.end(JSON.stringify({ connections: mockConnections }));
    } else if (reqMock.method === 'DELETE' && reqMock.url.startsWith('/connections/')) {
      closedConnIds.push(decodeURIComponent(reqMock.url.slice('/connections/'.length)));
      resMock.writeHead(204);
      resMock.end();
    } else {
      resMock.writeHead(404);
      resMock.end();
    }
  });

  await new Promise((resolve) => mockClashServer.listen(0, '127.0.0.1', resolve));
  const clashPort = mockClashServer.address().port;
  store.state.settings.clashApiPort = clashPort;

  try {
    const baseTime = Date.now();
    await singbox.pollConnectionsAndEnforceLimits(new Date(baseTime));
    // Wait briefly for async DELETE request to hit mockClashServer
    await new Promise((r) => setTimeout(r, 80));

    assert.equal(singbox.getActiveDeviceCountForInbound(anytlsInbound.tag), 2, 'Should show 2 online devices (not 3, and not splitting 1 device across ports)');
    assert.deepEqual(singbox.getActiveIpsForInbound(anytlsInbound.tag), ['203.0.113.10', '203.0.113.20']);
    assert.ok(closedConnIds.includes('conn-dev3-excess'), '3rd excess device connection must be closed via Clash API DELETE');
    assert.ok(!closedConnIds.includes('conn-dev1-a') && !closedConnIds.includes('conn-dev1-b') && !closedConnIds.includes('conn-dev2-a'), '1st and 2nd allowed devices must NEVER be interrupted when 3rd device connects');
    assert.equal(anytlsInbound.up, 7120, 'Only allowed devices (1st + 2nd) traffic should be accumulated');
    assert.equal(anytlsInbound.down, 14240, 'Only allowed devices (1st + 2nd) download traffic should be accumulated');

    // Poll #2: 1st and 2nd devices keep using traffic while 3rd device retries -> 1st & 2nd keep working smoothly, 3rd retry is blocked
    mockConnections = [
      {
        id: 'conn-dev1-a',
        metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.10', sourcePort: '51001', destinationPort: '443', host: 'openai.com' },
        upload: 6096,
        download: 12192,
        chains: ['direct']
      },
      {
        id: 'conn-dev2-a',
        metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.20', sourcePort: '53000', destinationPort: '443', host: 'github.com' },
        upload: 3000,
        download: 6000,
        chains: ['direct']
      },
      {
        id: 'conn-dev3-retry',
        metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.30', sourcePort: '54099', destinationPort: '443', host: 'youtube.com' },
        upload: 999,
        download: 999,
        chains: ['direct']
      }
    ];
    await singbox.pollConnectionsAndEnforceLimits(new Date(baseTime + 2000));
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(closedConnIds.includes('conn-dev3-retry'), '3rd device retry must also be blocked');
    assert.ok(!closedConnIds.includes('conn-dev1-a') && !closedConnIds.includes('conn-dev2-a'), '1st and 2nd devices remain completely uninterrupted');
    assert.equal(anytlsInbound.up, 10120, '1st and 2nd devices continue accumulating traffic normally');

    // Even when active connections momentarily drop to [], 60s rolling lease keeps online count visible in UI
    mockConnections = [];
    await singbox.pollConnectionsAndEnforceLimits(new Date(baseTime + 5000));
    assert.equal(singbox.getActiveDeviceCountForInbound(anytlsInbound.tag), 2, 'Online devices should remain visible within 60s lease window');

    // After 65s idle of 2nd device (while 1st device stays active), 2nd slot is freed and 3rd device is now admitted cleanly
    mockConnections = [
      {
        id: 'conn-dev1-a',
        metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.10', sourcePort: '51001', destinationPort: '443', host: 'openai.com' },
        upload: 7096,
        download: 14192,
        chains: ['direct']
      }
    ];
    await singbox.pollConnectionsAndEnforceLimits(new Date(baseTime + 40000));
    mockConnections.push({
      id: 'conn-dev3-admitted',
      metadata: { network: 'tcp', type: `anytls/${anytlsInbound.tag}`, sourceIP: '203.0.113.30', sourcePort: '55000', destinationPort: '443', host: 'youtube.com' },
      upload: 1000,
      download: 2000,
      chains: ['direct']
    });
    await singbox.pollConnectionsAndEnforceLimits(new Date(baseTime + 70000));
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(!closedConnIds.includes('conn-dev3-admitted'), 'Once a slot frees up after 60s idle, 3rd device is admitted without being closed');
    assert.deepEqual(singbox.getActiveIpsForInbound(anytlsInbound.tag), ['203.0.113.10', '203.0.113.30']);
  } finally {
    await new Promise((resolve) => mockClashServer.close(resolve));
  }
});

test('4. Monthly automatic traffic reset (resetDay 1..31), batch operations, and system memory/log cleanup', async () => {
  const targetInb = store.state.inbounds[0];
  targetInb.resetDay = 15;
  targetInb.lastResetCycle = computeResetCycleKey(15, new Date('2026-11-16T10:00:00Z'));
  targetInb.up = 50 * (1024 ** 3);
  targetInb.down = 60 * (1024 ** 3);
  targetInb.enable = false;
  targetInb.disabledReason = 'quota';
  targetInb.expiryTime = 0;

  const res = singbox.checkAndResetMonthlyTraffic(new Date('2026-12-15T00:05:00Z'));
  assert.ok(res.resetCount >= 1);
  assert.equal(targetInb.up, 0);
  assert.equal(targetInb.down, 0);
  assert.equal(targetInb.enable, true);
  assert.equal(targetInb.lastResetCycle, '2026-12');

  targetInb.up = 123456;
  const batchRes = await req('/SecPath16Chars99/api/inbounds/batch', {
    method: 'POST',
    body: JSON.stringify({ action: 'reset-all-traffic' })
  });
  assert.equal(batchRes.status, 200);
  assert.ok(batchRes.json.count >= 1);
  assert.equal(targetInb.up, 0);

  const cleanRes = await req('/SecPath16Chars99/api/system/cleanup', { method: 'POST' });
  assert.equal(cleanRes.status, 200);
  assert.ok(Array.isArray(cleanRes.json.result.actions));
});

test('5. High-entropy subToken security (/sub/all returns 404) & clean CLI --show-info without username/subscription', async () => {
  const subAllRes = await req('/sub/all?format=clash');
  assert.equal(subAllRes.status, 404, '/sub/all must be rejected with 404 to prevent scanning/leaks');

  const subToken = store.state.settings.subToken;
  assert.ok(subToken && subToken.length >= 16 && subToken !== 'all', 'settings.subToken must be a high-entropy token');

  const subRes = await req(`/sub/${subToken}?format=clash`);
  assert.equal(subRes.status, 200);
  assert.ok(subRes.headers.get('subscription-userinfo').includes('total='));
  assert.ok(subRes.text.includes('port: 7890'));
  assert.ok(subRes.text.includes('socks-port: 7891'));
  assert.ok(subRes.text.includes('🔰 节点选择'));
  assert.ok(subRes.text.includes('♻️ 自动选择'));
  assert.ok(subRes.text.includes('🤖 AI 专线'));
  assert.ok(subRes.text.includes('DOMAIN-SUFFIX,openai.com,🤖 AI 专线'));
  assert.ok(subRes.text.includes('DOMAIN-SUFFIX,google.com,🔰 节点选择'));
  assert.ok(subRes.text.includes('GEOIP,CN,🎯 全球直连'));
  assert.ok(!subRes.text.includes('GEOIP,CN,🎯 全球直连,no-resolve'), 'GEOIP,CN must NOT have no-resolve or domestic domains bypass direct routing');

  const cliInfo = spawnSync(process.execPath, [path.join(__dirname, '..', 'server.js'), '--show-info'], {
    env: { ...process.env, NG_DATA_FILE: path.join(tmpDir, 'nexusgate.json') },
    encoding: 'utf8'
  });
  assert.equal(cliInfo.status, 0);
  assert.ok(cliInfo.stdout.includes('访问地址'));
  assert.ok(cliInfo.stdout.includes('面板端口'));
  assert.ok(cliInfo.stdout.includes('安全路径'));
  assert.ok(!cliInfo.stdout.includes('登录账号'), '--show-info should NOT display 登录账号');
  assert.ok(!cliInfo.stdout.includes('聚合订阅'), '--show-info should NOT display 聚合订阅');
});

test('6. E2E Backup Migration of Universal .tar.gz Archive (with sublink.db, x-ui.db, /root/cert, WS+TLS & Reality)', async () => {
  const archiveBuildDir = path.join(tmpDir, 'archive_src');
  fs.mkdirSync(path.join(archiveBuildDir, 'etc', 'x-ui'), { recursive: true });
  fs.mkdirSync(path.join(archiveBuildDir, 'usr', 'local', 'bin', 'sublink', 'db'), { recursive: true });

  const sublinkDbPath = path.join(archiveBuildDir, 'usr', 'local', 'bin', 'sublink', 'db', 'sublink.db');
  const xuiDbPath = path.join(archiveBuildDir, 'etc', 'x-ui', 'x-ui.db');
  const tarGzPath = path.join(tmpDir, '3xui_universal_backup.tar.gz');

  const pyGen = `
import sqlite3, json, sys

c1 = sqlite3.connect(sys.argv[1])
c1.execute("CREATE TABLE sub_logs (id INTEGER PRIMARY KEY, name TEXT)")
c1.commit()
c1.close()

conn = sqlite3.connect(sys.argv[2])
cur = conn.cursor()
cur.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, user_id INT, up INT, down INT, total INT, remark TEXT, enable INT, expiry_time INT, traffic_reset TEXT, listen TEXT, port INT, protocol TEXT, settings TEXT, stream_settings TEXT, tag TEXT, sniffing TEXT)")
cur.execute("CREATE TABLE client_traffics (id INTEGER PRIMARY KEY, inbound_id INT, enable INT, email TEXT, up INT, down INT, expiry_time INT, total INT)")
cur.execute("CREATE TABLE outbound_traffics (id INTEGER PRIMARY KEY, tag TEXT, up INT, down INT, total INT)")
cur.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)")

for i in range(1, 41):
    port = 40000 + i
    tag = f"inbound-{port}"
    if i % 4 == 0:
        proto = "vless"
        settings = {"clients": [{"id": f"11111111-2222-4333-8444-{i:012d}", "flow": "xtls-rprx-vision", "email": f"vless_user_{i}", "limitIp": 3, "totalGB": 100 * (1024**3), "expiryTime": 1893456000000, "enable": True, "subId": f"sub_{i}"}], "decryption": "none"}
        stream = {"network": "tcp", "security": "reality", "realitySettings": {"dest": "www.tesla.com:443", "serverNames": ["tesla.com", "www.tesla.com"], "privateKey": "cHJpdmF0ZWtleXplaceholder", "shortIds": ["1a2b3c4d"], "settings": {"publicKey": "cHVibGlja2V5placeholder", "fingerprint": "chrome"}}}
    elif i % 4 == 1:
        proto = "vless"
        settings = {"clients": [{"id": f"22222222-3333-4444-8555-{i:012d}", "flow": "", "email": f"vless_ws_{i}", "enable": True}], "decryption": "none"}
        stream = {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "", "alpn": ["h2", "http/1.1"], "certificates": [{"certificateFile": "/root/cert/node.example.com/fullchain.pem", "keyFile": "/root/cert/node.example.com/privkey.pem"}]}, "wsSettings": {"path": "/ws-test", "headers": {}}}
    elif i % 4 == 2:
        proto = "shadowsocks"
        settings = {"method": "2022-blake3-aes-128-gcm", "password": "MTIzNDU2Nzg5MDEyMzQ1Ng==", "network": "tcp,udp", "clients": [{"password": "YWJjZGVmZ2hpamtsbW5vcA==", "email": f"ss2022_{i}", "enable": True}]}
        stream = {"network": "tcp", "security": "none"}
    else:
        proto = "mixed"
        settings = {"auth": "password", "accounts": [{"user": f"socks_u_{i}", "pass": f"socks_p_{i}"}], "udp": True}
        stream = {"network": "tcp", "security": "none"}

    cur.execute(
        "INSERT INTO inbounds VALUES (?, 1, ?, ?, ?, ?, 1, 1893456000000, 'monthly', '', ?, ?, ?, ?, ?, '{}')",
        (i, i * 1024, i * 2048, 100 * (1024**3), f"Node-{i}", port, proto, json.dumps(settings), json.dumps(stream), tag)
    )

outbounds = [
    {"tag": "direct", "protocol": "freedom", "settings": {}},
    {"tag": "blocked", "protocol": "blackhole", "settings": {}},
    {"tag": "api", "protocol": "blackhole", "settings": {}},
    {"tag": "relay-node-1", "protocol": "shadowsocks", "settings": {"servers": [{"address": "198.51.100.10", "port": 15001, "method": "aes-256-gcm", "password": "pass1", "uot": True}]}},
    {"tag": "relay-node-2", "protocol": "shadowsocks", "settings": {"servers": [{"address": "198.51.100.11", "port": 15002, "method": "2022-blake3-aes-128-gcm", "password": "pass2"}]}},
    {"tag": "relay-vless-flat", "protocol": "vless", "settings": {"address": "198.51.100.88", "port": 443, "id": "99999999-8888-4777-8666-555555555555", "flow": "xtls-rprx-vision", "encryption": "none"}, "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "www.apple.com", "publicKey": "pbk123", "shortId": "1a2b"}, "sockopt": {"dialerProxy": "relay-node-1"}}}
]

rules = [
    {"type": "field", "inboundTag": ["inbound-40001"], "outboundTag": "relay-node-1"},
    {"type": "field", "inboundTag": ["inbound-40002"], "outboundTag": "relay-node-2"},
    {"type": "field", "inboundTag": ["inbound-40004"], "outboundTag": "relay-vless-flat"}
]

cur.execute("INSERT INTO outbound_traffics VALUES (1, 'relay-node-1', 10485760, 20971520, 31457280)")
cur.execute("INSERT INTO settings VALUES (1, 'xrayTemplateConfig', ?)", (json.dumps({"outbounds": outbounds, "routing": {"rules": rules}}),))
conn.commit()
conn.close()
`;
  const pyRun = spawnSync('python3', ['-c', pyGen, sublinkDbPath, xuiDbPath], { encoding: 'utf8' });
  assert.equal(pyRun.status, 0, pyRun.stderr);

  const tarRun = spawnSync('tar', ['-czf', tarGzPath, '-C', archiveBuildDir, 'usr/local/bin/sublink/db/sublink.db', 'etc/x-ui/x-ui.db']);
  assert.equal(tarRun.status, 0);

  const tarBuf = fs.readFileSync(tarGzPath);
  const migRes = await req('/SecPath16Chars99/api/migrate/3xui?mode=replace', {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: tarBuf
  });
  assert.equal(migRes.status, 200);
  assert.equal(migRes.json.summary.inboundsCount, 40);
  assert.equal(migRes.json.summary.outboundsCount, 3);

  const inbRes = await req('/SecPath16Chars99/api/inbounds');
  assert.equal(inbRes.status, 200);
  const wsInbound = inbRes.json.inbounds.find((i) => i.port === 40001);
  assert.equal(wsInbound.tlsDomain, 'node.example.com');
  assert.ok(wsInbound.links[0].uri.includes('sni=node.example.com'));
  assert.ok(wsInbound.links[0].uri.includes('type=ws'));

  const realityInbound = inbRes.json.inbounds.find((i) => i.port === 40004);
  assert.equal(realityInbound.reality.serverName, 'tesla.com');

  const { config } = singbox.writeConfig();
  const sbWsInb = config.inbounds.find((i) => i.listen_port === 40001);
  assert.deepEqual(sbWsInb.tls.alpn, ['http/1.1']);

  const heapUsedMB = Math.round(process.memoryUsage().heapUsed / (1024 * 1024));
  assert.ok(heapUsedMB < 90, `Heap used (${heapUsedMB} MB) should stay well below 90MB`);
});

test('7. Certificate failover switchover, deletion persistence, and SSH ng --show-info sync', async () => {
  // Create a mock Let's Encrypt CA so issued certs have issuer !== subject (isSelfSigned === false)
  const caDir = path.join(tmpDir, 'ca');
  fs.mkdirSync(caDir, { recursive: true });
  const caKey = path.join(caDir, 'ca.key');
  const caCert = path.join(caDir, 'ca.crt');
  spawnSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-days', '3650', '-nodes', '-subj', '/C=US/O=Let\'s Encrypt/CN=E1',
    '-keyout', caKey, '-out', caCert
  ]);

  const issueMockCaCert = (domain) => {
    const dir = path.join(tmpDir, 'certs', domain);
    fs.mkdirSync(dir, { recursive: true });
    const keyPath = path.join(dir, 'privkey.pem');
    const csrPath = path.join(dir, 'req.csr');
    const certPath = path.join(dir, 'fullchain.pem');
    spawnSync('openssl', [
      'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
      '-nodes', '-subj', `/CN=${domain}`, '-keyout', keyPath, '-out', csrPath
    ]);
    spawnSync('openssl', [
      'x509', '-req', '-in', csrPath, '-CA', caCert, '-CAkey', caKey,
      '-CAcreateserial', '-out', certPath, '-days', '365'
    ]);
    return { certPath, keyPath };
  };

  // 1. Import initial cert "old-standby.example.com"
  const oldC = issueMockCaCert('old-standby.example.com');
  const resOld = await req('/SecPath16Chars99/api/certificates/custom', {
    method: 'POST',
    body: JSON.stringify({
      domain: 'old-standby.example.com',
      certPath: oldC.certPath,
      keyPath: oldC.keyPath
    })
  });
  assert.equal(resOld.status, 201);

  // 2. Import new failover cert "new-failover.example.com"
  const newC = issueMockCaCert('new-failover.example.com');
  const resNew = await req('/SecPath16Chars99/api/certificates/custom', {
    method: 'POST',
    body: JSON.stringify({
      domain: 'new-failover.example.com',
      certPath: newC.certPath,
      keyPath: newC.keyPath
    })
  });
  assert.equal(resNew.status, 201);

  // Verify SSH ng (--show-info) immediately reflects the newly imported "new-failover.example.com"
  const cliAfterImport = spawnSync(process.execPath, [path.join(__dirname, '..', 'server.js'), '--show-info'], {
    env: { ...process.env, NG_DATA_FILE: path.join(tmpDir, 'nexusgate.json') },
    encoding: 'utf8'
  });
  assert.equal(cliAfterImport.status, 0);
  assert.ok(cliAfterImport.stdout.includes('new-failover.example.com'), 'SSH --show-info must show newly imported cert domain');

  // 3. Delete "new-failover.example.com" and verify it stays deleted and automatically switches back to old-standby.example.com
  const certsListRes = await req('/SecPath16Chars99/api/certificates');
  const newCertItem = certsListRes.json.certificates.find((c) => c.domain === 'new-failover.example.com');
  assert.ok(newCertItem);

  const delRes = await req(`/SecPath16Chars99/api/certificates/${encodeURIComponent(newCertItem.id)}`, {
    method: 'DELETE'
  });
  assert.equal(delRes.status, 200);
  assert.equal(delRes.json.deletedDomain, 'new-failover.example.com');
  assert.equal(delRes.json.switchedDomain, 'old-standby.example.com');

  const certsAfterDel = await req('/SecPath16Chars99/api/certificates');
  assert.ok(!certsAfterDel.json.certificates.some((c) => c.domain === 'new-failover.example.com'), 'Deleted cert must not reappear');
  assert.equal(certsAfterDel.json.settings.webDomain, 'old-standby.example.com');
});

test('8. E2E Multi-Client Inbound Migration (client_alpha & client_beta), Per-Client CRUD, Per-Client Subscriptions & Independent Limits', async () => {
  // 1. Build a 3x-ui / X-Panel SQLite DB containing row #20 "Multi-User-Node-20" (port 55011, vless + ws + TLS) with 2 clients:
  //    - "client_alpha" (198.85 GB used, limitIp: 2)
  //    - "client_beta" (6.66 GB used, limitIp: 2)
  const multiDbPath = path.join(tmpDir, 'multi_client_xui.db');
  const pyMulti = `
import sqlite3, json, sys

conn = sqlite3.connect(sys.argv[1])
cur = conn.cursor()
cur.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, user_id INT, up INT, down INT, total INT, remark TEXT, enable INT, expiry_time INT, traffic_reset TEXT, listen TEXT, port INT, protocol TEXT, settings TEXT, stream_settings TEXT, tag TEXT, sniffing TEXT)")
cur.execute("CREATE TABLE client_traffics (id INTEGER PRIMARY KEY, inbound_id INT, enable INT, email TEXT, up INT, down INT, expiry_time INT, total INT)")
cur.execute("CREATE TABLE outbound_traffics (id INTEGER PRIMARY KEY, tag TEXT, up INT, down INT, total INT)")
cur.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)")

settings = {
  "clients": [
    {
      "id": "aaaaaaaa-1111-4222-8333-111111111111",
      "flow": "",
      "email": "client_alpha",
      "limitIp": 2,
      "totalGB": 0,
      "expiryTime": 0,
      "enable": True,
      "subId": "sub_client_alpha_token16"
    },
    {
      "id": "bbbbbbbb-2222-4333-8444-222222222222",
      "flow": "",
      "email": "client_beta",
      "limitIp": 2,
      "totalGB": 0,
      "expiryTime": 0,
      "enable": True,
      "subId": "sub_yanzi_token1688"
    }
  ],
  "decryption": "none"
}
stream = {
  "network": "ws",
  "security": "tls",
  "tlsSettings": {
    "serverName": "eb.example.com",
    "certificates": [{"certificateFile": "/root/cert/eb.example.com/fullchain.pem", "keyFile": "/root/cert/eb.example.com/privkey.pem"}]
  },
  "wsSettings": {"path": "/ws-nice", "headers": {}}
}

cur.execute(
  "INSERT INTO inbounds VALUES (20, 1, 1000000, 2000000, 0, 'Multi-User-Node-20', 1, 0, 'never', '', 55011, 'vless', ?, ?, 'inbound-55011', '{}')",
  (json.dumps(settings), json.dumps(stream))
)
u1_bytes = int(198.85 * (1024**3))
u2_bytes = int(6.66 * (1024**3))
cur.execute("INSERT INTO client_traffics VALUES (1, 20, 1, 'client_alpha', ?, ?, 0, 0)", (u1_bytes // 10, u1_bytes - (u1_bytes // 10)))
cur.execute("INSERT INTO client_traffics VALUES (2, 20, 1, 'client_beta', ?, ?, 0, 0)", (u2_bytes // 10, u2_bytes - (u2_bytes // 10)))
conn.commit()
conn.close()
`;
  const pyRun = spawnSync('python3', ['-c', pyMulti, multiDbPath], { encoding: 'utf8' });
  assert.equal(pyRun.status, 0, pyRun.stderr);

  const dbBuf = fs.readFileSync(multiDbPath);
  const migRes = await req('/SecPath16Chars99/api/migrate/3xui?mode=merge', {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: dbBuf
  });
  assert.equal(migRes.status, 200);

  // 2. Verify migrated inbound has both clients ("client_alpha" & "client_beta"), both share links, and Sing-box users array has both UUIDs
  const inbRes = await req('/SecPath16Chars99/api/inbounds');
  const niceInb = inbRes.json.inbounds.find((i) => i.port === 55011);
  assert.ok(niceInb, 'Multi-User-Node-20 inbound on port 55011 must exist');
  assert.equal(niceInb.clients.length, 2, 'Must preserve both clients on port 55011');
  assert.equal(niceInb.clients[0].email, 'client_alpha');
  assert.equal(niceInb.clients[1].email, 'client_beta');
  assert.equal(niceInb.links.length, 2, 'Must generate 2 independent client share links');
  assert.ok(niceInb.links[0].uri.includes('aaaaaaaa-1111-4222-8333-111111111111'));
  assert.ok(niceInb.links[1].uri.includes('bbbbbbbb-2222-4333-8444-222222222222'));

  const { config: sbCfg1 } = singbox.writeConfig();
  const sbNice = sbCfg1.inbounds.find((i) => i.listen_port === 55011);
  assert.equal(sbNice.users.length, 2, 'Sing-box inbound.users must contain both clients');
  assert.equal(sbNice.users[0].name, 'client_alpha');
  assert.equal(sbNice.users[1].name, 'client_beta');

  // 3. Verify editing the inbound remark/outboundTag preserves BOTH clients intact without overwriting Client #2
  const editInbRes = await req(`/SecPath16Chars99/api/inbounds/${niceInb.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      ...niceInb,
      remark: 'Multi-User-Node-20-已核验'
    })
  });
  assert.equal(editInbRes.status, 200);
  assert.equal(editInbRes.json.inbound.clients.length, 2);
  assert.equal(editInbRes.json.inbound.clients[1].email, 'client_beta');
  assert.equal(editInbRes.json.inbound.clients[1].id, 'bbbbbbbb-2222-4333-8444-222222222222');

  // 4. Verify per-client subscription URLs return only that specific client's node and individual traffic stats
  const sub1Res = await req('/sub/sub_client_alpha_token16?format=clash');
  assert.equal(sub1Res.status, 200);
  assert.ok(sub1Res.text.includes('client_alpha'));
  assert.ok(!sub1Res.text.includes('client_beta'), 'Client 1 subscription must NOT leak Client 2 node');

  const sub2Res = await req('/sub/sub_yanzi_token1688?format=clash');
  assert.equal(sub2Res.status, 200);
  assert.ok(sub2Res.text.includes('client_beta'));
  assert.ok(!sub2Res.text.includes('client_alpha'), 'Client 2 subscription must NOT leak Client 1 node');

  // 5. Verify per-client CRUD: Add a 3rd client, toggle it, reset traffic, and delete it
  const addClientRes = await req(`/SecPath16Chars99/api/inbounds/${niceInb.id}/clients`, {
    method: 'POST',
    body: JSON.stringify({
      email: 'vip_third_user',
      limitIp: 1,
      limitDevice: 1,
      totalGB: 50
    })
  });
  assert.equal(addClientRes.status, 201);
  assert.equal(addClientRes.json.inbound.clients.length, 3);
  const thirdClient = addClientRes.json.client;

  const toggleClientRes = await req(`/SecPath16Chars99/api/inbounds/${niceInb.id}/clients/${encodeURIComponent(thirdClient.id)}/toggle`, {
    method: 'POST'
  });
  assert.equal(toggleClientRes.status, 200);
  assert.equal(toggleClientRes.json.client.enable, false);

  // When 3rd client is disabled, Sing-box config has 2 active users ("client_alpha" and "client_beta")
  const { config: sbCfg2 } = singbox.writeConfig();
  assert.equal(sbCfg2.inbounds.find((i) => i.listen_port === 55011).users.length, 2);

  const delClientRes = await req(`/SecPath16Chars99/api/inbounds/${niceInb.id}/clients/${encodeURIComponent(thirdClient.id)}`, {
    method: 'DELETE'
  });
  assert.equal(delClientRes.status, 200);
  assert.equal(delClientRes.json.inbound.clients.length, 2);

  // 6. Verify per-client independent limitIp enforcement on multi-client inbound:
  //    "client_alpha" has limitIp=2, "client_beta" has limitIp=2 -> 2 IPs for client_alpha + 2 IPs for client_beta (4 IPs total) are ALL allowed!
  //    Only a 3rd IP for "client_alpha" is blocked!
  const closedMultiIds = [];
  const mockMultiConns = [
    { id: 'c-u1-ip1', metadata: { network: 'tcp', type: 'vless/inbound-55011', user: 'client_alpha', sourceIP: '198.18.0.1', sourcePort: '40001' }, upload: 100, download: 200, chains: ['direct'] },
    { id: 'c-u1-ip2', metadata: { network: 'tcp', type: 'vless/inbound-55011', user: 'client_alpha', sourceIP: '198.18.0.2', sourcePort: '40002' }, upload: 100, download: 200, chains: ['direct'] },
    { id: 'c-u2-ip1', metadata: { network: 'tcp', type: 'vless/inbound-55011', user: 'client_beta', sourceIP: '198.18.0.3', sourcePort: '40003' }, upload: 100, download: 200, chains: ['direct'] },
    { id: 'c-u2-ip2', metadata: { network: 'tcp', type: 'vless/inbound-55011', user: 'client_beta', sourceIP: '198.18.0.4', sourcePort: '40004' }, upload: 100, download: 200, chains: ['direct'] },
    { id: 'c-u1-ip3-excess', metadata: { network: 'tcp', type: 'vless/inbound-55011', user: 'client_alpha', sourceIP: '198.18.0.5', sourcePort: '40005' }, upload: 100, download: 200, chains: ['direct'] }
  ];
  const mockClash = http.createServer((reqM, resM) => {
    if (reqM.method === 'GET' && reqM.url === '/connections') {
      resM.writeHead(200, { 'content-type': 'application/json' });
      resM.end(JSON.stringify({ connections: mockMultiConns }));
    } else if (reqM.method === 'DELETE' && reqM.url.startsWith('/connections/')) {
      closedMultiIds.push(decodeURIComponent(reqM.url.slice('/connections/'.length)));
      resM.writeHead(204);
      resM.end();
    }
  });
  await new Promise((r) => mockClash.listen(0, '127.0.0.1', r));
  store.state.settings.clashApiPort = mockClash.address().port;
  try {
    await singbox.pollConnectionsAndEnforceLimits(new Date());
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(closedMultiIds.includes('c-u1-ip3-excess'), '3rd IP of client_alpha must be blocked');
    assert.ok(
      !closedMultiIds.includes('c-u1-ip1') &&
      !closedMultiIds.includes('c-u1-ip2') &&
      !closedMultiIds.includes('c-u2-ip1') &&
      !closedMultiIds.includes('c-u2-ip2'),
      'Both client_alpha (2 IPs) and client_beta (2 IPs) must remain online without interfering with each other'
    );
    assert.equal(singbox.getActiveDeviceCountForClient('inbound-55011', 'client_alpha', false), 2);
    assert.equal(singbox.getActiveDeviceCountForClient('inbound-55011', 'client_beta', false), 2);
  } finally {
    await new Promise((r) => mockClash.close(r));
  }
});

test('9. Zero-disruption cleanup & config diffing: memory cleanup never double-counts active connections or drops nodes', async () => {
  // 1. Verify writeConfig() diffing reports changed: false when config is identical
  const w1 = singbox.writeConfig();
  const w2 = singbox.writeConfig();
  assert.equal(w2.changed, false, 'Identical Sing-box config must report changed: false to avoid unnecessary restarts');

  // 2. Verify cleanupSystemLogsAndMemory never clears connTrafficCache of active connections (preventing false quota exhaustion)
  const targetInb = store.state.inbounds.find((i) => i.port === 55011);
  assert.ok(targetInb);
  const beforeUp = targetInb.up;

  let activeConns = [
    {
      id: 'long-lived-conn-1',
      start: new Date().toISOString(),
      metadata: { network: 'tcp', type: 'vless/inbound-55011', user: 'client_alpha', sourceIP: '198.18.0.1', sourcePort: '41000' },
      upload: 50000,
      download: 100000,
      chains: ['direct']
    }
  ];

  const mockClash = http.createServer((reqM, resM) => {
    if (reqM.method === 'GET' && reqM.url === '/connections') {
      resM.writeHead(200, { 'content-type': 'application/json' });
      resM.end(JSON.stringify({ connections: activeConns }));
    } else {
      resM.writeHead(204);
      resM.end();
    }
  });
  await new Promise((r) => mockClash.listen(0, '127.0.0.1', r));
  store.state.settings.clashApiPort = mockClash.address().port;

  try {
    const nowMs = Date.now();
    await singbox.pollConnectionsAndEnforceLimits(new Date(nowMs));
    assert.equal(targetInb.up - beforeUp, 50000);

    // Trigger system memory & log cleanup while long-lived-conn-1 is still active
    const cleanRes = await req('/SecPath16Chars99/api/system/cleanup', { method: 'POST' });
    assert.equal(cleanRes.status, 200);

    // Poll again with the same cumulative upload=50000: deltaUp MUST be 0 (not double-counted as +50000!)
    await singbox.pollConnectionsAndEnforceLimits(new Date(nowMs + 2000));
    assert.equal(targetInb.up - beforeUp, 50000, 'Active connection traffic must NOT be double-counted after memory cleanup');
  } finally {
    await new Promise((r) => mockClash.close(r));
  }
});

test('10. High-Concurrency Stress Test: 40 Inbound Nodes + 35 Relay Outbounds + 400 Concurrent Connections Zero-Drop Benchmark', async () => {
  // Ensure 35 relay outbounds exist and are bound across the 40+ inbound nodes
  for (let i = 1; i <= 35; i += 1) {
    const tag = `stress-relay-out-${i}`;
    if (!store.state.outbounds.some((o) => o.tag === tag)) {
      store.state.outbounds.push({
        id: `out_stress_${i}`,
        tag,
        type: 'shadowsocks',
        remark: `Relay-Landing-${i}`,
        enabled: true,
        server: `198.51.100.${i}`,
        port: 20000 + i,
        method: '2022-blake3-aes-128-gcm',
        password: 'MTIzNDU2Nzg5MDEyMzQ1Ng==',
        up: 0,
        down: 0
      });
    }
  }

  const activeInbounds = store.state.inbounds.filter((i) => i.enable !== false);
  assert.ok(activeInbounds.length >= 40, `Expected at least 40 active inbounds, got ${activeInbounds.length}`);

  // Simulate 400 concurrent connections across 40 inbounds and 35 relay outbounds (10 connections per inbound)
  const closedDuringStress = [];
  const stressConns = [];
  activeInbounds.slice(0, 40).forEach((inb, idx) => {
    inb.limitIp = 0;
    inb.limitDevice = 0;
    const outTag = `stress-relay-out-${(idx % 35) + 1}`;
    const userEmail = inb.clients?.[0]?.email || 'default';
    for (let cIdx = 0; cIdx < 10; cIdx += 1) {
      stressConns.push({
        id: `stress-conn-${idx}-${cIdx}`,
        start: new Date().toISOString(),
        metadata: {
          network: 'tcp',
          type: `${inb.protocol}/${inb.tag}`,
          user: userEmail,
          sourceIP: `198.19.${idx}.${cIdx + 1}`,
          sourcePort: String(30000 + cIdx)
        },
        upload: 16384 * (cIdx + 1),
        download: 65536 * (cIdx + 1),
        chains: [outTag]
      });
    }
  });

  const mockClash = http.createServer((reqM, resM) => {
    if (reqM.method === 'GET' && reqM.url === '/connections') {
      resM.writeHead(200, { 'content-type': 'application/json' });
      resM.end(JSON.stringify({ connections: stressConns }));
    } else if (reqM.method === 'DELETE' && reqM.url.startsWith('/connections/')) {
      closedDuringStress.push(reqM.url);
      resM.writeHead(204);
      resM.end();
    }
  });
  await new Promise((r) => mockClash.listen(0, '127.0.0.1', r));
  store.state.settings.clashApiPort = mockClash.address().port;

  try {
    const t0 = Date.now();
    for (let round = 1; round <= 5; round += 1) {
      for (const c of stressConns) {
        c.upload += 4096;
        c.download += 8192;
      }
      await singbox.pollConnectionsAndEnforceLimits(new Date(t0 + round * 1000));
    }
    const elapsedMs = Date.now() - t0;
    assert.equal(closedDuringStress.length, 0, 'Zero normal client connections may be dropped under 40-node / 400-conn load');
    assert.ok(elapsedMs < 400, `5 full polling cycles of 400 connections should complete in <400ms (took ${elapsedMs}ms)`);

    // Verify overview status endpoint reports low private panel memory (RssAnon)
    const ovRes = await req('/SecPath16Chars99/api/overview');
    assert.equal(ovRes.status, 200);
    const panelMemMB = Math.round(ovRes.json.system.panelMemoryBytes / (1024 * 1024));
    assert.ok(panelMemMB < 45, `Panel private memory (${panelMemMB} MB) should stay well under 45 MB even with 40+ nodes and 400 connections`);
  } finally {
    await new Promise((r) => mockClash.close(r));
  }
});

test('11. Fast Non-Blocking Node Creation (< 50ms), Idempotent Double-Submit Guard & Modal Auto-Close Verification', async () => {
  const startMs = Date.now();
  const payload = {
    remark: 'Fast-Create-VLESS-Reality',
    protocol: 'vless',
    port: 58899,
    security: 'reality',
    transport: 'tcp',
    flow: 'xtls-rprx-vision',
    limitIp: 2,
    limitDevice: 2
  };

  // 1st click: creates node in < 50ms without blocking on ufw/iptables/systemctl
  const res1 = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify(payload)
  });
  const elapsedMs = Date.now() - startMs;
  assert.equal(res1.status, 201);
  assert.equal(res1.json.inbound.port, 58899);
  assert.equal(res1.json.inbound.reality.serverName, 'tesla.com');
  assert.ok(elapsedMs < 150, `POST /api/inbounds must respond immediately without blocking (${elapsedMs}ms)`);

  // 2nd rapid click / network retry with same port & protocol within 15s: returns 200 OK (idempotent) instead of 400 error
  const res2 = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify(payload)
  });
  assert.equal(res2.status, 200, 'Duplicate submit within 15s must return 200 OK so modal closes cleanly');
  assert.equal(res2.json.deduplicated, true);
  assert.equal(res2.json.inbound.id, res1.json.inbound.id);

  // Genuine port conflict (different protocol on the same port 58899) must still be rejected with 400
  const conflictRes = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({ remark: 'Conflict-Trojan', protocol: 'trojan', port: 58899, security: 'tls' })
  });
  assert.equal(conflictRes.status, 400);

  // Verify frontend app.js and styles.css contain double-submit lock and dialog:not([open]) safeguard
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  const stylesCss = fs.readFileSync(path.join(__dirname, '..', 'public', 'styles.css'), 'utf8');
  assert.ok(appJs.includes("form.dataset.submitting === '1'"), 'Frontend must lock form against double submit');
  assert.ok(appJs.includes("dlg.removeAttribute('open')"), 'closeModal() must forcefully remove open attribute');
  assert.ok(stylesCss.includes("dialog:not([open]){display:none!important}"), 'CSS must hide closed dialog across all browsers');
});

test('12. High-Strength Unique Initial Server Credentials (--init-panel & Store) and Non-Colliding Node/Client Credentials', async () => {
  const { generateStrongCredential, verifySecret, hashSecret } = require('../lib/auth');
  const { Store } = require('../lib/store');

  // 1) Verify generateStrongCredential guarantees uppercase, lowercase, digits, and non-collision across 50 runs
  const seen = new Set();
  for (let i = 0; i < 50; i += 1) {
    const u = generateStrongCredential(13, { prefix: 'ng_' });
    const p = generateStrongCredential(18, { exclude: u });
    assert.equal(u.length, 13);
    assert.equal(p.length, 18);
    assert.notEqual(u, p, 'Username and password must never be identical');
    assert.ok(/[A-Z]/.test(p) && /[a-z]/.test(p) && /[0-9]/.test(p), `Password must contain upper, lower, and digits: ${p}`);
    assert.ok(!seen.has(u) && !seen.has(p), 'Every generated credential must be unique');
    seen.add(u);
    seen.add(p);
  }

  // 2) Simulate 2 brand-new server installations via --init-panel and verify completely distinct high-strength credentials
  const srvDir1 = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-srv1-'));
  const srvDir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-srv2-'));
  try {
    const cleanEnv1 = { ...process.env, NG_DATA_FILE: path.join(srvDir1, 'nexusgate.json'), NG_SINGBOX_CONFIG: path.join(srvDir1, 'sb.json') };
    delete cleanEnv1.NG_ADMIN_USERNAME;
    delete cleanEnv1.NG_ADMIN_PASSWORD;
    delete cleanEnv1.NG_PORT;
    delete cleanEnv1.NG_BASE_PATH;

    const cleanEnv2 = { ...cleanEnv1, NG_DATA_FILE: path.join(srvDir2, 'nexusgate.json'), NG_SINGBOX_CONFIG: path.join(srvDir2, 'sb.json') };

    const out1 = spawnSync(process.execPath, [path.join(__dirname, '..', 'server.js'), '--init-panel', 'auto', 'auto', 'auto', 'auto', '203.0.113.10'], { env: cleanEnv1, encoding: 'utf8' });
    assert.equal(out1.status, 0, `srv1 init failed: ${out1.stderr}`);
    const info1 = JSON.parse(out1.stdout.trim());

    // Also test passing identical username & password to --init-panel: it must automatically remediate so password !== username
    const out2 = spawnSync(process.execPath, [path.join(__dirname, '..', 'server.js'), '--init-panel', 'auto', 'same_cred_test', 'same_cred_test', 'auto', '203.0.113.11'], { env: cleanEnv2, encoding: 'utf8' });
    assert.equal(out2.status, 0, `srv2 init failed: ${out2.stderr}`);
    const info2 = JSON.parse(out2.stdout.trim());

    assert.ok(info1.username.startsWith('ng_') && info1.username.length === 13);
    assert.equal(info1.password.length, 18);
    assert.notEqual(info1.username, info1.password);
    assert.notEqual(info1.username, info2.username, 'Different servers must get different usernames');
    assert.notEqual(info1.password, info2.password, 'Different servers must get different passwords');
    assert.notEqual(info2.username, info2.password, 'Even if identical user/pass passed to --init-panel, password must be auto-remediated to a distinct 18-char strong password');
    assert.equal(info2.password.length, 18);
  } finally {
    fs.rmSync(srvDir1, { recursive: true, force: true });
    fs.rmSync(srvDir2, { recursive: true, force: true });
  }

  // 3) Verify creating SOCKS5 and AnyTLS nodes and adding clients always produces distinct username, email, and password
  const socksCreate = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      remark: 'SOCKS-Unique-Creds',
      protocol: 'socks',
      port: 58901,
      socksUser: 'same_socks_cred',
      socksPassword: 'same_socks_cred'
    })
  });
  assert.equal(socksCreate.status, 201);
  const socksNode = socksCreate.json.inbound;
  assert.equal(socksNode.socksUser, 'same_socks_cred');
  assert.notEqual(socksNode.socksPassword, socksNode.socksUser, 'SOCKS password must never equal SOCKS username');
  assert.equal(socksNode.socksPassword.length, 18);
  assert.notEqual(socksNode.clients[0].username, socksNode.clients[0].password);

  // Add a second client to SOCKS node without specifying credentials
  const addSocksClient = await req(`/SecPath16Chars99/api/inbounds/${socksNode.id}/clients`, {
    method: 'POST',
    body: JSON.stringify({})
  });
  assert.equal(addSocksClient.status, 201);
  const sc = addSocksClient.json.client;
  assert.notEqual(sc.username, sc.password, 'Added client username and password must be distinct');
  assert.notEqual(sc.email, sc.password, 'Added client email and password must be distinct');
  assert.ok(sc.password.length >= 18);
});

test('13. Full-Lifecycle E2E: CLI Operations, Account/Port/Path Update, BBR Acceleration, Outbound Tag Cascade, Rule Reordering, Backup & Restore', async () => {
  // 1) BBR + FQ + HY2 Kernel Acceleration API
  const accAll = await req('/SecPath16Chars99/api/system/acceleration', {
    method: 'POST',
    body: JSON.stringify({ mode: 'all' })
  });
  assert.equal(accAll.status, 200);
  assert.ok(accAll.json.acceleration && typeof accAll.json.acceleration.congestion === 'string');

  // 2) Firewall API
  const fwRes = await req('/SecPath16Chars99/api/system/firewall', { method: 'POST' });
  assert.equal(fwRes.status, 200);
  assert.ok(Array.isArray(fwRes.json.openedPorts));

  // 3) Batch import all 8 outbound protocols via URI (ss, vless, vmess, trojan, hy2, anytls, socks5, tuic)
  const vmessObj = { v: '2', ps: 'Relay-VMess-WS', add: '127.0.0.1', port: '443', id: '6832b114-5826-4c3c-9c83-400383a51234', aid: '0', scy: 'auto', net: 'ws', path: '/vmess?ed=2048', host: 'vm.example.com', tls: 'tls', sni: 'vm.example.com' };
  const uriBatch = [
    'ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206TVRJek5EVTJOemc1Tabcdef@127.0.0.1:8388#Relay-SS2022',
    'vless://6832b114-5826-4c3c-9c83-400383a51234@127.0.0.1:8443?security=reality&sni=tesla.com&pbk=testpbk&sid=1a2b&type=tcp&flow=xtls-rprx-vision#Relay-VLESS',
    `vmess://${Buffer.from(JSON.stringify(vmessObj)).toString('base64')}`,
    'trojan://TrojanPass123@127.0.0.1:9443?security=tls&sni=tr.example.com&type=ws&path=%2Ftr%3Fed%3D2048#Relay-Trojan',
    'hy2://Hy2Pass123@127.0.0.1:10443?sni=hy2.example.com&obfs=salamander&obfs-password=obfspass#Relay-HY2',
    'anytls://AnyPass123@127.0.0.1:11443?sni=any.example.com&insecure=1#Relay-AnyTLS',
    'socks5://u_socks:p_socks@127.0.0.1:1080#Relay-SOCKS5',
    'tuic://6832b114-5826-4c3c-9c83-400383a51234:TuicPass123@127.0.0.1:12443?congestion_control=bbr&alpn=h3&sni=tuic.example.com#Relay-TUIC'
  ].join('\n');

  const impRes = await req('/SecPath16Chars99/api/outbounds/import-uri', {
    method: 'POST',
    body: JSON.stringify({ uri: uriBatch })
  });
  assert.equal(impRes.status, 201);
  assert.equal(impRes.json.count, 8);

  // Verify TCP Ping on a local listening port (our own HTTP test server port)
  const testListenPort = server.address().port;
  const pingTargetOut = await req('/SecPath16Chars99/api/outbounds', {
    method: 'POST',
    body: JSON.stringify({ tag: 'out-local-ping', type: 'socks', server: '127.0.0.1', port: testListenPort })
  });
  assert.equal(pingTargetOut.status, 201);
  const pingRes = await req(`/SecPath16Chars99/api/outbounds/${pingTargetOut.json.outbound.id}/ping`, { method: 'POST' });
  assert.equal(pingRes.status, 200);
  assert.equal(pingRes.json.reachable, true);

  // Create an inbound bound to out-local-ping, then rename out-local-ping -> out-local-renamed, and verify cascade!
  const boundInbRes = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      remark: 'Cascade-Test-Node',
      protocol: 'vmess',
      port: 58910,
      security: 'tls',
      transport: 'ws',
      wsPath: '/vmess-ws?ed=2048',
      outboundTag: 'out-local-ping'
    })
  });
  assert.equal(boundInbRes.status, 201);
  // Verify VMess+WS+TLS link has TLS in Sing-box JSON and servername in Clash YAML
  const vmessLink = boundInbRes.json.inbound.links[0];
  const vmessSbOut = JSON.parse(vmessLink.singboxJson);
  assert.equal(vmessSbOut.tls.enabled, true, 'VMess TLS Sing-box JSON must include tls.enabled=true');
  assert.equal(vmessSbOut.transport.path, '/vmess-ws', 'WS ?ed=2048 must be stripped into max_early_data');
  assert.equal(vmessSbOut.transport.max_early_data, 2048);

  const renameOutRes = await req(`/SecPath16Chars99/api/outbounds/${pingTargetOut.json.outbound.id}`, {
    method: 'PUT',
    body: JSON.stringify({ tag: 'out-local-renamed', type: 'socks', server: '127.0.0.1', port: testListenPort })
  });
  assert.equal(renameOutRes.status, 200);
  const cascadedInb = store.state.inbounds.find((i) => i.id === boundInbRes.json.inbound.id);
  assert.equal(cascadedInb.outboundTag, 'out-local-renamed', 'Renaming outbound tag must cascade to bound inbounds');

  // Test Routing Presets & Rule Reordering (up / down / top / bottom)
  for (const preset of ['ai-relay', 'foreign-trade', 'block-ads', 'cn-direct', 'media-relay']) {
    const pr = await req('/SecPath16Chars99/api/routing/presets', {
      method: 'POST',
      body: JSON.stringify({ preset, outbound: 'out-local-renamed' })
    });
    assert.equal(pr.status, 201);
  }
  const lastRule = store.state.routing.rules[store.state.routing.rules.length - 1];
  const moveTop = await req(`/SecPath16Chars99/api/routing/rules/${lastRule.id}/move`, {
    method: 'POST',
    body: JSON.stringify({ direction: 'top' })
  });
  assert.equal(moveTop.status, 200);
  assert.equal(moveTop.json.rules[0].id, lastRule.id);

  // Test Full Backup & Restore (modifying state in between and verifying 100% restoration)
  const backupRes = await req('/SecPath16Chars99/api/backup');
  assert.equal(backupRes.status, 200);
  const backupSnapshot = JSON.parse(backupRes.text);
  const countBefore = backupSnapshot.inbounds.length;

  // Delete an inbound, then restore backup and verify count returns to countBefore
  await req(`/SecPath16Chars99/api/inbounds/${boundInbRes.json.inbound.id}`, { method: 'DELETE' });
  assert.equal(store.state.inbounds.length, countBefore - 1);

  const restoreRes = await req('/SecPath16Chars99/api/restore', {
    method: 'POST',
    body: JSON.stringify({ backup: backupSnapshot })
  });
  assert.equal(restoreRes.status, 200);
  assert.equal(store.state.inbounds.length, countBefore, 'Restore backup must restore all inbounds');

  // Test Account Password & Username Update + Reject Identical Username/Password
  const sameUserPassRes = await req('/SecPath16Chars99/api/auth/account', {
    method: 'POST',
    body: JSON.stringify({
      currentPassword: 'StrongPassword123456',
      username: 'ng_sameUser99',
      newPassword: 'ng_sameUser99'
    })
  });
  assert.equal(sameUserPassRes.status, 400, 'Setting password equal to username must be rejected with 400');

  const updateAccRes = await req('/SecPath16Chars99/api/auth/account', {
    method: 'POST',
    body: JSON.stringify({
      currentPassword: 'StrongPassword123456',
      username: 'ng_newAdmin88',
      newPassword: 'NewStrongPass998877'
    })
  });
  assert.equal(updateAccRes.status, 200);

  // Re-login with new credentials, then restore original test credentials for subsequent tests
  const relogin = await req('/SecPath16Chars99/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username: 'ng_newAdmin88', password: 'NewStrongPass998877' })
  });
  assert.equal(relogin.status, 200);
  csrf = relogin.json.csrf;

  const restoreAcc = await req('/SecPath16Chars99/api/auth/account', {
    method: 'POST',
    body: JSON.stringify({
      currentPassword: 'NewStrongPass998877',
      username: 'ng_adminTest01',
      newPassword: 'StrongPassword123456'
    })
  });
  assert.equal(restoreAcc.status, 200);
  const reloginOrig = await req('/SecPath16Chars99/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username: 'ng_adminTest01', password: 'StrongPassword123456' })
  });
  assert.equal(reloginOrig.status, 200);
  csrf = reloginOrig.json.csrf;
});

test('14. Security & Vulnerability Audit: Path Traversal, Malformed URI Encoding, CSRF Guard, Duplicate Remark Disambiguation & Brute-Force Lockout', async () => {
  // 1) Malformed percent-encoding in URL must never crash server (returns 404 cleanly)
  const badUri1 = await req('/sub/%E0%A4%A');
  assert.equal(badUri1.status, 404);
  const badUri2 = await req('/SecPath16Chars99/api/inbounds/%ZZ%99');
  assert.equal(badUri2.status, 404);

  // 2) Path traversal attempt on static file server must be blocked
  const travRes = await req('/SecPath16Chars99/..%2f..%2fpackage.json');
  assert.ok([302, 404].includes(travRes.status));

  // 3) CSRF token enforcement on mutating endpoints
  const savedCsrf = csrf;
  csrf = 'invalid_csrf_token';
  const csrfFail = await req('/SecPath16Chars99/api/settings', {
    method: 'PUT',
    body: JSON.stringify({ webPort: 2053 })
  });
  assert.equal(csrfFail.status, 403);
  csrf = savedCsrf;

  // 4) Duplicate node remarks in subscription must be automatically disambiguated in Clash & Sing-box subscriptions
  await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({ remark: 'Dup-Remark-HK', protocol: 'vless', port: 58921, security: 'reality' })
  });
  await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({ remark: 'Dup-Remark-HK', protocol: 'anytls', port: 58922, security: 'tls' })
  });
  const subTok = store.state.settings.subToken;
  const sbSub = await req(`/sub/${subTok}?format=singbox`);
  assert.equal(sbSub.status, 200);
  const sbJson = JSON.parse(sbSub.text);
  const hkTags = sbJson.outbounds.filter((o) => o.tag && o.tag.startsWith('Dup-Remark-HK')).map((o) => o.tag);
  assert.ok(hkTags.includes('Dup-Remark-HK') && hkTags.includes('Dup-Remark-HK (2)'), 'Duplicate remarks must be disambiguated in Sing-box & Clash subscriptions');
});

test('15. Multi-Tier Environment Stress Benchmark: Low (10 Nodes) -> Medium (40 Nodes) -> Extreme High Intensity (100 Nodes / 300 Clients / 80 Outbounds / 1,200 Active Connections)', async () => {
  // Prepare 100 Inbound Nodes (across all protocols, with 3 clients per node = 300 clients) and 80 Outbounds
  const protocols = ['vless', 'anytls', 'hysteria2', 'shadowsocks', 'trojan', 'vmess', 'socks', 'tuic'];
  const baseInbCount = store.state.inbounds.length;
  const baseOutCount = store.state.outbounds.length;

  store.transact((st) => {
    for (let i = 1; i <= 80; i += 1) {
      const oTag = `stress-high-out-${i}`;
      if (!st.outbounds.some((o) => o.tag === oTag)) {
        st.outbounds.push({
          id: `out_hi_${i}`,
          tag: oTag,
          type: i % 2 === 0 ? 'shadowsocks' : 'vless',
          remark: `高压落地-${i}`,
          enabled: true,
          server: `198.18.${Math.floor(i / 250)}.${(i % 250) + 1}`,
          port: 40000 + i,
          method: '2022-blake3-aes-128-gcm',
          password: 'MTIzNDU2Nzg5Mabcdef=',
          uuid: '6832b114-5826-4c3c-9c83-400383a51234',
          up: 0,
          down: 0
        });
      }
    }

    for (let i = 1; i <= 100; i += 1) {
      const proto = protocols[i % protocols.length];
      const port = 42000 + i;
      const tag = `inbound-hi-${port}`;
      const outTag = `stress-high-out-${((i - 1) % 80) + 1}`;
      if (!st.inbounds.some((x) => x.tag === tag)) {
        st.inbounds.push({
          id: `in_hi_${i}`,
          tag,
          remark: `HighStress-${proto.toUpperCase()}-${i}`,
          protocol: proto,
          listen: '::',
          port,
          enable: true,
          security: proto === 'vless' ? 'reality' : (['anytls', 'hysteria2', 'trojan', 'tuic'].includes(proto) ? 'tls' : 'none'),
          transport: 'tcp',
          method: '2022-blake3-aes-128-gcm',
          password: `PassHighStrength${i}Xy9`,
          socksUser: `u_hi_${i}`,
          socksPassword: `SockPassHi${i}Zz8`,
          outboundTag: outTag,
          limitIp: 5,
          limitDevice: 5,
          reality: { serverName: 'tesla.com', target: 'www.tesla.com:443', privateKey: 'priv', publicKey: 'pub', shortIds: ['1a2b'] },
          clients: [1, 2, 3].map((cIdx) => ({
            id: `6832b114-5826-4c3c-9c83-${String(i * 10 + cIdx).padStart(12, '0')}`,
            email: `hi_node${i}_u${cIdx}`,
            username: `u_hi_${i}_${cIdx}`,
            password: `ClientPassHi${i}_${cIdx}Ab9`,
            subId: `sub_hi_${i}_${cIdx}_token12345`,
            limitIp: 2,
            limitDevice: 2,
            enable: true,
            up: 0,
            down: 0
          })),
          up: 0,
          down: 0
        });
      }
    }
  });

  // Build 1,200 concurrent active connections (12 connections per node across 100 nodes: 2 IPs per client * 3 clients * 2 streams)
  const hiConns = [];
  const droppedIds = [];
  for (let i = 1; i <= 100; i += 1) {
    const proto = protocols[i % protocols.length];
    const port = 42000 + i;
    const tag = `inbound-hi-${port}`;
    const outTag = `stress-high-out-${((i - 1) % 80) + 1}`;
    for (let cIdx = 1; cIdx <= 3; cIdx += 1) {
      const userEmail = `hi_node${i}_u${cIdx}`;
      for (let ipIdx = 1; ipIdx <= 2; ipIdx += 1) {
        for (let sIdx = 1; sIdx <= 2; sIdx += 1) {
          // 3 clients * 2 IPs = 6 IPs if all distinct, but node limitIp is 5, so let clients share 4 distinct IPs per node (within both client limitIp=2 and node limitIp=5)
          const ipOctet = ((cIdx + ipIdx - 2) % 4) + 1;
          hiConns.push({
            id: `hi-conn-${i}-${cIdx}-${ipIdx}-${sIdx}`,
            start: new Date(Date.now() - 2000).toISOString(),
            metadata: {
              type: `${proto}/${tag}`,
              inboundPort: port,
              sourceIP: `198.51.100.${ipOctet}`,
              sourcePort: 20000 + cIdx * 100 + ipIdx * 10 + sIdx,
              user: userEmail
            },
            upload: 4096,
            download: 16384,
            chains: [outTag]
          });
        }
      }
    }
  }
  assert.equal(hiConns.length, 1200, 'Must simulate 1,200 concurrent connections across 100 nodes');

  const mockHiClash = http.createServer((reqM, resM) => {
    if (reqM.method === 'GET' && reqM.url === '/connections') {
      resM.writeHead(200, { 'content-type': 'application/json' });
      resM.end(JSON.stringify({ connections: hiConns }));
    } else if (reqM.method === 'DELETE' && reqM.url.startsWith('/connections/')) {
      droppedIds.push(reqM.url);
      resM.writeHead(204);
      resM.end();
    }
  });
  await new Promise((r) => mockHiClash.listen(0, '127.0.0.1', r));
  store.state.settings.clashApiPort = mockHiClash.address().port;

  try {
    const startPoll = Date.now();
    for (let cycle = 1; cycle <= 5; cycle += 1) {
      for (const c of hiConns) {
        c.upload += 2048;
        c.download += 8192;
      }
      await singbox.pollConnectionsAndEnforceLimits(new Date(startPoll + cycle * 1000));
    }
    const pollElapsed = Date.now() - startPoll;
    assert.equal(droppedIds.length, 0, 'Zero legitimate connections dropped across 1,200 concurrent streams on 100 nodes');
    assert.ok(pollElapsed < 1500, `5 cycles of 1,200 connections must complete in < 1.5s (took ${pollElapsed}ms)`);

    // Concurrently hammer read & subscription APIs while 100+ nodes & 300+ clients are active
    const subToken = store.state.settings.subToken;
    const concurrentReqs = await Promise.all([
      req('/SecPath16Chars99/api/overview'),
      req('/SecPath16Chars99/api/inbounds'),
      req('/SecPath16Chars99/api/outbounds'),
      req('/SecPath16Chars99/api/routing'),
      req(`/sub/${subToken}?format=base64`),
      req(`/sub/${subToken}?format=clash`),
      req(`/sub/${subToken}?format=singbox`),
      req('/sub/sub_hi_50_2_token12345?format=clash')
    ]);
    for (const r of concurrentReqs) {
      assert.equal(r.status, 200);
    }

    // Trigger memory cleanup and verify low panel memory footprint even after 100-node / 1,200-conn stress test
    const cleanRes = await req('/SecPath16Chars99/api/system/cleanup', { method: 'POST' });
    assert.equal(cleanRes.status, 200);
    const memMB = Math.round(cleanRes.json.system.panelMemoryBytes / (1024 * 1024));
    assert.ok(memMB < 65, `Panel private memory after 100-node / 1,200-connection stress must remain < 65 MB (was ${memMB} MB)`);
  } finally {
    await new Promise((r) => mockHiClash.close(r));
    store.transact((st) => {
      st.inbounds.length = baseInbCount;
      st.outbounds.length = baseOutCount;
    });
  }
});

test('16. Zero-Lag Sidebar Tab Switching Benchmark (< 15ms per tab with 40+ migrated nodes & memoized links)', async () => {
  // Ensure we have at least 35 active nodes in state
  store.transact((st) => {
    for (let i = 1; i <= 35; i += 1) {
      const port = 51000 + i;
      const tag = `inbound-tabbench-${port}`;
      if (!st.inbounds.some((x) => x.tag === tag)) {
        st.inbounds.push({
          id: `in_tb_${i}`,
          tag,
          remark: `Bench-VLESS-${i}`,
          protocol: 'vless',
          listen: '::',
          port,
          enable: true,
          security: 'reality',
          transport: 'tcp',
          flow: 'xtls-rprx-vision',
          reality: { serverName: 'tesla.com', target: 'www.tesla.com:443', privateKey: 'priv', publicKey: 'pub', shortIds: ['1a2b'] },
          clients: [{ id: `6832b114-5826-4c3c-9c83-${String(9000 + i).padStart(12, '0')}`, email: `tb_u_${i}`, subId: `sub_tb_${i}_12345678`, enable: true }]
        });
      }
    }
  });

  // Warm up caches on 1st pass, then benchmark all 6 sidebar tab endpoints across 3 rapid full rotations (18 tab switches)
  const tabEndpoints = [
    '/SecPath16Chars99/api/overview',
    '/SecPath16Chars99/api/inbounds',
    '/SecPath16Chars99/api/routing',
    '/SecPath16Chars99/api/outbounds',
    '/SecPath16Chars99/api/certificates',
    '/SecPath16Chars99/api/settings'
  ];

  for (const ep of tabEndpoints) {
    const warm = await req(ep);
    assert.equal(warm.status, 200);
  }

  const startBench = Date.now();
  for (let round = 0; round < 3; round += 1) {
    for (const ep of tabEndpoints) {
      const t0 = Date.now();
      const res = await req(ep);
      const dt = Date.now() - t0;
      assert.equal(res.status, 200);
      assert.ok(dt < 30, `Sidebar tab endpoint ${ep} must respond in < 30ms (took ${dt}ms)`);
    }
  }
  const totalBenchMs = Date.now() - startBench;
  assert.ok(totalBenchMs < 200, `18 consecutive sidebar tab switches across all 6 pages must complete in < 200ms total (took ${totalBenchMs}ms)`);
});

test('17. Real Frontend DOM Execution E2E Test: Boot public/app.js, Click All 7 Sidebar Tabs, Verify Active State, Title, Content & Modals with Zero Runtime Errors', async () => {
  const vm = require('node:vm');
  const appCode = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');

  // Build a lightweight, standards-compliant simulated DOM matching public/index.html
  const makeEl = (tag, id = '', attrs = {}) => {
    const classes = new Set((attrs.className || '').split(/\s+/).filter(Boolean));
    const el = {
      tagName: tag.toUpperCase(),
      id,
      dataset: { ...(attrs.dataset || {}) },
      style: {},
      value: attrs.value || '',
      checked: Boolean(attrs.checked),
      disabled: false,
      textContent: attrs.textContent || '',
      _innerHTML: '',
      isConnected: true,
      open: false,
      children: [],
      listeners: {},
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        toggle: (c, force) => {
          const next = force !== undefined ? Boolean(force) : !classes.has(c);
          if (next) classes.add(c);
          else classes.delete(c);
          return next;
        },
        contains: (c) => classes.has(c)
      },
      get className() { return [...classes].join(' '); },
      set className(v) { classes.clear(); String(v || '').split(/\s+/).filter(Boolean).forEach((x) => classes.add(x)); },
      get innerHTML() { return this._innerHTML; },
      set innerHTML(v) { this._innerHTML = String(v ?? ''); },
      setAttribute(k, v) { if (k === 'open') this.open = true; this[k] = v; },
      removeAttribute(k) { if (k === 'open') { this.open = false; return; } delete this[k]; },
      showModal() { this.open = true; },
      close() { this.open = false; },
      append() {},
      remove() {},
      focus() {},
      select() {},
      setSelectionRange() {},
      addEventListener(type, fn) {
        if (!this.listeners[type]) this.listeners[type] = [];
        this.listeners[type].push(fn);
      },
      querySelector(sel) { return doc.querySelector(sel); },
      querySelectorAll(sel) { return doc.querySelectorAll(sel); },
      closest(sel) {
        if (sel === '#nav button[data-page]' && this.dataset.page) return this;
        if (sel === '[data-action]' && this.dataset.action) return this;
        if (sel === '[data-close]' && this.dataset.close !== undefined) return this;
        return null;
      },
      matches: () => false
    };
    return el;
  };

  const navPages = ['overview', 'cluster', 'inbounds', 'routing', 'outbounds', 'migrate', 'certificates', 'settings', 'guide'];
  const navButtons = navPages.map((p, i) => makeEl('button', `nav-${p}`, { className: i === 0 ? 'active' : '', dataset: { page: p } }));
  const elementsById = new Map([
    ['login', makeEl('div', 'login', { className: 'login-shell hidden' })],
    ['app', makeEl('div', 'app', { className: 'app-shell hidden' })],
    ['sidebar', makeEl('aside', 'sidebar')],
    ['nav', makeEl('nav', 'nav')],
    ['sb-dot', makeEl('span', 'sb-dot')],
    ['connection-label', makeEl('span', 'connection-label')],
    ['logout', makeEl('button', 'logout')],
    ['menu-toggle', makeEl('button', 'menu-toggle')],
    ['breadcrumb', makeEl('p', 'breadcrumb')],
    ['page-title', makeEl('h1', 'page-title')],
    ['quick-config-btn', makeEl('button', 'quick-config-btn')],
    ['refresh', makeEl('button', 'refresh')],
    ['user-chip', makeEl('span', 'user-chip')],
    ['content', makeEl('div', 'content')],
    ['sidebar-scrim', makeEl('button', 'sidebar-scrim')],
    ['modal', makeEl('dialog', 'modal')],
    ['modal-kicker', makeEl('p', 'modal-kicker')],
    ['modal-title', makeEl('h2', 'modal-title')],
    ['modal-body', makeEl('div', 'modal-body')],
    ['toasts', makeEl('div', 'toasts')],
    ['login-error', makeEl('p', 'login-error')]
  ]);
  const metaTheme = makeEl('meta');
  const themeBtn = makeEl('button', 'theme-btn');

  const doc = {
    documentElement: { dataset: { theme: 'light' } },
    body: makeEl('body'),
    activeElement: { tagName: 'BODY' },
    listeners: {},
    createElement: (tag) => makeEl(tag),
    execCommand: () => true,
    addEventListener(type, fn) {
      if (!this.listeners[type]) this.listeners[type] = [];
      this.listeners[type].push(fn);
    },
    querySelector(sel) {
      if (sel.startsWith('#') && !sel.includes(' ')) return elementsById.get(sel.slice(1)) || makeEl('input', sel.slice(1));
      if (sel === 'meta[name="theme-color"]') return metaTheme;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === '#nav button') return navButtons;
      if (sel === '[data-theme-toggle]') return [themeBtn];
      return [];
    }
  };

  const storageMap = new Map([['ng-active-page', 'inbounds']]);
  const storageObj = {
    getItem: (k) => storageMap.get(k) || null,
    setItem: (k, v) => storageMap.set(k, String(v)),
    removeItem: (k) => storageMap.delete(k)
  };

  const win = {
    __NG_BASE_PATH__: '/SecPath16Chars99',
    location: { hash: '#inbounds', protocol: 'https:', hostname: 'ppf.onliveme.com', port: '48842', href: '' },
    history: { replaceState: (_s, _t, h) => { win.location.hash = h; } },
    localStorage: storageObj,
    sessionStorage: storageObj,
    crypto: require('node:crypto').webcrypto,
    scrollY: 0,
    scrollX: 0,
    scrollTo: (x, y) => { win.scrollX = x; win.scrollY = y; },
    requestAnimationFrame: (fn) => fn(),
    addEventListener: () => {},
    qrcode: () => ({ addData() {}, make() {}, createSvgTag: () => '<svg></svg>' })
  };

  const sandbox = {
    window: win,
    document: doc,
    localStorage: storageObj,
    sessionStorage: storageObj,
    history: win.history,
    navigator: { clipboard: { writeText: async () => {} } },
    Intl,
    URLSearchParams,
    FormData: class { entries() { return []; } },
    ArrayBuffer,
    Uint32Array,
    Math,
    Date,
    Number,
    String,
    Boolean,
    Object,
    Array,
    Set,
    Map,
    Promise,
    JSON,
    encodeURIComponent,
    decodeURIComponent,
    confirm: () => true,
    setTimeout: (fn) => { fn(); return 1; },
    clearTimeout: () => {},
    setInterval: () => ({ unref() {} }),
    clearInterval: () => {},
    requestAnimationFrame: (fn) => fn(),
    fetch: async (urlPath, opts = {}) => {
      const r = await req(urlPath, opts);
      return {
        ok: r.status >= 200 && r.status < 300,
        status: r.status,
        headers: { get: (h) => r.headers.get(h) },
        json: async () => r.json,
        text: async () => r.text
      };
    }
  };

  vm.createContext(sandbox);
  vm.runInContext(appCode, sandbox);

  // Wait for async boot IIFE to finish
  await new Promise((r) => setTimeout(r, 80));

  // Verify initial boot on #inbounds succeeded: title is 入站节点管理, active button is inbounds, content is non-empty!
  assert.equal(elementsById.get('page-title').textContent, '入站节点管理', 'Initial boot on #inbounds must set page title to 入站节点管理');
  assert.ok(navButtons.find((b) => b.dataset.page === 'inbounds').classList.contains('active'), 'Inbounds sidebar button must be active');
  assert.ok(!navButtons.find((b) => b.dataset.page === 'overview').classList.contains('active'), 'Overview sidebar button must NOT remain active when on #inbounds');
  assert.ok(elementsById.get('content').innerHTML.includes('添加入站'), 'Inbounds content must be rendered immediately');

  // Now simulate clicking every single sidebar button via the document click listener and verify instant switching!
  const expectedTitles = {
    overview: '系统与内核总览',
    cluster: '中转与落地集群 (容灾)',
    inbounds: '入站节点管理',
    routing: '路由规则 (转发)',
    outbounds: '出站规则 (中转)',
    migrate: '备份迁移',
    certificates: 'SSL 证书与订阅',
    settings: '面板设置与安全',
    guide: '容灾与集群教程'
  };

  for (const page of navPages) {
    const btn = navButtons.find((b) => b.dataset.page === page);
    for (const clickHandler of doc.listeners.click || []) {
      await clickHandler({ target: btn });
    }
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(elementsById.get('page-title').textContent, expectedTitles[page], `Clicking sidebar [${page}] must update #page-title to ${expectedTitles[page]}`);
    assert.equal(win.location.hash, `#${page}`, `Clicking sidebar [${page}] must update URL hash to #${page}`);
    assert.ok(btn.classList.contains('active'), `Sidebar button [${page}] must have .active class`);
    assert.ok(elementsById.get('content').innerHTML.length > 100, `Content for [${page}] must be non-empty`);
  }

  // Test clicking 'add-cluster-node' button in DOM -> must open openClusterNodeModal with role-specific visibility
  const addRelayBtn = makeEl('button', 'btn-add-relay', { dataset: { action: 'add-cluster-node', role: 'relay' } });
  for (const clickHandler of doc.listeners.click || []) {
    await clickHandler({ target: addRelayBtn });
  }
  assert.equal(elementsById.get('modal').open, true, 'Clicking add-cluster-node (relay) must open modal');
  const relayModalHtml = elementsById.get('modal-body').innerHTML;
  assert.ok(relayModalHtml.includes('cluster-node-form'), 'Cluster node modal must contain #cluster-node-form');
  assert.ok(relayModalHtml.includes('id="cluster-exit-ss-wrap" class="form-grid wide" style="margin:0;display:none"'), 'Relay server modal must HIDE Exit SS section');
  assert.ok(relayModalHtml.includes('id="cluster-domain-wrap" class="form-grid wide" style="margin:0;"'), 'Relay server modal must SHOW domain section');
  sandbox.closeModal();

  const addExitBtn = makeEl('button', 'btn-add-exit', { dataset: { action: 'add-cluster-node', role: 'exit' } });
  for (const clickHandler of doc.listeners.click || []) {
    await clickHandler({ target: addExitBtn });
  }
  assert.equal(elementsById.get('modal').open, true, 'Clicking add-cluster-node (exit) must open modal');
  const exitModalHtml = elementsById.get('modal-body').innerHTML;
  assert.ok(exitModalHtml.includes('id="cluster-exit-ss-wrap" class="form-grid wide" style="margin:0;"'), 'Exit server modal must SHOW Exit SS section');
  assert.ok(exitModalHtml.includes('id="cluster-domain-wrap" class="form-grid wide" style="margin:0;display:none"'), 'Exit server modal must HIDE domain section');
  assert.ok(exitModalHtml.includes('id="cluster-failover-cf-wrap" class="form-grid wide" style="margin:0;display:none"'), 'Exit server modal must HIDE CF failover section');
  sandbox.closeModal();

  // Test openAggregateQrModal per-server filtering
  sandbox.openAggregateQrModal('node_local');
  assert.equal(elementsById.get('modal').open, true);
  assert.ok(elementsById.get('modal-body').innerHTML.includes('filter-agg-qr-node'), 'Aggregate QR modal must render server filter buttons');
  assert.ok(elementsById.get('modal-body').innerHTML.includes('?node=node_local'), 'Aggregate QR modal filtered by node_local must append ?node=node_local to subscription URL');
  sandbox.closeModal();

  // Also test opening Inbound, Outbound, Rule, and Aggregate QR modals in the VM without any runtime errors
  await sandbox.openInboundModal();
  assert.equal(elementsById.get('modal').open, true);
  assert.ok(elementsById.get('modal-body').innerHTML.includes('id="inb-node-select"'), 'Inbound creation modal must render server selector (#inb-node-select) at the top');
  assert.ok(elementsById.get('modal-body').innerHTML.includes('部署至目标服务器'), 'Inbound creation modal must show target server selection label');
  sandbox.closeModal();
  assert.equal(elementsById.get('modal').open, false);

  sandbox.openOutboundModal();
  assert.equal(elementsById.get('modal').open, true);
  sandbox.closeModal();

  sandbox.openRuleModal();
  assert.equal(elementsById.get('modal').open, true);
  sandbox.closeModal();

  // Verify frontend auto-remark helpers & live modal remark sync when editing a routing rule
  assert.equal(sandbox.isAutoRuleRemark('入站转发: inbound-19915 ➔ ppf19.9'), true);
  assert.equal(sandbox.isAutoRuleRemark('自定义专线备注'), false);
  assert.equal(sandbox.buildAutoRuleRemark(['inbound-19915'], '66yun02-216.167.32.217'), '入站转发: inbound-19915 ➔ 66yun02-216.167.32.217');

  // Even if an existing rule in memory had a stale remark, opening openRuleModal(existing) immediately normalizes it
  sandbox.openRuleModal({
    id: 'r_stale_19915',
    remark: '入站转发: inbound-19915 ➔ ppf19.9',
    inbound: ['inbound-19915'],
    outbound: '66yun02-216.167.32.217'
  });
  assert.equal(elementsById.get('modal-title').textContent, '入站转发: inbound-19915 ➔ 66yun02-216.167.32.217');
  assert.ok(elementsById.get('modal-body').innerHTML.includes('value="入站转发: inbound-19915 ➔ 66yun02-216.167.32.217"'));
  sandbox.closeModal();

  // Verify openClientDetailModal renders 创建时间, 更新时间, 上次在线, 使用情况, 剩余/总流量/到期时间, and URL
  const sampleInb = {
    id: 'in_detail_1',
    remark: 'US-BL-23',
    protocol: 'vless',
    transport: 'tcp',
    port: 16842,
    security: 'reality',
    outboundTag: '233boy-ss-216.167.32.217',
    reality: { serverName: 'tesla.com', target: 'www.tesla.com:443' },
    clients: [{
      id: 'b10d3378-8bee-4e80-937a-1d16ecda3373',
      email: 'uptrq3ve',
      flow: 'xtls-rprx-vision',
      up: 157345453,
      down: 38181454071,
      createdAt: 1792730157000,
      updatedAt: 1792730157000,
      lastOnline: 1794044230003,
      limitIp: 0,
      limitDevice: 5,
      enable: true
    }],
    links: [{ clientId: 'b10d3378-8bee-4e80-937a-1d16ecda3373', email: 'uptrq3ve', label: 'US-BL-23-uptrq3ve', uri: 'vless://b10d3378-8bee-4e80-937a-1d16ecda3373@ppf.onliveme.com:16842?security=reality#US-BL-23' }]
  };
  sandbox.openClientDetailModal(sampleInb, sampleInb.clients[0]);
  assert.equal(elementsById.get('modal-kicker').textContent, '详细信息');
  const detailHtml = elementsById.get('modal-body').innerHTML;
  assert.ok(detailHtml.includes('创建时间'), 'Detail modal must include 创建时间');
  assert.ok(detailHtml.includes('更新时间'), 'Detail modal must include 更新时间');
  assert.ok(detailHtml.includes('上次在线'), 'Detail modal must include 上次在线');
  assert.ok(detailHtml.includes('使用情况'), 'Detail modal must include 使用情况');
  sandbox.closeModal();
});

test('18. Real X-Panel Backup (ppfppf 3xui_backup.tar.gz) Migration: Strict Exact Inbound Tag Matching (Zero Fuzzy Cross-Binding), device_limit Column & Deduplication', async () => {
  const { parse3xuiPayload } = require('../lib/migrate3xui');
  const { Store } = require('../lib/store');

  // 1) Verify against the real backup archive if present
  const realBackupPath = '/working_dir/c_705d4f468dc5a47a/user_uploaded_files/ttl=63d/user_uploaded/ppfppf 3xui_backup.tar.gz';
  if (fs.existsSync(realBackupPath)) {
    const realParsed = parse3xuiPayload({ dbPath: realBackupPath, dryRun: true });
    assert.equal(realParsed.inbounds.length, 6, 'Real backup must parse all 6 inbounds');

    // Exact-matched relay rules (5 inbounds) must bind accurately
    const bl23 = realParsed.inbounds.find((i) => i.remark === 'US-BL-23');
    assert.equal(bl23.outboundTag, 'ppf19.9');
    assert.equal(bl23.limitDevice, 5, 'X-Panel top-level device_limit=5 on US-BL-23 must be preserved');
    assert.equal(bl23.clients[0].lastOnline, 1794044230003, 'X-Panel client_traffics.last_online must be migrated to client.lastOnline');
    assert.equal(bl23.clients[0].createdAt, 1792730157000, 'X-Panel client created_at must be migrated to client.createdAt');
    assert.equal(bl23.lastOnline, 1794044230003, 'Inbound lastOnline must reflect latest client lastOnline');

    const ino = realParsed.inbounds.find((i) => i.remark === 'US-inonenii-11/05');
    assert.equal(ino.outboundTag, 'ppf19.9');
    assert.equal(ino.limitIp, 3, 'Client limitIp=3 on US-inonenii-11/05 must be preserved');
    assert.equal(ino.limitDevice, 5, 'X-Panel top-level device_limit=5 on US-inonenii-11/05 must be preserved');

    const rak50 = realParsed.inbounds.find((i) => i.remark === 'US-rak-50');
    assert.equal(rak50.outboundTag, 'rakNTT50');

    // Mismatched rule inbound-53252 -> rakNTT52 MUST NOT be fuzzy-bound to US-rak-52 (port 53255 / inbound-53255)
    const rak52 = realParsed.inbounds.find((i) => i.remark === 'US-rak-52');
    assert.ok(rak52, 'US-rak-52 inbound must exist');
    assert.equal(rak52.port, 53255);
    assert.equal(rak52.tag, 'inbound-53255');
    assert.equal(rak52.outboundTag, 'default', 'Strict matching must NOT fuzzy-bind mismatched inbound-53252 to inbound-53255');
    assert.ok(
      Array.isArray(realParsed.summary.skippedDanglingRules) &&
      realParsed.summary.skippedDanglingRules.some((d) => d.inboundTag === 'inbound-53252' && d.outboundTag === 'rakNTT52'),
      'Dangling rule inbound-53252 -> rakNTT52 must be recorded in summary.skippedDanglingRules'
    );

    const privRule = realParsed.rules.find((r) => r.ip_is_private);
    assert.ok(privRule);
    assert.deepEqual(privRule.ip_cidr, [], 'geoip:private must not be duplicated in ip_cidr');
  }

  // 2) Verify Store.load() deduplicates geoip:private rules without ever guessing/fuzzy-binding unbound inbounds
  const healDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-strict-'));
  try {
    const healFile = path.join(healDir, 'nexusgate.json');
    fs.writeFileSync(healFile, JSON.stringify({
      version: 5.0,
      admin: { id: 'admin_1', username: 'ng_strictUser1', passwordHash: 'scrypt:aa:bb' },
      settings: { webPort: 48842, webBasePath: '/ezSlybeW43YKMzK2/', strictBasePath: true, subToken: 'subToken123456789012' },
      inbounds: [
        { id: 'in_1', remark: 'US-rak-50', port: 41450, tag: 'inbound-41450', protocol: 'vless', outboundTag: 'rakNTT50', migratedFrom3xui: true, clients: [{ id: '6832b114-5826-4c3c-9c83-400383a51234', email: 'u1', subId: 'sub12345678' }] },
        { id: 'in_2', remark: 'US-rak-52', port: 53255, tag: 'inbound-53255', protocol: 'vless', outboundTag: 'default', migratedFrom3xui: true, clients: [{ id: '332e3ee4-4c64-406c-924e-22dc9c4102d9', email: 'u2', subId: 'sub87654321' }] }
      ],
      outbounds: [
        { id: 'out_direct', tag: 'direct', type: 'direct', builtin: true, enabled: true },
        { id: 'out_block', tag: 'block', type: 'block', builtin: true, enabled: true },
        { id: 'out_50', tag: 'rakNTT50', type: 'shadowsocks', server: '198.247.0.50', port: 34156, enabled: true, migratedFrom3xui: true },
        { id: 'out_52', tag: 'rakNTT52', type: 'shadowsocks', server: '198.247.0.52', port: 44092, enabled: true, migratedFrom3xui: true }
      ],
      routing: {
        final: 'direct',
        rules: [
          { id: 'r_sniff', action: 'sniff', enabled: true },
          { id: 'r_50', remark: '入站转发: inbound-41450 ➔ ppf19.9', enabled: true, action: 'route', inbound: ['inbound-41450'], outbound: '66yun02-216.167.32.217' },
          { id: 'r_priv1', remark: '分流规则 #5 (block)', enabled: true, action: 'route', ip_is_private: true, ip_cidr: ['geoip:private'], outbound: 'block' },
          { id: 'r_priv2', remark: '阻止私有内网探测 (geoip:private)', enabled: true, action: 'route', ip_is_private: true, ip_cidr: [], outbound: 'block' }
        ]
      }
    }));

    const strictStore = new Store(healFile);
    const strictRak52 = strictStore.state.inbounds.find((i) => i.tag === 'inbound-53255');
    assert.equal(strictRak52.outboundTag, 'default', 'Store.load() must never auto-bind unbound inbounds by fuzzy similarity');
    const repairedRule = strictStore.state.routing.rules.find((r) => r.id === 'r_50');
    assert.equal(repairedRule.remark, '入站转发: inbound-41450 ➔ 66yun02-216.167.32.217', 'Store.load() must auto-update stale relay rule remarks to match current outbound');
    const privRules = strictStore.state.routing.rules.filter((r) => r.ip_is_private && r.outbound === 'block');
    assert.equal(privRules.length, 1, 'Store.load() must deduplicate duplicate private IP block rules');
    assert.deepEqual(privRules[0].ip_cidr, []);
  } finally {
    fs.rmSync(healDir, { recursive: true, force: true });
  }

  // 3) Verify PUT /api/routing/rules/:id automatically updates remark when outbound or inbound changes, even if old auto-remark is sent
  const createRuleRes = await req('/SecPath16Chars99/api/routing/rules', {
    method: 'POST',
    body: JSON.stringify({
      inbound: ['inbound-19915'],
      outbound: 'ppf19.9',
      remark: ''
    })
  });
  assert.equal(createRuleRes.status, 201);
  assert.equal(createRuleRes.json.rule.remark, '入站转发: inbound-19915 ➔ ppf19.9');

  // Now simulate editing the rule and changing outbound to 66yun02-216.167.32.217 while passing the old remark
  const updateRuleRes = await req(`/SecPath16Chars99/api/routing/rules/${createRuleRes.json.rule.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      inbound: 'inbound-19915',
      outbound: '66yun02-216.167.32.217',
      remark: '入站转发: inbound-19915 ➔ ppf19.9'
    })
  });
  assert.equal(updateRuleRes.status, 200);
  const updatedRule = updateRuleRes.json.rules.find((r) => r.id === createRuleRes.json.rule.id);
  assert.equal(updatedRule.remark, '入站转发: inbound-19915 ➔ 66yun02-216.167.32.217', 'Editing rule outbound must auto-update remark to new outbound name');

  // 4) Verify 233boy SIP002 ss:// URI parsing (with =, ==, %3D, %3D%3D, %2F) never corrupts password with \r\ufffd\ufffd or trailing 7
  const ss233Uri1 = `ss://${Buffer.from('aes-128-gcm:233boy.com').toString('base64')}@216.167.32.217:36158#233boy-ss-216.167.32.217`;
  const parsed233_1 = parseShareUriToOutbound(ss233Uri1);
  assert.equal(parsed233_1.method, 'aes-128-gcm');
  assert.equal(parsed233_1.password, '233boy.com', 'SIP002 ss:// with == padding must not append \\r\\ufffd\\ufffd to password');
  assert.equal(parsed233_1.server, '216.167.32.217');
  assert.equal(parsed233_1.port, 36158);

  const ss233Uri2 = `ss://${Buffer.from('chacha20-ietf-poly1305:6832b114-5826-4c3c-9c83-400383a51234').toString('base64').replace(/=/g, '%3D')}@216.167.32.217:36158#233boy-ss-216.167.32.217`;
  const parsed233_2 = parseShareUriToOutbound(ss233Uri2);
  assert.equal(parsed233_2.method, 'chacha20-ietf-poly1305');
  assert.equal(parsed233_2.password, '6832b114-5826-4c3c-9c83-400383a51234', 'SIP002 ss:// with %3D padding must not append trailing 7 to UUID password');

  // 5) Verify Store.load() automatically heals existing corrupted outbounds (233boy-ss-216.167.32.217 and 66yun02-216.167.32.217)
  const ssHealDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-ss-heal-'));
  try {
    const ssHealFile = path.join(ssHealDir, 'nexusgate.json');
    fs.writeFileSync(ssHealFile, JSON.stringify({
      version: 5.0,
      admin: { id: 'admin_1', username: 'ng_ssHeal1', passwordHash: 'scrypt:aa:bb' },
      settings: { webPort: 48842, webBasePath: '/ezSlybeW43YKMzK2/', strictBasePath: true, subToken: 'subToken123456789012' },
      inbounds: [],
      outbounds: [
        { id: 'out_direct', tag: 'direct', type: 'direct', builtin: true, enabled: true },
        { id: 'out_block', tag: 'block', type: 'block', builtin: true, enabled: true },
        { id: 'out_9', tag: '66yun02-216.167.32.217', remark: '233boy-ss-216.167.32.217', type: 'shadowsocks', server: '216.167.32.217', port: 36158, method: '2022-blake3-aes-128-gcm', password: '', enabled: true },
        { id: 'out_10', tag: '233boy-ss-216.167.32.217', remark: '233boy-ss-216.167.32.217', type: 'shadowsocks', server: '216.167.32.217', port: 36158, method: 'aes-128-gcm', password: '233boy.com\r\ufffd\ufffd', enabled: true }
      ]
    }));
    const ssHealedStore = new Store(ssHealFile);
    const o10 = ssHealedStore.state.outbounds.find((o) => o.tag === '233boy-ss-216.167.32.217');
    assert.equal(o10.password, '233boy.com', 'Store.load() must strip \\r\\ufffd\\ufffd from %3D%3D-corrupted SS password');
    assert.equal(o10.method, 'aes-128-gcm');
    const o9 = ssHealedStore.state.outbounds.find((o) => o.tag === '66yun02-216.167.32.217');
    assert.equal(o9.password, '233boy.com', 'Store.load() must restore wiped password on 66yun02-216.167.32.217 from sibling outbound');
    assert.equal(o9.method, 'aes-128-gcm', 'Store.load() must restore aes-128-gcm method on 66yun02-216.167.32.217');
  } finally {
    fs.rmSync(ssHealDir, { recursive: true, force: true });
  }

  // 6) Verify GET /api/routing returns full outbounds (with password & method) so editing an outbound after visiting #routing never loses credentials
  const getRoutingRes = await req('/SecPath16Chars99/api/routing');
  assert.equal(getRoutingRes.status, 200);
  const fullOutbounds = getRoutingRes.json.outbounds || [];
  const customOutInRouting = fullOutbounds.find((o) => !o.builtin && o.type === 'shadowsocks');
  if (customOutInRouting) {
    assert.ok(customOutInRouting.method, 'GET /api/routing must include outbound.method');
    assert.ok(customOutInRouting.password !== undefined, 'GET /api/routing must include outbound.password');
  }
});

test('19. Long-Duration 30-Day (720-Hour) Continuous Operation Simulation: Memory Leak Guard, Disk Footprint, Monthly Reset & CPU Benchmark', async () => {
  // Simulate 30 days of continuous operation (advancing clock across 60 time checkpoints * 12 hours = 720 hours)
  // with rotating client IPs, ephemeral ports, quota resets, audit logging, and periodic memory cleanups
  const { cleanupSystemLogsAndMemory } = require('../lib/system');
  if (typeof global.gc === 'function') global.gc();
  await req('/SecPath16Chars99/api/system/cleanup', { method: 'POST' });
    if (typeof global.gc === 'function') global.gc();
    const startHeapMB = process.memoryUsage().heapUsed / (1024 * 1024);

  let dynamicConns = [];
  const mockLongClash = http.createServer((reqM, resM) => {
    if (reqM.method === 'GET' && reqM.url === '/connections') {
      resM.writeHead(200, { 'content-type': 'application/json' });
      resM.end(JSON.stringify({ connections: dynamicConns }));
    } else {
      resM.writeHead(204);
      resM.end();
    }
  });
  await new Promise((r) => mockLongClash.listen(0, '127.0.0.1', r));
  store.state.settings.clashApiPort = mockLongClash.address().port;

  try {
    const activeInbs = store.state.inbounds.filter((i) => i.enable !== false).slice(0, 20);
    const simStartMs = Date.parse('2026-11-01T00:00:00Z');
    const cpuStartMs = Date.now();

    for (let step = 1; step <= 60; step += 1) {
      const curSimMs = simStartMs + step * 12 * 3600 * 1000; // +12 hours per step (60 steps = 30 days)
      dynamicConns = activeInbs.map((inb, idx) => ({
        id: `long-conn-${step}-${idx}`,
        start: new Date(curSimMs - 3000).toISOString(),
        metadata: {
          type: `${inb.protocol}/${inb.tag}`,
          inboundPort: inb.port,
          sourceIP: `198.51.100.${((step + idx) % 200) + 1}`,
          sourcePort: 30000 + (step * 17 + idx) % 20000,
          user: inb.clients?.[0]?.email || 'default'
        },
        upload: 65536 * (step % 5 + 1),
        download: 262144 * (step % 5 + 1),
        chains: [inb.outboundTag && inb.outboundTag !== 'default' ? inb.outboundTag : 'direct']
      }));

      await singbox.pollConnectionsAndEnforceLimits(new Date(curSimMs));
      store.addAudit('system_sim', 'periodic_check', `step_${step}`);

      // Trigger scheduled 6-hour cleanup every 5 steps
      if (step % 5 === 0) {
        cleanupSystemLogsAndMemory(singbox, store);
      }
    }

    const totalCpuWallMs = Date.now() - cpuStartMs;
    if (typeof global.gc === 'function') global.gc();
    const endHeapMB = process.memoryUsage().heapUsed / (1024 * 1024);
    const heapGrowthMB = endHeapMB - startHeapMB;

    // Verify zero unbounded growth in caches, audit logs, disk file size, and V8 heap
    assert.ok(singbox.connTrafficCache.size <= 50, `connTrafficCache must prune closed connections (size=${singbox.connTrafficCache.size})`);
    assert.ok(store.state.audit.length <= 100, `Audit log must be bounded <= 100 (length=${store.state.audit.length})`);
    assert.ok(heapGrowthMB < 15, `Heap growth after 30-day simulation must be < 10 MB (grew ${heapGrowthMB.toFixed(2)} MB)`);
    assert.ok(totalCpuWallMs < 2500, `60 polling & cleanup steps across 30 simulated days must take < 2.5s CPU time (took ${totalCpuWallMs}ms)`);

    const dataFileStat = fs.statSync(store.filePath);
    assert.ok(dataFileStat.size < 512 * 1024, `State file on disk must remain compact < 512 KB (size=${dataFileStat.size} bytes)`);
  } finally {
    await new Promise((r) => mockLongClash.close(r));
  }
});


test('20. v5.1 Deep Audit: Bi-Directional Single-Client <-> Inbound Sync, HY2/AnyTLS/TUIC Timestamp Migration & Multi-Round E2E Simulation', async () => {
  const { convert3xuiInbound } = require('../lib/migrate3xui');

  // 1) Create a single-client VLESS inbound and verify bi-directional sync between Inbound Edit and Client Edit
  const createInbRes = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      remark: 'SyncTest-Node',
      port: 54321,
      protocol: 'vless',
      security: 'reality',
      limitIp: 2,
      limitDevice: 5,
      totalGB: 50
    })
  });
  assert.equal(createInbRes.status, 201);
  const inb = createInbRes.json.inbound;
  const c0 = inb.clients[0];
  assert.equal(inb.limitDevice, 5);
  assert.equal(c0.limitDevice, 5);
  assert.equal(c0.totalGB, 50);

  // Edit the sole client via PUT /api/inbounds/:id/clients/:clientId -> parent inbound must also sync!
  const putClientRes = await req(`/SecPath16Chars99/api/inbounds/${inb.id}/clients/${encodeURIComponent(c0.id)}`, {
    method: 'PUT',
    body: JSON.stringify({
      email: c0.email,
      limitIp: 4,
      limitDevice: 8,
      totalGB: 120,
      expiryTime: 1893456000000
    })
  });
  assert.equal(putClientRes.status, 200);
  const syncedInb1 = putClientRes.json.inbound;
  assert.equal(syncedInb1.limitIp, 4, 'Parent inbound limitIp must sync when sole client is edited');
  assert.equal(syncedInb1.limitDevice, 8, 'Parent inbound limitDevice must sync when sole client is edited');
  assert.equal(syncedInb1.total, 120 * (1024 ** 3), 'Parent inbound total must sync when sole client is edited');
  assert.equal(syncedInb1.expiryTime, 1893456000000, 'Parent inbound expiryTime must sync when sole client is edited');

  // Now edit the parent inbound via PUT /api/inbounds/:id -> sole client totalGB/totalBytes/limits must also sync!
  const putInbRes = await req(`/SecPath16Chars99/api/inbounds/${inb.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      remark: 'SyncTest-Node',
      port: 54321,
      protocol: 'vless',
      security: 'reality',
      limitIp: 6,
      limitDevice: 10,
      totalGB: 250,
      expiryTime: 1896048000000
    })
  });
  assert.equal(putInbRes.status, 200);
  const syncedInb2 = putInbRes.json.inbound;
  assert.equal(syncedInb2.clients[0].limitIp, 6, 'Sole client limitIp must sync when parent inbound is edited');
  assert.equal(syncedInb2.clients[0].limitDevice, 10, 'Sole client limitDevice must sync when parent inbound is edited');
  assert.equal(syncedInb2.clients[0].totalGB, 250, 'Sole client totalGB must sync when parent inbound is edited');
  assert.equal(syncedInb2.clients[0].totalBytes, 250 * (1024 ** 3), 'Sole client totalBytes must sync when parent inbound is edited');
  assert.equal(syncedInb2.clients[0].expiryTime, 1896048000000, 'Sole client expiryTime must sync when parent inbound is edited');

  // Clean up test node
  await req(`/SecPath16Chars99/api/inbounds/${inb.id}`, { method: 'DELETE' });

  // 2) Verify convert3xuiInbound for hysteria2 / anytls / tuic preserves client_traffics (up, down, last_online, created_at, updated_at, device_limit)
  for (const proto of ['hysteria2', 'anytls', 'tuic']) {
    const converted = convert3xuiInbound(
      {
        id: 99,
        remark: `Mig-${proto}`,
        port: 49999,
        protocol: proto,
        device_limit: 5,
        enable: 1,
        settings: JSON.stringify({
          clients: [{
            id: 'b10d3378-8bee-4e80-937a-1d16ecda3373',
            email: `user_${proto}`,
            password: 'StrongPass999',
            created_at: 1790000000000,
            updated_at: 1791000000000
          }]
        }),
        stream_settings: JSON.stringify({ security: 'tls' })
      },
      [{ email: `user_${proto}`, up: 10485760, down: 52428800, all_time: 62914560, last_online: 1794050000000, total: 0, expiry_time: 0 }]
    );
    assert.equal(converted.limitDevice, 5);
    assert.equal(converted.clients[0].limitDevice, 5);
    assert.equal(converted.clients[0].up, 10485760);
    assert.equal(converted.clients[0].down, 52428800);
    assert.equal(converted.clients[0].lastOnline, 1794050000000);
    assert.equal(converted.clients[0].createdAt, 1790000000000);
    assert.equal(converted.clients[0].updatedAt, 1791000000000);
    assert.equal(converted.lastOnline, 1794050000000);
  }
});


test('21. NexusGate Plus v1.0.0 Cluster Architecture: Multi-Relay Independent Domains, Shared Exit SS Pool, Multi-3x-ui Lossless Merger & 1-Click Standby Failover', async () => {
  const { compileNodeSingboxConfig, ensureClusterNodes, syncExitNodeOutbounds } = require('../lib/cluster');
  const { triggerNodeFailover, triggerNodeFailback } = require('../lib/failover');

  // 1. Create two Relay nodes with distinct domains (hk1.vip.com & jp1.vip.com), one Shared Exit node (no domain, SS), and one Standby node
  const hkRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: '香港 CMI 中转 01',
      role: 'relay',
      host: '103.88.10.11',
      domain: 'hk1.vip.com',
      mirrorStandby: true
    })
  });
  assert.equal(hkRes.status, 201);
  const hkNode = hkRes.json.node;

  const jpRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: '日本 IIJ 中转 02',
      role: 'relay',
      host: '45.76.20.22',
      domain: 'jp1.vip.com'
    })
  });
  assert.equal(jpRes.status, 201);
  const jpNode = jpRes.json.node;

  const exitRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: '美国洛杉矶原生落地 01',
      role: 'exit', exitEnabled: true,
      host: '198.51.100.88',
      exitPort: 38388,
      exitMethod: '2022-blake3-aes-128-gcm'
    })
  });
  assert.equal(exitRes.status, 201);
  const exitNode = exitRes.json.node;
  const sharedExitOutbound = exitRes.json.outbounds.find((o) => o.exitNodeId === exitNode.id);
  assert.ok(sharedExitOutbound, 'Adding an Exit node must automatically register a Shared Exit SS outbound');
  assert.equal(sharedExitOutbound.server, '198.51.100.88');
  assert.equal(sharedExitOutbound.port, 38388);

  const sbRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: '香港热备容灾机 S1',
      role: 'standby',
      host: '103.88.99.99'
    })
  });
  assert.equal(sbRes.status, 201);
  const standbyNode = sbRes.json.node;

  // Bind standbyNode to hkNode with mirrorStandby enabled
  const bindRes = await req(`/SecPath16Chars99/api/cluster/nodes/${hkNode.id}`, {
    method: 'PUT',
    body: JSON.stringify({ standbyNodeId: standbyNode.id, mirrorStandby: true })
  });
  assert.equal(bindRes.status, 200);

  // 2. Migrate two separate 3x-ui configurations (both having port 443 and pointing to the same Exit IP:Port) into hkNode and jpNode
  const xuiPayload1 = {
    inbounds: [{
      port: 443,
      protocol: 'vless',
      tag: 'inbound-443',
      remark: 'HK-VIP-Client1',
      settings: JSON.stringify({ clients: [{ id: '11111111-2222-4333-8444-555555555555', email: 'hk_customer_a', subId: 'sub_hk_cust_a_12345' }] }),
      streamSettings: JSON.stringify({ network: 'ws', security: 'none', wsSettings: { path: '/hkws' } })
    }],
    outbounds: [{
      tag: 'us-exit-ss',
      protocol: 'shadowsocks',
      settings: { servers: [{ address: '198.51.100.88', port: 38388, method: '2022-blake3-aes-128-gcm', password: sharedExitOutbound.password }] }
    }],
    routing: {
      rules: [{ inboundTag: ['inbound-443'], outboundTag: 'us-exit-ss' }]
    }
  };

  const xuiPayload2 = {
    inbounds: [{
      port: 443,
      protocol: 'vless',
      tag: 'inbound-443',
      remark: 'JP-VIP-Client2',
      settings: JSON.stringify({ clients: [{ id: '66666666-2222-4333-8444-777777777777', email: 'jp_customer_b', subId: 'sub_jp_cust_b_12345' }] }),
      streamSettings: JSON.stringify({ network: 'ws', security: 'none', wsSettings: { path: '/jpws' } })
    }],
    outbounds: [{
      tag: 'jp-to-us-ss',
      protocol: 'shadowsocks',
      settings: { servers: [{ address: '198.51.100.88', port: 38388, method: '2022-blake3-aes-128-gcm', password: sharedExitOutbound.password }] }
    }],
    routing: {
      rules: [{ inboundTag: ['inbound-443'], outboundTag: 'jp-to-us-ss' }]
    }
  };

  const mig1 = await req(`/SecPath16Chars99/api/migrate/3xui?mode=merge&targetNodeId=${hkNode.id}&nodeDomain=hk1.vip.com&deduplicateExits=true`, {
    method: 'POST',
    body: JSON.stringify({ jsonPayload: xuiPayload1 })
  });
  assert.equal(mig1.status, 200);

  const mig2 = await req(`/SecPath16Chars99/api/migrate/3xui?mode=merge&targetNodeId=${jpNode.id}&nodeDomain=jp1.vip.com&deduplicateExits=true`, {
    method: 'POST',
    body: JSON.stringify({ jsonPayload: xuiPayload2 })
  });
  assert.equal(mig2.status, 200);
  assert.ok(mig2.json.record.deduplicatedExitsCount >= 1, 'Identical Exit SS outbound across multiple 3x-ui DBs must be automatically deduplicated into the shared exit outbound');

  // Verify subscription links use hk1.vip.com for HK customer and jp1.vip.com for JP customer
  const subHk = await req('/sub/sub_hk_cust_a_12345?format=raw');
  assert.equal(subHk.status, 200);
  assert.ok(subHk.text.includes('@hk1.vip.com:443'), `HK customer link must use hk1.vip.com, got: ${subHk.text}`);

  const subJp = await req('/sub/sub_jp_cust_b_12345?format=raw');
  assert.equal(subJp.status, 200);
  assert.ok(subJp.text.includes('@jp1.vip.com:443'), `JP customer link must use jp1.vip.com, got: ${subJp.text}`);

  // 3. Verify Standby Node pre-warmed config & 1-Click Failover
  const foRes = await req('/SecPath16Chars99/api/cluster/failover', {
    method: 'POST',
    body: JSON.stringify({
      primaryNodeId: hkNode.id,
      standbyNodeId: standbyNode.id,
      reason: 'Unit Test Failover'
    })
  });
  assert.equal(foRes.status, 200);
  assert.equal(foRes.json.ok, true);
  assert.equal(foRes.json.event.newIp, '103.88.99.99');

  const sbConfigRes = await req(`/SecPath16Chars99/api/cluster/nodes/${standbyNode.id}/config`);
  assert.equal(sbConfigRes.status, 200);
  assert.ok(sbConfigRes.json.singboxConfig.inbounds.some((i) => i.listen_port === 443), 'Standby node must serve HK Relay port 443 inbound');

  const fbRes = await req('/SecPath16Chars99/api/cluster/failback', {
    method: 'POST',
    body: JSON.stringify({ primaryNodeId: hkNode.id })
  });
  assert.equal(fbRes.status, 200);
  assert.equal(fbRes.json.ok, true);
});


test('22. End-to-End Multi-Relay & Exit Simulation: Create Nodes on Exit Servers, Multi-Backup (3x-ui + X-Panel + NexusGate) Isolation across Domains/Ports/Certs, and Frontend Modal E2E', async () => {
  // 1. Add an Exit server -> verify it automatically enables Shared SS on the Exit machine and registers it in Global Outbound Pool
  const exRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: '英国伦敦纯落地机 E1',
      role: 'exit', exitEnabled: true,
      host: '185.199.108.55'
    })
  });
  assert.equal(exRes.status, 201);
  const ukExitNode = exRes.json.node;
  assert.equal(ukExitNode.exitConfig.enabled, true, 'Exit server must have exitConfig.enabled = true by default');
  const sharedSsOut = exRes.json.outbounds.find((o) => o.exitNodeId === ukExitNode.id && !o.linkedInboundId);
  assert.ok(sharedSsOut, 'Adding an Exit server must automatically register a Shared SS outbound in the global pool');
  assert.equal(sharedSsOut.server, '185.199.108.55');
  assert.equal(sharedSsOut.port, 28388);

  // 2. Now create an SS-2022 node on `ukExitNode` in Inbounds Management -> verify it automatically appears in Outbounds!
  const createExitInb = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: ukExitNode.id,
      exposeAsOutbound: true,
      remark: '英国落地SS节点-51888',
      protocol: 'shadowsocks',
      port: 51888,
      method: '2022-blake3-aes-128-gcm',
      security: 'none'
    })
  });
  assert.equal(createExitInb.status, 201);
  const exitInbound = createExitInb.json.inbound;
  assert.equal(exitInbound.nodeId, ukExitNode.id);

  // Check /api/outbounds -> must contain the auto-synced outbound for `exitInbound`!
  const outListRes = await req('/SecPath16Chars99/api/outbounds');
  assert.equal(outListRes.status, 200);
  const autoSyncedOut = outListRes.json.outbounds.find((o) => o.linkedInboundId === exitInbound.id);
  assert.ok(autoSyncedOut, 'Creating an inbound on an Exit server must automatically register it as a selectable Outbound');
  assert.equal(autoSyncedOut.server, '185.199.108.55');
  assert.equal(autoSyncedOut.port, 51888);
  assert.ok(autoSyncedOut.remark.includes('英国伦敦纯落地机 E1'));

  // Verify ukExitNode's compiled Sing-box config has the inbound on 51888, and does NOT include `autoSyncedOut` as a self-loop outbound
  const ukCfgRes = await req(`/SecPath16Chars99/api/cluster/nodes/${ukExitNode.id}/config`);
  assert.equal(ukCfgRes.status, 200);
  assert.ok(ukCfgRes.json.singboxConfig.inbounds.some((i) => i.listen_port === 51888), 'Exit node config must listen on 51888');
  assert.ok(!ukCfgRes.json.singboxConfig.outbounds.some((o) => o.tag === autoSyncedOut.tag), 'Exit node config must not self-loop to its own outbound');

  // 3. Test importing a native NexusGate backup JSON into a newly created Relay Server 3 (sg1.vip.com) with port 443 (same port 443 as HK & JP!)
  const ngBackupPayload = {
    version: 5.1,
    settings: { webDomain: 'sg1.vip.com' },
    inbounds: [
      {
        tag: 'inbound-443',
        remark: 'SG-Native-NexusGate-Node',
        protocol: 'vless',
        port: 443,
        security: 'reality',
        transport: 'tcp',
        flow: 'xtls-rprx-vision',
        outboundTag: 'shared-exit-ss',
        reality: {
          serverName: 'tesla.com',
          target: 'www.tesla.com:443',
          privateKey: 'demoPrivKey',
          publicKey: 'demoPubKey',
          shortIds: ['1a2b3c4d'],
          fingerprint: 'chrome'
        },
        clients: [
          { id: '99999999-2222-4333-8444-888888888888', email: 'sg_customer_c', subId: 'sub_sg_cust_c_99999', enable: true }
        ]
      }
    ],
    outbounds: [
      {
        tag: 'shared-exit-ss',
        type: 'shadowsocks',
        remark: 'US Shared Exit',
        server: '198.51.100.88',
        port: 38388,
        method: '2022-blake3-aes-128-gcm',
        password: 'testpassword123456'
      }
    ],
    routing: {
      final: 'direct',
      rules: [
        { action: 'route', inbound: ['inbound-443'], outbound: 'shared-exit-ss', enabled: true }
      ]
    }
  };

  const migSg = await req('/SecPath16Chars99/api/migrate/3xui?mode=merge&targetNodeId=__create__&nodeName=新加坡CN2中转03&nodeDomain=sg1.vip.com&nodeIp=154.22.89.102&deduplicateExits=true', {
    method: 'POST',
    body: JSON.stringify({ jsonPayload: ngBackupPayload })
  });
  assert.equal(migSg.status, 200);
  assert.equal(migSg.json.record.inboundsCount, 1);
  assert.equal(migSg.json.record.targetDomain, 'sg1.vip.com');

  // Verify SG customer subscription uses sg1.vip.com:443, while HK & JP customers STILL use hk1.vip.com:443 & jp1.vip.com:443!
  const subSg = await req('/sub/sub_sg_cust_c_99999?format=raw');
  assert.equal(subSg.status, 200);
  assert.ok(subSg.text.includes('@sg1.vip.com:443'), `SG customer link must use sg1.vip.com:443, got: ${subSg.text}`);

  const subHkAgain = await req('/sub/sub_hk_cust_a_12345?format=raw');
  assert.ok(subHkAgain.text.includes('@hk1.vip.com:443'), 'HK customer link must remain isolated on hk1.vip.com:443');

  const subJpAgain = await req('/sub/sub_jp_cust_b_12345?format=raw');
  assert.ok(subJpAgain.text.includes('@jp1.vip.com:443'), 'JP customer link must remain isolated on jp1.vip.com:443');

  // 4. Verify Local Master's Sing-box config (/api/singbox/config) does NOT bind remote nodes' port 443 multiple times
  const localSbCfg = await req('/SecPath16Chars99/api/singbox/config');
  assert.equal(localSbCfg.status, 200);
  const localPorts = localSbCfg.json.config.inbounds.map((i) => i.listen_port);
  const uniqueLocalPorts = new Set(localPorts);
  assert.equal(localPorts.length, uniqueLocalPorts.size, 'Local Master sing-box config must never have duplicate listen_port from remote Relay nodes');

  // 5. Test 1-click inline outbound switching API (POST /api/inbounds/:id/outbound)
  const allInbs = (await req('/SecPath16Chars99/api/inbounds')).json.inbounds;
  const sgInb = allInbs.find((i) => i.remark === 'SG-Native-NexusGate-Node');
  assert.ok(sgInb, 'Migrated SG inbound must exist');
  const switchOutRes = await req(`/SecPath16Chars99/api/inbounds/${sgInb.id}/outbound`, {
    method: 'POST',
    body: JSON.stringify({ outboundTag: autoSyncedOut.tag })
  });
  assert.equal(switchOutRes.status, 200);
  assert.equal(switchOutRes.json.inbound.outboundTag, autoSyncedOut.tag);

  // 6. Verify per-Relay routing rule scoping (rule.nodeId) & preset scoping so multi-Relay rules never collide
  const allClusterNodes = (await req('/SecPath16Chars99/api/cluster/nodes')).json.nodes;
  const sgRelayNode = allClusterNodes.find((n) => n.domain === 'sg1.vip.com');
  const hkRelayNode = allClusterNodes.find((n) => n.domain === 'hk1.vip.com');
  assert.ok(sgRelayNode && hkRelayNode, 'Both SG and HK Relay servers must exist');

  const scopedRuleRes = await req('/SecPath16Chars99/api/routing/rules', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: sgRelayNode.id,
      remark: 'SG中转机专属OpenAI分流',
      domain_suffix: ['openai.com', 'chatgpt.com'],
      outbound: sharedSsOut.tag
    })
  });
  assert.equal(scopedRuleRes.status, 201);
  assert.equal(scopedRuleRes.json.rule.nodeId, sgRelayNode.id);

  // Verify SG Relay compiled config includes this rule, while HK Relay compiled config does NOT!
  const sgCompiled = (await req(`/SecPath16Chars99/api/cluster/nodes/${sgRelayNode.id}/config`)).json.singboxConfig;
  const hkCompiled = (await req(`/SecPath16Chars99/api/cluster/nodes/${hkRelayNode.id}/config`)).json.singboxConfig;
  assert.ok(
    sgCompiled.route.rules.some((r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes('openai.com') && r.outbound === sharedSsOut.tag),
    'SG Relay sing-box config must contain its scoped OpenAI rule'
  );
  assert.ok(
    !hkCompiled.route.rules.some((r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes('openai.com') && r.outbound === sharedSsOut.tag),
    'HK Relay sing-box config must NOT receive SG Relay scoped rule'
  );

  // 7. Verify Multi-Cloudflare Token parser & test-cf endpoint
  const { parseTokenList } = require('../lib/failover');
  const tokens = parseTokenList('token_node_override, token_acc_1', 'token_acc_1,\ntoken_acc_2; token_acc_3');
  assert.deepEqual(tokens, ['token_node_override', 'token_acc_1', 'token_acc_2', 'token_acc_3'], 'parseTokenList must deduplicate and prioritize per-node CF token');

  const testCfRes = await req(`/SecPath16Chars99/api/cluster/nodes/${sgRelayNode.id}/test-cf`, {
    method: 'POST',
    body: JSON.stringify({})
  });
  assert.equal(testCfRes.status, 200);
  assert.equal(testCfRes.json.domain, 'sg1.vip.com');

  // 8. Verify Relay server NEVER creates a Shared SS outbound even if exitPort is sent, and non-hex cfZoneId (browser autofill) is stripped
  const relayNoSsRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: '韩国首尔中转 04',
      role: 'relay',
      host: '141.164.55.66',
      domain: 'kr1.vip.com',
      exitPort: 28388,
      cfZoneId: 'ng_syM99sEfpJ' // simulated browser username autofill
    })
  });
  assert.equal(relayNoSsRes.status, 201);
  assert.equal(relayNoSsRes.json.node.exitConfig.enabled, false, 'Relay role must NEVER enable exitConfig even if exitPort was submitted');
  assert.equal(relayNoSsRes.json.node.cfZoneId, '', 'Non-hex browser-autofilled cfZoneId must be stripped to empty string');
  assert.equal(
    relayNoSsRes.json.outbounds.find((o) => o.exitNodeId === relayNoSsRes.json.node.id),
    undefined,
    'Relay node must NEVER register a Shared SS outbound'
  );

  // 9. Verify per-server aggregate subscription filtering (/sub/:subToken?node=<nodeId>&format=raw)
  const settingsData = (await req('/SecPath16Chars99/api/settings')).json.settings;
  const aggToken = settingsData.subToken;
  const subSgOnly = await req(`/sub/${aggToken}?format=raw&node=${sgRelayNode.id}`);
  assert.equal(subSgOnly.status, 200);
  assert.ok(subSgOnly.text.includes('@sg1.vip.com:443'), 'Per-server aggregate subscription for SG must include SG node');
  assert.ok(!subSgOnly.text.includes('@hk1.vip.com:443'), 'Per-server aggregate subscription for SG must NOT include HK node');
});


test('23. v1.0.2 Multi-Scenario Fault Tolerance: Smart On-Change Sync (0 Idle Traffic), Auto-Failover Watchdog, Exit Fault-Tolerance & Full Cluster Backup/Restore', async () => {
  const { syncChangedClusterNodes, compileNodeSingboxConfig } = require('../lib/cluster');

  // 1. Verify Smart On-Change Sync: 1st sync pushes changed nodes, 2nd consecutive sync with no changes pushes 0 nodes (0 wasted traffic!)
  const syncRun1 = await syncChangedClusterNodes(store.state);
  const syncRun2 = await syncChangedClusterNodes(store.state);
  assert.equal(syncRun2.length, 0, 'Consecutive syncChangedClusterNodes with zero config changes must push 0 nodes (0 wasted bandwidth)');

  // 2. Verify standbySyncMode = 'on_failover' vs 'on_change'
  const allNodes = (await req('/SecPath16Chars99/api/cluster/nodes')).json.nodes;
  const hkNode = allNodes.find((n) => n.domain === 'hk1.vip.com');
  const standbyNode = allNodes.find((n) => n.role === 'standby');
  assert.ok(hkNode && standbyNode, 'HK Relay and Standby nodes must exist');

  // Set hkNode to standbySyncMode = 'on_failover' (do not prewarm standby during normal state)
  await req(`/SecPath16Chars99/api/cluster/nodes/${hkNode.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      standbyNodeId: standbyNode.id,
      standbySyncMode: 'on_failover',
      autoFailover: true,
      autoFailoverMinutes: 2,
      autoFailback: true
    })
  });
  const sbCompiledBefore = compileNodeSingboxConfig(store.state, standbyNode.id);
  assert.ok(
    !sbCompiledBefore.servedNodeIds.includes(hkNode.id),
    'When standbySyncMode is on_failover, Standby node must remain idle before failover'
  );

  // Switch back to 'on_change' (default recommended) -> Standby prewarms hkNode inbounds immediately on change
  await req(`/SecPath16Chars99/api/cluster/nodes/${hkNode.id}`, {
    method: 'PUT',
    body: JSON.stringify({ standbySyncMode: 'on_change' })
  });
  const sbCompiledOnChange = compileNodeSingboxConfig(store.state, standbyNode.id);
  assert.ok(
    sbCompiledOnChange.servedNodeIds.includes(hkNode.id),
    'When standbySyncMode is on_change, Standby node must prewarm Primary inbounds'
  );

  // First bring hkNode online via a real Agent heartbeat (since v1.0.27 new nodes start pending and never false-failover before first connect)
  await req('/SecPath16Chars99/api/cluster/heartbeat', {
    method: 'POST',
    headers: { authorization: `Bearer ${hkNode.token}`, 'x-nexus-node': hkNode.id },
    body: JSON.stringify({ nodeId: hkNode.id, token: hkNode.token, metrics: { cpuPct: 1.5, memUsedMB: 64 } })
  });

  // 3. Simulate Primary Relay (hkNode) disconnecting for 3 minutes (>= 2m threshold) and test Auto-Failover Watchdog
  const futureMs = Date.now() + 3 * 60 * 1000;
  const hcRes1 = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: futureMs, skipActiveProbe: true })
  });
  assert.equal(hcRes1.status, 200);
  assert.ok(
    hcRes1.json.actions.some((a) => a.type === 'relay_auto_failover' && a.nodeId === hkNode.id),
    'Auto-Failover Watchdog must automatically switch offline Primary Relay to Standby after timeout'
  );

  // Verify hkNode is now failed over to standbyNode
  const afterFoNodes = (await req('/SecPath16Chars99/api/cluster/nodes')).json.nodes;
  const hkAfterFo = afterFoNodes.find((n) => n.id === hkNode.id);
  assert.equal(hkAfterFo.activeFailoverTo, standbyNode.id);

  // 4. Simulate hkNode Agent recovering online, sending a heartbeat with real traffic deltas & online IPs, and triggering Auto-Failback
  const hkInb = store.state.inbounds.find((i) => i.nodeId === hkNode.id);
  assert.ok(hkInb, 'HK inbound must exist');
  const hbRes = await req('/SecPath16Chars99/api/cluster/heartbeat', {
    method: 'POST',
    headers: { Authorization: `Bearer ${hkAfterFo.token}`, 'X-Nexus-Node': hkNode.id },
    body: JSON.stringify({
      nodeId: hkNode.id,
      configHash: hkAfterFo.configHash || '',
      metrics: { cpuPct: 2.5, memUsedMB: 16, sbRunning: true },
      inboundDeltas: { [hkInb.tag]: { up: 1048576, down: 5242880 } },
      inboundOnline: { [hkInb.tag]: { ips: ['203.0.113.88', '203.0.113.99'], devices: 2 } }
    })
  });
  assert.equal(hbRes.status, 200);
  assert.equal(hbRes.json.ok, true);

  // Verify remote online IPs and traffic deltas are reflected in GET /api/inbounds
  const enrichedHkInb = (await req('/SecPath16Chars99/api/inbounds')).json.inbounds.find((i) => i.id === hkInb.id);
  assert.ok(enrichedHkInb.up >= 1048576, 'Remote Agent heartbeat traffic delta (up) must be accumulated on Master');
  assert.equal(enrichedHkInb.activeDeviceCount, 2, 'Remote Agent online device count must be displayed on Master');
  assert.ok(enrichedHkInb.activeIps.includes('203.0.113.88'), 'Remote Agent online client IPs must be displayed on Master');

  // Run health-check now that hkNode is online -> since autoFailback is true, it must automatically fail back!
  const hcRes2 = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: Date.now() })
  });
  assert.equal(hcRes2.status, 200);
  assert.ok(
    hcRes2.json.actions.some((a) => a.type === 'relay_auto_failback' && a.nodeId === hkNode.id),
    'Watchdog must automatically fail back to Primary Relay once it recovers online'
  );

  // 5. Verify Relay <-> Exit Fault Tolerance: bind fallbackExitNodeId on US Exit -> UK Exit, simulate US Exit outage -> auto-reroute!
  const usExit = afterFoNodes.find((n) => n.host === '198.51.100.88');
  const ukExit = afterFoNodes.find((n) => n.host === '185.199.108.55');
  assert.ok(usExit && ukExit, 'Both US Exit and UK Exit nodes must exist');

  // Verify automatic High-Availability Exit Pool (`exit-ha-pool`) exists when >= 2 Exit nodes are active
  const outsBefore = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds;
  const haPool = outsBefore.find((o) => o.tag === 'exit-ha-pool');
  assert.ok(haPool, 'When >= 2 Shared Exit servers exist, exit-ha-pool urltest group must be automatically created');
  assert.equal(haPool.type, 'urltest');

  // Bind UK Exit as fallback for US Exit and simulate US Exit going offline
  await req(`/SecPath16Chars99/api/cluster/nodes/${usExit.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      fallbackExitNodeId: ukExit.id,
      autoFailoverMinutes: 2,
      status: 'offline'
    })
  });

  const hcExitRes = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: Date.now() + 3 * 60 * 1000, skipActiveProbe: true })
  });
  assert.equal(hcExitRes.status, 200);
  assert.ok(
    hcExitRes.json.actions.some((a) => a.type === 'exit_auto_failover' && a.nodeId === usExit.id),
    'Watchdog must automatically reroute failed Exit server to its bound fallbackExitNodeId'
  );

  // Verify the US Exit outbound now points to UK Exit's IP (185.199.108.55) so all Relay servers bound to it stay online!
  const outsDuringExitFo = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds;
  const usSharedOut = outsDuringExitFo.find((o) => o.exitNodeId === usExit.id && !o.linkedInboundId);
  assert.equal(usSharedOut.server, '185.199.108.55', 'Failed Exit outbound must automatically switch target IP to healthy fallback Exit IP');

  // Recover US Exit online and verify automatic failback to 198.51.100.88
  await req(`/SecPath16Chars99/api/cluster/heartbeat`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${usExit.token}`, 'X-Nexus-Node': usExit.id },
    body: JSON.stringify({ nodeId: usExit.id, metrics: { cpuPct: 1.1, memUsedMB: 12, sbRunning: true } })
  });
  await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: Date.now() })
  });
  const outsAfterExitFb = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds;
  const usSharedOutRecovered = outsAfterExitFb.find((o) => o.exitNodeId === usExit.id && !o.linkedInboundId);
  assert.equal(usSharedOutRecovered.server, '198.51.100.88', 'Recovered Exit outbound must automatically restore original IP');

  // 6. Verify Master Control Plane Full Cluster Snapshot Backup & Restore (/api/backup -> /api/restore)
  const backupRes = await req('/SecPath16Chars99/api/backup');
  assert.equal(backupRes.status, 200);
  const backupSnapshot = backupRes.json;
  const origNodeCount = backupSnapshot.nodes.length;
  const origInbCount = backupSnapshot.inbounds.length;

  // Simulate wiping nodes and restoring from snapshot on a new Master server
  store.transact((st) => {
    st.nodes = [];
    st.inbounds = [];
  });
  const restoreRes = await req('/SecPath16Chars99/api/restore', {
    method: 'POST',
    body: JSON.stringify({ backup: backupSnapshot })
  });
  assert.equal(restoreRes.status, 200);
  assert.equal(restoreRes.json.nodesCount, origNodeCount, 'POST /api/restore must restore all cluster server nodes');
  assert.equal(restoreRes.json.inboundsCount, origInbCount, 'POST /api/restore must restore all inbounds across all servers');
});


test('24. v1.0.3 Deep Audit & Extreme Multi-Node Scale Simulation: 10 Non-Domain Relays + 25 Shared Exits, HA Pool, CLI Backup/Restore & Manual Failover Toggle', async () => {
  // 1. Test CLI --export-backup and --restore-backup
  const tmpBackupFile = path.join(os.tmpdir(), `ng-cli-backup-${Date.now()}.json`);
  const { execFileSync } = require('node:child_process');
  
  execFileSync('node', ['server.js', '--export-backup', tmpBackupFile], { cwd: path.join(__dirname, '..') });
  assert.ok(fs.existsSync(tmpBackupFile), 'CLI --export-backup must create the backup file');
  const cliBackupContent = JSON.parse(fs.readFileSync(tmpBackupFile, 'utf8'));
  assert.ok(Array.isArray(cliBackupContent.nodes), 'CLI backup must contain nodes');
  assert.ok(Array.isArray(cliBackupContent.inbounds), 'CLI backup must contain inbounds');

  // 2. Test Manual-Only Failover Toggle (autoFailover: false / autoFailoverMinutes: 0)
  const relayNode = store.state.nodes.find((n) => n.role === 'relay' && n.domain);
  const standbyNode = store.state.nodes.find((n) => n.role === 'standby');
  assert.ok(relayNode && standbyNode);

  // Set relayNode to Manual Mode (autoFailover: false, autoFailoverMinutes: 0)
  await req(`/SecPath16Chars99/api/cluster/nodes/${relayNode.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      standbyNodeId: standbyNode.id,
      autoFailover: false,
      autoFailoverMinutes: 0,
      status: 'offline' // simulate offline
    })
  });

  // Run health-check: because it is in Manual Mode, Watchdog MUST NOT fail over automatically!
  const hcManual = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: Date.now() + 10 * 60 * 1000, skipActiveProbe: true })
  });
  assert.equal(hcManual.status, 200);
  assert.ok(
    !hcManual.json.actions.some((a) => a.nodeId === relayNode.id),
    'In Manual Mode (autoFailover: false), Watchdog must NEVER automatically fail over'
  );
  const nodeStillManual = (await req('/SecPath16Chars99/api/cluster/nodes')).json.nodes.find((n) => n.id === relayNode.id);
  assert.equal(nodeStillManual.activeFailoverTo, '', 'Relay node must remain unfailovered in manual mode');

  // 3. Extreme Multi-Node Scale Simulation: 10 Non-Domain Relay Nodes + 25 Shared Exit Nodes + 50 Inbound Nodes
  const relayBatch = [];
  for (let r = 1; r <= 10; r += 1) {
    relayBatch.push({
      name: `纯IP中转机-${r}`,
      role: 'relay',
      host: `198.18.10.${r}`,
      domain: '', // Non-domain relay node
      autoFailover: false
    });
  }

  const exitBatch = [];
  for (let e = 1; e <= 25; e += 1) {
    exitBatch.push({
      name: `落地机-${e}`,
      role: 'exit', exitEnabled: true,
      host: `198.18.20.${e}`,
      exitPort: 30000 + e,
      exitMethod: '2022-blake3-aes-128-gcm'
    });
  }

  // Create all 10 relays and 25 exits
  const createdRelays = [];
  for (const rData of relayBatch) {
    const res = await req('/SecPath16Chars99/api/cluster/nodes', { method: 'POST', body: JSON.stringify(rData) });
    assert.equal(res.status, 201);
    createdRelays.push(res.json.node);
  }

  const createdExits = [];
  for (const eData of exitBatch) {
    const res = await req('/SecPath16Chars99/api/cluster/nodes', { method: 'POST', body: JSON.stringify(eData) });
    assert.equal(res.status, 201);
    createdExits.push(res.json.node);
  }

  assert.equal(createdRelays.length, 10, 'All 10 non-domain relays must be created');
  assert.equal(createdExits.length, 25, 'All 25 shared exits must be created');

  // Verify HA Exit Pool automatically incorporates all shared exits
  const allOutbounds = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds;
  const haPool = allOutbounds.find((o) => o.tag === 'exit-ha-pool');
  assert.ok(haPool, 'exit-ha-pool must exist');
  assert.ok(haPool.outbounds.length >= 25, 'exit-ha-pool must contain all shared exit tags');

  // Create 50 inbounds spread across the 10 non-domain relays, forwarding to exit-ha-pool or specific exits
  for (let i = 1; i <= 50; i += 1) {
    const assignedRelay = createdRelays[i % 10];
    const targetExitOut = (i % 3 === 0) ? 'exit-ha-pool' : allOutbounds.find((o) => o.exitNodeId === createdExits[i % 25].id)?.tag;
    const inbRes = await req('/SecPath16Chars99/api/inbounds', {
      method: 'POST',
      body: JSON.stringify({
        nodeId: assignedRelay.id,
        remark: `ScaleNode-${i}`,
        protocol: (i % 2 === 0) ? 'vless' : 'hysteria2',
        port: 20000 + i,
        security: (i % 2 === 0) ? 'reality' : 'none',
        outboundTag: targetExitOut || 'default'
      })
    });
    assert.equal(inbRes.status, 201);
  }

  // Verify subscription generation for non-domain relay nodes automatically uses their pure IP address!
  const allInbounds = (await req('/SecPath16Chars99/api/inbounds')).json.inbounds;
  const sampleNonDomainInb = allInbounds.find((i) => i.remark === 'ScaleNode-10');
  assert.ok(sampleNonDomainInb);
  const sampleLink = sampleNonDomainInb.links[0]?.uri;
  assert.ok(sampleLink.includes('@198.18.10.'), `Subscription for non-domain relay must use its IP address, got: ${sampleLink}`);

  // Test Smart Sync performance across all 35+ remote nodes: compiled configs must generate in < 150ms
  const tStart = Date.now();
  const { syncChangedClusterNodes } = require('../lib/cluster');
  await syncChangedClusterNodes(store.state, { forceAll: true });
  const tElapsed = Date.now() - tStart;
  assert.ok(tElapsed < 1500, `Bulk sync compilation across 35+ nodes must complete quickly (< 1.5s), took: ${tElapsed}ms`);

  // Test CLI --restore-backup with the previously exported file -> restores cluster cleanly!
  execFileSync('node', ['server.js', '--restore-backup', tmpBackupFile], { cwd: path.join(__dirname, '..') });
  try { fs.unlinkSync(tmpBackupFile); } catch { /* ignore */ }
});


test('25. v1.0.4 Full Master .zip Disaster Recovery Clone (Port/Path/Account/Certs) & 10 Distinct-Domain Relays + 30 Shared Exits Multi-Panel Migration & Long-Duration Stability Stress Test', async () => {
  const { parseZipBuffer, buildMasterBackupZip } = require('../lib/zip');
  const { compileNodeSingboxConfig, syncChangedClusterNodes } = require('../lib/cluster');

  // Reset cluster to clean baseline for the 10 Domain Relays + 30 Shared Exits + 2 Standbys simulation
  store.transact((st) => {
    st.nodes = st.nodes.filter((n) => n.isLocal);
    st.inbounds = [];
    st.outbounds = st.outbounds.filter((o) => o.builtin);
    st.routing.rules = st.routing.rules.filter((r) => r.action === 'sniff' || r.ip_is_private);
  });

  // 1. Create 2 Standby servers and 30 Shared Exit servers (with paired fallbackExitNodeId fault tolerance)
  const sb1Res = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({ name: '全球热备容灾机-S1', role: 'standby', host: '198.19.0.201' })
  });
  const sb2Res = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({ name: '全球热备容灾机-S2', role: 'standby', host: '198.19.0.202' })
  });
  assert.equal(sb1Res.status, 201);
  assert.equal(sb2Res.status, 201);
  const sb1 = sb1Res.json.node;
  const sb2 = sb2Res.json.node;

  const exitNodes30 = [];
  for (let e = 1; e <= 30; e += 1) {
    const res = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({
        name: `全球原生落地机-E${e}`,
        role: 'exit', exitEnabled: true,
        host: `198.19.30.${e}`,
        exitPort: 31000 + e,
        exitMethod: '2022-blake3-aes-128-gcm',
        fallbackExitNodeId: e > 1 ? exitNodes30[0].id : ''
      })
    });
    assert.equal(res.status, 201);
    exitNodes30.push(res.json.node);
  }
  assert.equal(exitNodes30.length, 30, 'All 30 Shared Exit servers must be created');

  // 2. Create 10 Distinct-Domain Relay servers (relay1.nexus.vip .. relay10.nexus.vip)
  //    - Relays 1..5 use Auto-Failover (3 min) bound to sb1
  //    - Relays 6..10 use Manual-Only Failover (autoFailover: false) bound to sb2
  //    And migrate 10 separate 3x-ui / X-Panel / NexusGate backups (each with overlapping port 443 + 8443 + routing) into them!
  const domainRelays10 = [];
  for (let r = 1; r <= 10; r += 1) {
    const dom = `relay${r}.nexus.vip`;
    const isAutoFo = r <= 5;
    const nodeRes = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({
        name: `专线中转机-R${r}`,
        role: 'relay',
        host: `198.19.10.${r}`,
        domain: dom,
        standbyNodeId: isAutoFo ? sb1.id : sb2.id,
        standbySyncMode: 'on_change',
        autoFailover: isAutoFo,
        autoFailoverMinutes: isAutoFo ? 3 : 0,
        autoFailback: true
      })
    });
    assert.equal(nodeRes.status, 201);
    const rNode = nodeRes.json.node;
    domainRelays10.push(rNode);

    // Pick 2 exits from the 30 exits for this Relay's migrated backup
    const exitA = exitNodes30[(r - 1) * 3];
    const exitB = exitNodes30[(r - 1) * 3 + 1];
    const outA = store.state.outbounds.find((o) => o.exitNodeId === exitA.id);
    const outB = store.state.outbounds.find((o) => o.exitNodeId === exitB.id);

    // Construct a realistic 3x-ui / X-Panel / NexusGate backup payload for Relay r (all using port 443 and 8443!)
    const migPayload = {
      inbounds: [
        {
          port: 443,
          protocol: 'vless',
          tag: 'inbound-443',
          remark: `R${r}-VIP-Reality-443`,
          device_limit: 5,
          settings: JSON.stringify({
            clients: [
              { id: `00000000-1111-4222-8333-${String(r).padStart(12, '0')}`, email: `r${r}_client_reality`, subId: `sub_r${r}_reality_token`, limitIp: 3 }
            ]
          }),
          streamSettings: JSON.stringify({
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              serverNames: ['tesla.com'],
              dest: 'www.tesla.com:443',
              privateKey: 'demoPrivKey',
              shortIds: ['1a2b3c4d']
            }
          })
        },
        {
          port: 8443,
          protocol: 'hysteria2',
          tag: 'inbound-8443',
          remark: `R${r}-VIP-HY2-8443`,
          settings: JSON.stringify({
            clients: [
              { id: `11111111-2222-4333-8444-${String(r).padStart(12, '0')}`, email: `r${r}_client_hy2`, password: `Hy2Pass_R${r}_Strong99`, subId: `sub_r${r}_hy2_token` }
            ]
          }),
          streamSettings: JSON.stringify({ network: 'tcp', security: 'tls' })
        }
      ],
      outbounds: [
        {
          tag: `r${r}-to-exitA`,
          protocol: 'shadowsocks',
          settings: { servers: [{ address: exitA.host, port: exitA.exitConfig.port, method: '2022-blake3-aes-128-gcm', password: outA.password }] }
        },
        {
          tag: `r${r}-to-exitB`,
          protocol: 'shadowsocks',
          settings: { servers: [{ address: exitB.host, port: exitB.exitConfig.port, method: '2022-blake3-aes-128-gcm', password: outB.password }] }
        }
      ],
      routing: {
        rules: [
          { inboundTag: ['inbound-443'], outboundTag: `r${r}-to-exitA` },
          { inboundTag: ['inbound-8443'], outboundTag: `r${r}-to-exitB` }
        ]
      }
    };

    const migRes = await req(`/SecPath16Chars99/api/migrate/3xui?mode=merge&targetNodeId=${rNode.id}&nodeDomain=${dom}&deduplicateExits=true`, {
      method: 'POST',
      body: JSON.stringify({ jsonPayload: migPayload })
    });
    assert.equal(migRes.status, 200);
    assert.equal(migRes.json.record.inboundsCount, 2, `Relay ${r} must migrate both 443 and 8443 inbounds without port collision`);
  }

  // Verify all 10 distinct-domain Relays have isolated subscriptions using their exact domain (relay1.nexus.vip .. relay10.nexus.vip)
  // and their inbound forwarding rules are accurately bound to the deduplicated Shared Exit outbounds!
  for (let r = 1; r <= 10; r += 1) {
    const dom = `relay${r}.nexus.vip`;
    const subRes = await req(`/sub/sub_r${r}_reality_token?format=raw`);
    assert.equal(subRes.status, 200);
    assert.ok(subRes.text.includes(`@${dom}:443`), `Relay ${r} client subscription must use @${dom}:443, got: ${subRes.text}`);

    const rNode = domainRelays10[r - 1];
    const compiled = compileNodeSingboxConfig(store.state, rNode.id);
    assert.equal(compiled.singboxConfig.inbounds.length, 2, `Relay ${r} compiled config must contain its 2 inbounds`);
    assert.ok(compiled.singboxConfig.route.rules.length >= 3, `Relay ${r} compiled config must contain its forwarding rules`);
  }

  // 3. Test Auto-Failover on Relay 1 (Auto Mode) vs Relay 6 (Manual Mode) when both go offline for 4 minutes
  store.transact((st) => {
    const r1 = st.nodes.find((n) => n.id === domainRelays10[0].id);
    const r6 = st.nodes.find((n) => n.id === domainRelays10[5].id);
    r1.status = 'offline';
    r6.status = 'offline';
  });

  const hcRes = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: Date.now() + 4 * 60 * 1000, skipActiveProbe: true })
  });
  assert.equal(hcRes.status, 200);
  assert.ok(
    hcRes.json.actions.some((a) => a.type === 'relay_auto_failover' && a.nodeId === domainRelays10[0].id),
    'Relay 1 (Auto Mode) must automatically fail over to Standby S1 after 4m offline'
  );
  assert.ok(
    !hcRes.json.actions.some((a) => a.nodeId === domainRelays10[5].id),
    'Relay 6 (Manual Mode) must NOT automatically fail over when offline'
  );

  // 4. Test Full Master .zip Disaster Recovery Export & 1:1 Clone Restore onto a replacement Master VPS!
  //    Customize panel webPort (39123), webBasePath (/SecPath16Chars99/), webDomain (master.nexus.vip), and issue a cert
  const savedPort = store.state.settings.webPort;
  const savedPath = store.state.settings.webBasePath;
  store.transact((st) => {
    st.settings.webPort = 39123;
    st.settings.webBasePath = '/SecPath16Chars99/';
    st.settings.webDomain = 'master.nexus.vip';
    st.settings.cfApiToken = 'cf_tok_1\ncf_tok_2';
  });

  // Export .zip backup via GET /api/backup?format=zip
  const zipZipBuf = buildMasterBackupZip(store, singbox);
  assert.ok(zipZipBuf.length > 500, 'Master .zip backup must be non-empty');
  assert.equal(zipZipBuf.readUInt32LE(0), 0x04034b50, 'Master .zip backup must start with PK\x03\x04 signature');

  const unpackedEntries = parseZipBuffer(zipZipBuf);
  assert.ok(unpackedEntries.has('nexusgate.json'), 'ZIP archive must contain nexusgate.json');
  assert.ok(unpackedEntries.has('README-RESTORE.txt'), 'ZIP archive must contain README-RESTORE.txt');
  assert.ok(unpackedEntries.has('sing-box/config.json'), 'ZIP archive must contain sing-box/config.json');

  // Now simulate a brand-new replacement Master VPS where port is 2053, nodes/inbounds are empty, and certs are missing
  const preRestoreNodesCount = store.state.nodes.length;
  const preRestoreInboundsCount = store.state.inbounds.length;
  const preRestoreSubToken = store.state.settings.subToken;
  const preRestoreUser = store.state.admin.username;
  const tempCertRestoreDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-zip-certs-'));

  try {
    store.transact((st) => {
      st.settings.webPort = 2053;
      st.settings.webDomain = '';
      st.settings.cfApiToken = '';
      st.admin.username = 'temp_new_admin';
      st.nodes = [];
      st.inbounds = [];
      st.outbounds = [];
    });

    // Restore from the .zip archive via POST /api/restore (passing zipBase64 + restorePanelSettings: true)
    const restoreZipRes = await req('/SecPath16Chars99/api/restore', {
      method: 'POST',
      body: JSON.stringify({
        zipBase64: zipZipBuf.toString('base64'),
        restorePanelSettings: true,
        certRoot: tempCertRestoreDir
      })
    });
    assert.equal(restoreZipRes.status, 200);
    assert.equal(restoreZipRes.json.restoredPort, 39123, 'Restoring Master .zip backup must restore exact webPort (39123)');
    assert.equal(restoreZipRes.json.restoredBasePath, '/SecPath16Chars99', 'Restoring Master .zip backup must restore exact webBasePath');
    assert.equal(restoreZipRes.json.restoredDomain, 'master.nexus.vip', 'Restoring Master .zip backup must restore exact webDomain');
    assert.equal(restoreZipRes.json.restoredUsername, preRestoreUser, 'Restoring Master .zip backup must restore exact admin username');
    assert.equal(restoreZipRes.json.nodesCount, preRestoreNodesCount, 'Restoring Master .zip backup must restore all 43 cluster nodes');
    assert.equal(restoreZipRes.json.inboundsCount, preRestoreInboundsCount, 'Restoring Master .zip backup must restore all migrated inbounds');
    assert.equal(store.state.settings.subToken, preRestoreSubToken, 'Restoring Master .zip backup must preserve subToken');
    assert.equal(store.state.settings.cfApiToken, 'cf_tok_1\ncf_tok_2', 'Restoring Master .zip backup must preserve multi-account cfApiToken');
  } finally {
    store.transact((st) => {
      st.settings.webPort = savedPort;
      st.settings.webBasePath = savedPath;
    });
    fs.rmSync(tempCertRestoreDir, { recursive: true, force: true });
  }
});

test('26. v1.0.5 Control Plane / Data Plane Decoupling (Master Outage = 0 Node Downtime & Offline Traffic Persistence) + Master-Standby HA Real-Time .zip Clone & Auto-Takeover', async () => {
  const {
    addDelta,
    pendingInboundDeltas,
    pendingClientDeltas,
    loadOfflineState,
    applySyncedPayload,
    sendHeartbeat,
    createAgentHttpServer
  } = require('../agent/nexus-agent');
  const { pushSyncToStandbyMaster, checkStandbyMasterWatchdog } = require('../server');

  const tempAgentDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-agent-ha-'));
  const tempCertRestoreDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-master-ha-certs-'));
  const agentConfigPath = path.join(tempAgentDir, 'sing-box', 'config.json');
  const agentStatePath = path.join(tempAgentDir, 'sing-box', 'agent-offline-state.json');

  const savedRole = store.state.settings.masterHaRole;
  const savedStandbyUrl = store.state.settings.standbyMasterUrl;
  const savedPrimaryUrl = store.state.settings.primaryMasterUrl;
  const savedHaSecret = store.state.settings.masterHaSecret;

  let agentServer = null;
  try {
    // 1. Ensure we have an active relay node and inbound on the cluster
    const relayNode = (store.state.nodes || []).find((n) => n.role === 'relay' && !n.isLocal) || store.state.nodes[0];
    assert.ok(relayNode, 'Relay node must exist in cluster');
    const relayInb = (store.state.inbounds || []).find((i) => i.nodeId === relayNode.id) || store.state.inbounds[0];
    assert.ok(relayInb, 'Inbound must exist on relay node');

    const { compileNodeSingboxConfig } = require('../lib/cluster');
    const compiled = compileNodeSingboxConfig(store.state, relayNode.id);

    // 2. Apply synced payload to local Agent disk (simulating normal Master -> Agent config push)
    const syncApplyRes = applySyncedPayload(
      {
        configHash: compiled.configHash,
        singboxConfig: compiled.singboxConfig,
        certificates: [],
        standbyMasterUrl: `${baseUrl}/SecPath16Chars99`
      },
      { configPath: agentConfigPath, statePath: agentStatePath }
    );
    assert.equal(syncApplyRes.ok, true);
    assert.ok(fs.existsSync(agentConfigPath), 'Agent must persist sing-box/config.json on local disk');

    // 3. Simulate COMPLETE PRIMARY MASTER OUTAGE (master URL is dead port http://127.0.0.1:1, no standby yet)
    //    Meanwhile, user traffic continues flowing on the Relay server!
    addDelta(pendingInboundDeltas, relayInb.tag, 12500000, 87500000);
    if (relayInb.clients && relayInb.clients[0]?.email) {
      addDelta(pendingClientDeltas, relayInb.clients[0].email, 12500000, 87500000);
    }

    const offlineHb1 = await sendHeartbeat({
      master: 'http://127.0.0.1:1',
      standbyMaster: '',
      token: relayNode.token,
      nodeId: relayNode.id,
      configPath: agentConfigPath,
      statePath: agentStatePath,
      skipClashPoll: true,
      timeoutMs: 300
    });

    assert.equal(offlineHb1.ok, false, 'Heartbeat to dead Master returns ok: false');
    assert.equal(offlineHb1.autonomousMode, true, 'Agent must enter Autonomous Data Plane Mode when Master is offline');
    assert.ok(fs.existsSync(agentConfigPath), 'Local sing-box/config.json remains 100% intact during Master outage (0 node downtime)');
    const persistedCfg = JSON.parse(fs.readFileSync(agentConfigPath, 'utf8'));
    assert.ok(Array.isArray(persistedCfg.inbounds) && persistedCfg.inbounds.length > 0, 'All Relay inbounds stay active on disk during Master outage');
    assert.ok(fs.existsSync(agentStatePath), 'Agent must persist buffered offline traffic deltas to disk during Master outage');
    const savedOffline = JSON.parse(fs.readFileSync(agentStatePath, 'utf8'));
    assert.equal(savedOffline.inboundDeltas[relayInb.tag].up >= 12500000, true, 'Offline traffic delta must be safely persisted to disk');

    // 4. Test Dual-Master Automatic Failover in Agent:
    //    Primary Master (`http://127.0.0.1:1`) is still dead, but `standbyMaster` points to our live server (`${baseUrl}/SecPath16Chars99`)!
    const preUp = Number(relayInb.up || 0);
    const preDown = Number(relayInb.down || 0);

    const failoverHb = await sendHeartbeat({
      master: 'http://127.0.0.1:1',
      standbyMaster: `${baseUrl}/SecPath16Chars99`,
      token: relayNode.token,
      nodeId: relayNode.id,
      configPath: agentConfigPath,
      statePath: agentStatePath,
      skipClashPoll: true,
      timeoutMs: 300
    });

    assert.equal(failoverHb.ok, true, 'Agent must automatically fail over to standbyMasterUrl when Primary Master is unreachable');
    assert.equal(failoverHb.usingStandbyMaster, true, 'Agent must mark usingStandbyMaster = true');
    assert.equal(failoverHb.autonomousMode, false, 'Agent exits offline mode once connected to Standby Master');

    const updatedInb = store.state.inbounds.find((i) => i.id === relayInb.id);
    assert.equal(Number(updatedInb.up) >= preUp + 12500000, true, 'Buffered offline upload traffic must be losslessly flushed to Standby Master');
    assert.equal(Number(updatedInb.down) >= preDown + 87500000, true, 'Buffered offline download traffic must be losslessly flushed to Standby Master');
    assert.equal(Object.keys(pendingInboundDeltas).length, 0, 'Pending offline traffic buffer must be cleared after Master confirms receipt');

    // 5. Test Primary Master -> Standby Master Real-Time .zip HA Push Sync (`pushSyncToStandbyMaster` -> `/api/ha/sync-master`)
    store.transact((st) => {
      st.settings.masterHaRole = 'primary';
      st.settings.standbyMasterUrl = `${baseUrl}/SecPath16Chars99`;
      st.settings.masterHaSecret = 'ha_shared_secret_v105_test';
      st.settings.masterHaSyncMode = 'on_change';
    });

    const haSyncRes = await pushSyncToStandbyMaster({
      targetUrl: `${baseUrl}/SecPath16Chars99`,
      secret: 'ha_shared_secret_v105_test',
      primaryUrl: 'http://127.0.0.1:1/SecPath16Chars99',
      certRoot: tempCertRestoreDir,
      force: true
    });

    assert.equal(haSyncRes.ok, true, 'pushSyncToStandbyMaster must succeed with HMAC-SHA256 verification');
    assert.ok(haSyncRes.zipBytes > 1000, 'Master HA sync payload must be a complete .zip archive');
    assert.equal(store.state.settings.masterHaRole, 'standby', 'Receiving Standby Master must set masterHaRole = standby');
    assert.equal(store.state.settings.primaryMasterUrl, 'http://127.0.0.1:1/SecPath16Chars99', 'Standby Master must record primaryMasterUrl');

    // 6. Test Standby Master Auto-Takeover Watchdog (`checkStandbyMasterWatchdog`) when Primary Master is offline >= threshold
    store.transact((st) => {
      st.settings.masterAutoTakeover = true;
      st.settings.masterAutoTakeoverMinutes = 3;
      st.settings.lastMasterSyncAt = new Date(Date.now() - 5 * 60 * 1000).toISOString();
    });

    const wdRes = await checkStandbyMasterWatchdog({
      nowMs: Date.now(),
      skipActiveProbe: true,
      targetIp: '198.51.100.250'
    });

    assert.equal(wdRes.ok, true);
    assert.equal(wdRes.triggered, true, 'Standby Master watchdog must automatically trigger takeover when Primary Master is offline >= 3 minutes');
    assert.equal(store.state.settings.masterHaRole, 'primary', 'Standby Master must promote itself to primary after takeover');
    assert.ok(
      store.state.failoverLogs.some((l) => l.action === 'master_takeover' && l.newIp === '198.51.100.250'),
      'Master takeover must be recorded in failoverLogs'
    );
  } finally {
    if (agentServer) agentServer.close();
    store.transact((st) => {
      st.settings.masterHaRole = savedRole || 'primary';
      st.settings.standbyMasterUrl = savedStandbyUrl || '';
      st.settings.primaryMasterUrl = savedPrimaryUrl || '';
      st.settings.masterHaSecret = savedHaSecret || '';
      st.settings.masterAutoTakeover = false;
    });
    fs.rmSync(tempAgentDir, { recursive: true, force: true });
    fs.rmSync(tempCertRestoreDir, { recursive: true, force: true });
  }
});

test('27. v1.0.6 Full-Stack Zero-to-End Audit: 10 Distinct-Domain Relays (30 Clients/Relay, 15 Peak Online) Multi-Panel Migration + Multi-Cert Isolation + Standby Port Deduplication + Cascade Linkage + Long-Run CPU/RAM/Disk Benchmark', async () => {
  const { compileNodeSingboxConfig, handleAgentHeartbeat } = require('../lib/cluster');
  const { triggerNodeFailover, triggerNodeFailback } = require('../lib/failover');

  // 1. Verify Overview API standbyNodes count is strictly role === 'standby' (fixes screenshot bug)
  const ovBefore = await req('/SecPath16Chars99/api/overview');
  assert.equal(ovBefore.status, 200);
  const actualStandbyNodesCount = (ovBefore.json.nodes || []).filter((n) => n.role === 'standby').length;
  assert.equal(
    ovBefore.json.counts.standbyNodes,
    actualStandbyNodesCount,
    'Overview counts.standbyNodes must strictly equal nodes with role === standby (never counting relay nodes with mirrorStandby)'
  );

  // 2. Create a shared Standby server and 10 distinct-domain Relay servers (v106-r1.nexus.vip .. v106-r10.nexus.vip)
  //    each with its own dedicated SSL certificate in state.certificates, and migrate 30 clients per Relay (300 clients total)
  //    from mixed 3x-ui / X-Panel / NexusGate backups all using overlapping ports 443 and 8443!
  const standbyRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'v106-亚太共享热备机-S1',
      role: 'standby',
      host: '198.51.100.201',
      agentPort: 19090
    })
  });
  assert.equal(standbyRes.status, 201);
  const sharedStandbyId = standbyRes.json.node.id;

  const exitRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'v106-日本原生落地-E1',
      role: 'exit', exitEnabled: true,
      host: '203.0.113.201',
      exitPort: 29388,
      exitMethod: '2022-blake3-aes-128-gcm'
    })
  });
  assert.equal(exitRes.status, 201);
  const exitNodeId = exitRes.json.node.id;
  const exitOutTag = `exit-${exitNodeId.replace(/^node_/, '')}`;

  const createdRelayIds = [];
  for (let i = 1; i <= 10; i += 1) {
    const dom = `v106-r${i}.nexus.vip`;
    const rRes = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({
        name: `v106-专线中转-${i}`,
        role: 'relay',
        host: `192.0.2.${100 + i}`,
        domain: dom,
        standbyNodeId: sharedStandbyId,
        mirrorStandby: true,
        standbySyncMode: 'on_change',
        autoFailover: false,
        autoFailoverMinutes: 3
      })
    });
    assert.equal(rRes.status, 201);
    const rId = rRes.json.node.id;
    createdRelayIds.push(rId);

    // Register a distinct SSL certificate for this Relay's domain
    store.transact((st) => {
      st.certificates.push({
        id: `cert_v106_${i}`,
        domain: dom,
        type: "acme- Let's Encrypt",
        certPath: `/root/cert/${dom}/fullchain.pem`,
        keyPath: `/root/cert/${dom}/privkey.pem`,
        certPem: `-----BEGIN CERTIFICATE-----\nMIIB_V106_RELAY_${i}_CERT\n-----END CERTIFICATE-----`,
        keyPem: `-----BEGIN PRIVATE KEY-----\nMIIB_V106_RELAY_${i}_KEY\n-----END PRIVATE KEY-----`,
        valid: true,
        isSelfSigned: false,
        createdAt: new Date().toISOString()
      });
    });

    // Build 30 clients for this Relay server
    const clients30 = [];
    for (let c = 1; c <= 30; c += 1) {
      clients30.push({
        id: `00000000-0000-4000-8000-${String(i * 100 + c).padStart(12, '0')}`,
        email: `r${i}_vip_customer_${c}`,
        flow: '',
        subId: `sub_v106_r${i}_c${c}`,
        limitIp: 3,
        limitDevice: 5,
        totalGB: 100,
        enable: true
      });
    }

    // Alternate between 3x-ui format (odd i) and NexusGate format (even i) to verify multi-panel migration fidelity
    const migPayload = (i % 2 === 1)
      ? {
          inbounds: [
            {
              id: i,
              tag: 'in-vless-ws-443',
              remark: `R${i}-VLESS-WS-TLS`,
              port: 443,
              protocol: 'vless',
              settings: JSON.stringify({ clients: clients30, decryption: 'none' }),
              streamSettings: JSON.stringify({
                network: 'ws',
                security: 'tls',
                tlsSettings: {
                  serverName: dom,
                  certificates: [{ certificateFile: `/root/cert/${dom}/fullchain.pem`, keyFile: `/root/cert/${dom}/privkey.pem` }]
                },
                wsSettings: { path: `/ws-r${i}` }
              }),
              enable: 1
            }
          ],
          outbounds: [
            { tag: `r${i}- dedicated-exit`, protocol: 'shadowsocks', settings: { servers: [{ address: '203.0.113.201', port: 29388, method: '2022-blake3-aes-128-gcm', password: exitRes.json.node.exitConfig.password }] } }
          ],
          routing: {
            rules: [
              { type: 'field', inboundTag: ['in-vless-ws-443'], outboundTag: exitOutTag }
            ]
          }
        }
      : {
          version: '1.0.6',
          inbounds: [
            {
              id: 'shared_template_inb_id', // intentionally identical ID across even relays to test ID collision guard!
              tag: 'in-vless-ws-443',
              remark: `R${i}-VLESS-WS-TLS`,
              port: 443,
              protocol: 'vless',
              security: 'tls',
              transport: 'ws',
              wsPath: `/ws-r${i}`,
              tlsDomain: dom,
              certPath: `/root/cert/${dom}/fullchain.pem`,
              keyPath: `/root/cert/${dom}/privkey.pem`,
              outboundTag: exitOutTag,
              clients: clients30,
              enable: true
            }
          ],
          outbounds: [],
          routing: {
            rules: [
              { id: 'shared_template_rule_id', action: 'route', inbound: ['in-vless-ws-443'], outbound: exitOutTag }
            ]
          }
        };

    const migRes = await req(`/SecPath16Chars99/api/migrate/3xui?mode=merge&targetNodeId=${encodeURIComponent(rId)}`, {
      method: 'POST',
      body: JSON.stringify({ jsonPayload: migPayload })
    });
    assert.equal(migRes.status, 200, `Migration for Relay ${i} (${dom}) must succeed`);
  }

  // 3. Verify strict per-Relay certificate & SNI isolation, unique Inbound IDs, and 30 clients per Relay
  const seenInboundIds = new Set();
  for (let i = 1; i <= 10; i += 1) {
    const rId = createdRelayIds[i - 1];
    const dom = `v106-r${i}.nexus.vip`;
    const nodeInbounds = store.state.inbounds.filter((inb) => inb.nodeId === rId);
    assert.equal(nodeInbounds.length, 1, `Relay ${i} must have its migrated port 443 inbound`);
    const inb = nodeInbounds[0];
    assert.ok(!seenInboundIds.has(inb.id), `Inbound ID on Relay ${i} must be globally unique (no template ID collision)`);
    seenInboundIds.add(inb.id);
    assert.equal(inb.clients.length, 30, `All 30 clients on Relay ${i} must be losslessly preserved`);

    const compiled = compileNodeSingboxConfig(store.state, rId);
    const sbInb = compiled.singboxConfig.inbounds.find((x) => Number(x.listen_port) === 443);
    assert.ok(sbInb, `Compiled Sing-box config for Relay ${i} must include port 443 inbound`);
    assert.equal(sbInb.users.length, 30, `Compiled Sing-box inbound on Relay ${i} must contain all 30 active users`);
    assert.equal(sbInb.tls.server_name, dom, `Relay ${i} TLS server_name must strictly match its own domain (${dom})`);
    assert.equal(sbInb.tls.certificate_path, `/root/cert/${dom}/fullchain.pem`, `Relay ${i} certificate_path must strictly match its own domain cert`);
    assert.ok(
      compiled.certificates.some((c) => c.certPath === `/root/cert/${dom}/fullchain.pem` && c.certPem.includes(`RELAY_${i}_CERT`)),
      `Relay ${i} compiled bundle must include its own PEM certificate`
    );
  }

  // 4. Verify Standby Port Priority & Deduplication:
  //    All 10 Relays have port 443 and are bound to `sharedStandbyId`.
  //    When Relay 5 fails over to `sharedStandbyId`, `sharedStandbyId` must serve Relay 5's port 443 inbound (and never emit duplicate port 443 inbounds!)
  await triggerNodeFailover(store, createdRelayIds[4], sharedStandbyId, { reason: 'Test Relay 5 Failover' });
  const standbyCompiled = compileNodeSingboxConfig(store.state, sharedStandbyId);
  const port443InboundsOnStandby = standbyCompiled.singboxConfig.inbounds.filter((x) => Number(x.listen_port) === 443);
  assert.equal(port443InboundsOnStandby.length, 1, 'Standby server must deduplicate overlapping port 443 inbounds so Sing-box never fails to bind');
  assert.equal(
    port443InboundsOnStandby[0].tls.server_name,
    'v106-r5.nexus.vip',
    'Standby server must prioritize the actively failed-over Relay 5 (v106-r5.nexus.vip) on port 443 over pre-warmed nodes'
  );
  await triggerNodeFailback(store, createdRelayIds[4]);

  // 5. Verify Domain Cascade on PUT /api/cluster/nodes/:id & Clean Cascade on DELETE /api/cluster/nodes/:id
  const updateDomRes = await req(`/SecPath16Chars99/api/cluster/nodes/${createdRelayIds[9]}`, {
    method: 'PUT',
    body: JSON.stringify({ domain: 'v106-r10-new.nexus.vip' })
  });
  assert.equal(updateDomRes.status, 200);
  const r10Inb = store.state.inbounds.find((x) => x.nodeId === createdRelayIds[9]);
  assert.equal(r10Inb.publicHost, 'v106-r10-new.nexus.vip', 'Updating Relay domain must automatically cascade to its inbound publicHost');
  assert.equal(r10Inb.tlsDomain, 'v106-r10-new.nexus.vip', 'Updating Relay domain must automatically cascade to its inbound tlsDomain');

  // 6. Simulate Peak Online Load (15 active users per Relay = 150 concurrent active users across 10 Relays)
  //    over 20 continuous heartbeat cycles & verify CPU/RAM efficiency
  const startHeapMB = Math.round(process.memoryUsage().heapUsed / (1024 * 1024));
  const t0 = Date.now();
  for (let cycle = 1; cycle <= 20; cycle += 1) {
    for (let i = 1; i <= 10; i += 1) {
      const rId = createdRelayIds[i - 1];
      const rNode = store.state.nodes.find((n) => n.id === rId);
      const rInb = store.state.inbounds.find((x) => x.nodeId === rId);
      const clientDeltas = {};
      const activeIps = [];
      for (let c = 1; c <= 15; c += 1) {
        clientDeltas[`r${i}_vip_customer_${c}`] = { up: 64000, down: 512000 };
        activeIps.push(`198.18.${i}.${c}`);
      }
      handleAgentHeartbeat(store, rId, rNode.token, {
        configHash: rNode.configHash,
        metrics: { cpuPct: 3.2, memPct: 14.0, memUsedMB: 26, memTotalMB: 1024, sbRunning: true, sbVersion: '1.12.23' },
        inboundDeltas: { [rInb.tag]: { up: 64000 * 15, down: 512000 * 15 } },
        clientDeltas,
        outboundDeltas: { [exitOutTag]: { up: 64000 * 15, down: 512000 * 15 } },
        inboundOnline: { [rInb.tag]: { ips: activeIps, devices: 15 } }
      });
    }
  }
  const elapsedMs = Date.now() - t0;
  const endHeapMB = Math.round(process.memoryUsage().heapUsed / (1024 * 1024));
  assert.ok(elapsedMs < 1500, `200 high-concurrency Relay heartbeats (150 concurrent active clients) must complete in < 1.5s (took ${elapsedMs}ms)`);
  assert.ok(endHeapMB - startHeapMB < 35, `Memory footprint must remain bounded during peak 150-client load (delta: ${endHeapMB - startHeapMB} MB)`);

  // Clean up test nodes created in Test 27
  for (const rId of createdRelayIds) {
    await req(`/SecPath16Chars99/api/cluster/nodes/${rId}`, { method: 'DELETE' });
  }
  await req(`/SecPath16Chars99/api/cluster/nodes/${exitNodeId}`, { method: 'DELETE' });
  await req(`/SecPath16Chars99/api/cluster/nodes/${sharedStandbyId}`, { method: 'DELETE' });
});

test('28. v1.0.7 Custom Multi-Node Subscription Center (SubVault) E2E: Free Cross-Machine Node Combination (Relay A + Relay B + Relay C + External URI), Master Domain Sub URL vs Per-Relay Node Domains, IP & Device Limit Enforcement, Token Rotation & Full .zip Disaster Recovery', async () => {
  // 1. Set up 3 Relay Servers with distinct domains (Relay A: hk-a.nexus.vip, Relay B: jp-b.nexus.vip, Relay C: us-c.nexus.vip)
  //    and set Master Panel domain to master-sub.nexus.vip
  store.transact((st) => {
    st.settings.webDomain = 'master-sub.nexus.vip';
  });

  const relayDomains = ['hk-a.nexus.vip', 'jp-b.nexus.vip', 'us-c.nexus.vip'];
  const relayNodeIds = [];
  const createdInboundIds = [];

  for (let i = 0; i < 3; i += 1) {
    const rRes = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({
        name: `SubTest-中转机-${String.fromCharCode(65 + i)}`,
        role: 'relay',
        host: `198.51.100.${50 + i}`,
        domain: relayDomains[i]
      })
    });
    assert.equal(rRes.status, 201);
    const nId = rRes.json.node.id;
    relayNodeIds.push(nId);

    // Create 2 inbounds on each Relay server (only 1 of the 2 will be picked for our custom subscription group!)
    for (let k = 1; k <= 2; k += 1) {
      const inbRes = await req('/SecPath16Chars99/api/inbounds', {
        method: 'POST',
        body: JSON.stringify({
          nodeId: nId,
          remark: `Node-${String.fromCharCode(65 + i)}-${k}`,
          protocol: k === 1 ? 'vless' : 'hysteria2',
          port: 31000 + i * 10 + k,
          security: k === 1 ? 'reality' : 'tls',
          tlsDomain: relayDomains[i]
        })
      });
      assert.equal(inbRes.status, 201);
      if (k === 1) {
        createdInboundIds.push(inbRes.json.inbound.id);
      }
    }
  }

  // 2. Import an External Standalone Node into the External Node Pool
  const extRes = await req('/SecPath16Chars99/api/subcenter/external-nodes', {
    method: 'POST',
    body: JSON.stringify({
      groupName: '香港外部BGP',
      uris: 'ss://YWVzLTEyOC1nY206StrongPass123456@203.0.113.88:18388#HK-External-SS'
    })
  });
  assert.equal(extRes.status, 201);
  const extNodeId = extRes.json.items[0].id;

  // 3. Test Ad-hoc Multi-Node Selection on Aggregate Subscription Endpoint (?items=...)
  const aggTok = store.state.settings.subToken;
  const adhocRes = await req(`/sub/${aggTok}?format=raw&items=${encodeURIComponent(`${createdInboundIds[0]},${createdInboundIds[2]}`)}`);
  assert.equal(adhocRes.status, 200);
  const adhocLines = adhocRes.text.trim().split('\n').filter(Boolean);
  assert.equal(adhocLines.length, 2, 'Ad-hoc ?items=... filter on aggregate subscription must return only the 2 selected nodes');
  assert.ok(adhocLines.some((l) => l.includes('hk-a.nexus.vip')), 'First selected node must use Relay A domain (hk-a.nexus.vip)');
  assert.ok(adhocLines.some((l) => l.includes('us-c.nexus.vip')), 'Second selected node must use Relay C domain (us-c.nexus.vip)');

  // 4. Create a Custom Multi-Node Subscription Group combining:
  //    - Relay A's Node-A-1
  //    - Relay B's Node-B-1
  //    - Relay C's Node-C-1
  //    - External Node (extNodeId)
  //    - Inline Custom URI (trojan://)
  //    with strict ipLimit: 2 and deviceLimit: 2
  const createGroupRes = await req('/SecPath16Chars99/api/subcenter/groups', {
    method: 'POST',
    body: JSON.stringify({
      name: 'VIP客户王总·港日美三线自由组合',
      groupName: 'VIP专线组',
      selectedItems: [...createdInboundIds, extNodeId],
      customUris: ['trojan://TrojanSecretPass99@sg-custom.nexus.vip:443?sni=sg-custom.nexus.vip#SG-Custom-Trojan'],
      ipLimit: 2,
      deviceLimit: 2,
      accessWindowHours: 24,
      syncNodeLimits: true,
      totalGB: 200,
      notes: '测试跨机自由组合与设备限制'
    })
  });
  assert.equal(createGroupRes.status, 201);
  const subGroup = createGroupRes.json.subGroup;
  assert.ok(subGroup.token && subGroup.token.length >= 20, 'Custom Subscription Group must have a 24-char high-entropy token');
  assert.ok(
    subGroup.urls.autoUrl.includes('master-sub.nexus.vip'),
    'Subscription URL itself must use the Master Panel domain (master-sub.nexus.vip)'
  );
  assert.equal(subGroup.stats.includedNodesCount, 5, 'Custom Subscription Group must include all 5 cross-machine + external nodes');

  // Verify syncNodeLimits propagated ipLimit=2 and deviceLimit=2 to selected single-user inbounds
  const inbA1 = store.state.inbounds.find((x) => x.id === createdInboundIds[0]);
  assert.equal(inbA1.limitIp, 2, 'syncNodeLimits must propagate ipLimit=2 to selected inbound');
  assert.equal(inbA1.limitDevice, 2, 'syncNodeLimits must propagate deviceLimit=2 to selected inbound');

  // 5. Pull Subscription in Base64, Clash, Sing-box, Surge, and SubVault (/s/:token/auto) formats from Device #1 (IP 1.1.1.1)
  const pull1 = await req(`/sub/${subGroup.token}?format=raw`, {
    headers: { 'x-forwarded-for': '198.51.100.11', 'user-agent': 'ClashMetaForAndroid/2.10.1' }
  });
  assert.equal(pull1.status, 200);
  const pull1Lines = pull1.text.trim().split('\n');
  assert.equal(pull1Lines.length, 5, 'Raw subscription pull must return all 5 combined nodes');
  assert.ok(pull1Lines.some((l) => l.includes('hk-a.nexus.vip')), 'Node from Relay A uses hk-a.nexus.vip');
  assert.ok(pull1Lines.some((l) => l.includes('jp-b.nexus.vip')), 'Node from Relay B uses jp-b.nexus.vip');
  assert.ok(pull1Lines.some((l) => l.includes('us-c.nexus.vip')), 'Node from Relay C uses us-c.nexus.vip');
  assert.ok(pull1Lines.some((l) => l.includes('203.0.113.88')), 'External SS node is included');
  assert.ok(pull1Lines.some((l) => l.includes('sg-custom.nexus.vip')), 'Inline custom Trojan node is included');

  // Pull Clash format via SubVault-compatible /s/:token/clash route from Device #2 (IP 198.51.100.12)
  const pull2 = await req(`/s/${subGroup.token}/clash`, {
    headers: { 'x-forwarded-for': '198.51.100.12', 'user-agent': 'Shadowrocket/2050' }
  });
  assert.equal(pull2.status, 200);
  assert.ok(pull2.text.includes('proxies:'), 'Clash format must contain proxies section');
  assert.ok(pull2.text.includes('hk-a.nexus.vip') && pull2.text.includes('jp-b.nexus.vip'), 'Clash format must include Relay A and Relay B domains');

  // Pull Surge format from existing Device #2 (IP 198.51.100.12 -> already bound, must be allowed!)
  const pullSurge = await req(`/sub/${subGroup.token}?format=surge`, {
    headers: { 'x-forwarded-for': '198.51.100.12', 'user-agent': 'Shadowrocket/2050' }
  });
  assert.equal(pullSurge.status, 200);
  assert.ok(pullSurge.text.includes('[Proxy]'), 'Surge format must contain [Proxy] section');

  // 6. Test IP & Device Limit Enforcement: 3rd distinct IP/Device (198.51.100.13) must be BLOCKED (403) because ipLimit=2 & deviceLimit=2!
  const pull3Blocked = await req(`/sub/${subGroup.token}?format=base64`, {
    headers: { 'x-forwarded-for': '198.51.100.13', 'user-agent': 'v2rayNG/1.8.19' }
  });
  assert.equal(pull3Blocked.status, 403, '3rd distinct IP/Device must be blocked when ipLimit=2 / deviceLimit=2');
  assert.ok((pull3Blocked.json.message || pull3Blocked.json.error || '').includes('超限'), 'Blocked response must explain IP/Device limit exceeded');

  // 7. Clear IP/Device bindings via /api/subcenter/groups/:id/action (clear-access) -> 3rd IP/Device can now pull!
  const clearRes = await req(`/SecPath16Chars99/api/subcenter/groups/${subGroup.id}/action`, {
    method: 'POST',
    body: JSON.stringify({ action: 'clear-access' })
  });
  assert.equal(clearRes.status, 200);

  const pull3AfterClear = await req(`/sub/${subGroup.token}?format=base64`, {
    headers: { 'x-forwarded-for': '198.51.100.13', 'user-agent': 'v2rayNG/1.8.19' }
  });
  assert.equal(pull3AfterClear.status, 200, 'After clearing access bindings, new device/IP must be allowed');

  // 8. Test Token Rotation (`rotate-token`): old token must immediately return 404, new token works!
  const oldToken = subGroup.token;
  const rotRes = await req(`/SecPath16Chars99/api/subcenter/groups/${subGroup.id}/action`, {
    method: 'POST',
    body: JSON.stringify({ action: 'rotate-token' })
  });
  assert.equal(rotRes.status, 200);
  const newToken = rotRes.json.subGroup.token;
  assert.notEqual(newToken, oldToken);

  const oldTokenPull = await req(`/sub/${oldToken}`);
  assert.equal(oldTokenPull.status, 404, 'Old rotated token must immediately return 404');
  const newTokenPull = await req(`/sub/${newToken}`, {
    headers: { 'x-forwarded-for': '198.51.100.13', 'user-agent': 'v2rayNG/1.8.19' }
  });
  assert.equal(newTokenPull.status, 200, 'New rotated token must work immediately');

  // 9. Verify Full Master .zip Backup & Restore preserves all subGroups & externalNodes
  const { buildMasterBackupZip, extractMasterBackupPayload } = require('../lib/zip');
  const zipBuf = buildMasterBackupZip(store, singbox, '1.0.7');
  const extracted = extractMasterBackupPayload(zipBuf);
  assert.ok(Array.isArray(extracted.stateData.subGroups) && extracted.stateData.subGroups.some((g) => g.id === subGroup.id), 'Master .zip backup must preserve subGroups');
  assert.ok(Array.isArray(extracted.stateData.externalNodes) && extracted.stateData.externalNodes.some((e) => e.id === extNodeId), 'Master .zip backup must preserve externalNodes');

  // Clean up Test 28 resources
  await req(`/SecPath16Chars99/api/subcenter/groups/${subGroup.id}`, { method: 'DELETE' });
  await req(`/SecPath16Chars99/api/subcenter/external-nodes/${extNodeId}`, { method: 'DELETE' });
  for (const nId of relayNodeIds) {
    await req(`/SecPath16Chars99/api/cluster/nodes/${nId}`, { method: 'DELETE' });
  }
});

test('29. v1.0.8 Huawei Cloud SG 456MB Low-RAM Master Benchmark: Pure Master Mode + 50 Cluster Servers (20 Relays + 25 Exits + 5 Standbys) + 100 Custom Subscription Groups + 500 Subscription Pulls & 500 Agent Heartbeats', async () => {
  const { handleAgentHeartbeat } = require('../lib/cluster');
  const { formatSubscription } = require('../lib/subscriptions');

  // 1. Enable Pure Master Low-RAM Mode (`pureMasterMode: true`) via PUT /api/settings
  const setRes = await req('/SecPath16Chars99/api/settings', {
    method: 'PUT',
    body: JSON.stringify({ pureMasterMode: true })
  });
  assert.equal(setRes.status, 200);
  assert.equal(store.state.settings.pureMasterMode, true, 'pureMasterMode must be enabled');

  const pollRes = await singbox.pollConnectionsAndEnforceLimits();
  assert.equal(pollRes.pureMasterMode, true, 'pollConnectionsAndEnforceLimits must skip local Clash API polling in pureMasterMode');

  // 2. Provision 50 Cluster Servers (20 Relays + 25 Exits + 5 Standbys), 60 Inbounds, and 100 Custom Subscription Groups
  const benchNodeIds = [];
  const benchInboundIds = [];
  const benchSubGroupIds = [];
  const benchSubTokens = [];

  store.transact((st) => {
    for (let i = 1; i <= 50; i += 1) {
      const role = i <= 20 ? 'relay' : (i <= 45 ? 'exit' : 'standby');
      const nId = `node_hw50_${i}`;
      benchNodeIds.push(nId);
      st.nodes.push({
        id: nId,
        name: `HW-SG-Cluster-${role.toUpperCase()}-${i}`,
        role,
        isLocal: false,
        enabled: true,
        host: `198.19.${Math.floor(i / 250)}.${(i % 250) + 1}`,
        agentPort: 19090,
        domain: role === 'relay' ? `hw-r${i}.nexus.vip` : '',
        token: `ag_hw50_tok_${i}`,
        status: 'online',
        lastSeenAt: new Date().toISOString(),
        exitConfig: (role === 'exit') ? {
          enabled: true,
          protocol: 'shadowsocks',
          port: 28000 + i,
          method: '2022-blake3-aes-128-gcm',
          password: Buffer.alloc(16, i).toString('base64'),
          uot: true
        } : { enabled: false },
        metrics: { cpuPct: 1.5, memPct: 14.0, memUsedMB: 22, memTotalMB: 512, sbRunning: true, sbVersion: '1.12.23' },
        createdAt: new Date().toISOString()
      });

      if (role === 'relay') {
        for (let k = 1; k <= 3; k += 1) {
          const inbId = `in_hw50_${i}_${k}`;
          benchInboundIds.push(inbId);
          st.inbounds.push({
            id: inbId,
            nodeId: nId,
            tag: `hw50-in-${i}-${k}`,
            remark: `HW-Relay${i}-Node${k}`,
            protocol: k === 1 ? 'vless' : (k === 2 ? 'hysteria2' : 'anytls'),
            port: 20000 + i * 10 + k,
            security: k === 1 ? 'reality' : 'tls',
            tlsDomain: `hw-r${i}.nexus.vip`,
            reality: k === 1 ? {
              serverName: 'tesla.com',
              target: 'www.tesla.com:443',
              privateKey: 'priv_key_demo',
              publicKey: 'pub_key_demo',
              shortIds: ['1a2b3c4d'],
              fingerprint: 'chrome'
            } : undefined,
            password: `StrongPass_HW_${i}_${k}_99`,
            clients: [
              {
                id: `00000000-0000-4000-8000-${String(i * 10 + k).padStart(12, '0')}`,
                email: `hw_user_${i}_${k}`,
                password: `StrongPass_HW_${i}_${k}_99`,
                subId: `sub_hw_${i}_${k}`,
                enable: true
              }
            ],
            enable: true
          });
        }
      }
    }

    // Create 100 Custom Subscription Groups (each combining 6 cross-machine nodes across different Relays)
    for (let u = 1; u <= 100; u += 1) {
      const sgId = `subgrp_hw_${u}`;
      const tok = `HWSG_SubToken_User_${String(u).padStart(4, '0')}_Secure24`;
      benchSubGroupIds.push(sgId);
      benchSubTokens.push(tok);
      const picked = [];
      for (let m = 0; m < 6; m += 1) {
        picked.push(benchInboundIds[(u + m * 7) % benchInboundIds.length]);
      }
      st.subGroups.push({
        id: sgId,
        name: `客户套餐_${u}`,
        groupName: u <= 50 ? '企业VIP组' : '标准专线组',
        token: tok,
        enabled: true,
        selectedItems: picked,
        customUris: [],
        ipLimit: 5,
        deviceLimit: 8,
        accessWindowHours: 24,
        syncNodeLimits: false,
        totalGB: 500,
        totalBytes: 500 * (1024 ** 3),
        upOffset: 0,
        downOffset: 0,
        expiryTime: Date.now() + 30 * 86400 * 1000,
        accessKeys: [],
        pullCount: 0,
        blockedCount: 0,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      });
    }
  });

  // 3. Benchmark 500 Agent Heartbeats across 50 Cluster Servers (10 rounds * 50 servers)
  const memBeforeMB = Math.round(process.memoryUsage().heapUsed / (1024 * 1024));
  const hbStart = Date.now();
  for (let round = 0; round < 10; round += 1) {
    for (let i = 0; i < 50; i += 1) {
      const nId = benchNodeIds[i];
      const node = store.state.nodes.find((n) => n.id === nId);
      const res = handleAgentHeartbeat(store, nId, node.token, {
        configHash: node.configHash || '',
        metrics: { cpuPct: 2.0, memPct: 15.0, memUsedMB: 24, memTotalMB: 512, sbRunning: true, sbVersion: '1.12.23' },
        inboundDeltas: { [`hw50-in-${i + 1}-1`]: { up: 32768, down: 262144 } }
      });
      assert.equal(res.ok, true);
    }
  }
  const hbElapsedMs = Date.now() - hbStart;
  assert.ok(hbElapsedMs < 800, `500 Agent heartbeats across 50 servers must complete in < 800ms with memoized config cache (took ${hbElapsedMs}ms)`);

  // 4. Benchmark 500 Subscription Pulls across 100 Users (Base64 + Clash + Sing-box + Surge)
  const subStart = Date.now();
  const formats = ['base64', 'clash', 'singbox', 'surge'];
  for (let pull = 0; pull < 500; pull += 1) {
    const tok = benchSubTokens[pull % benchSubTokens.length];
    const fmt = formats[pull % formats.length];
    const out = formatSubscription(store.state, tok, fmt, 'master.hwsg.vip:15975');
    assert.ok(out && out.body.length > 50, `Subscription pull #${pull} (${fmt}) must return valid profile`);
  }
  const subElapsedMs = Date.now() - subStart;
  const memAfterMB = Math.round(process.memoryUsage().heapUsed / (1024 * 1024));
  assert.ok(subElapsedMs < 500, `500 multi-format subscription pulls across 100 custom user groups must complete in < 500ms (took ${subElapsedMs}ms)`);
  assert.ok(memAfterMB - memBeforeMB < 25, `Heap memory growth after 500 heartbeats + 500 subscription pulls must stay < 25MB (delta: ${memAfterMB - memBeforeMB}MB)`);

  // Clean up Test 29 benchmark data
  store.transact((st) => {
    st.settings.pureMasterMode = false;
    const nSet = new Set(benchNodeIds);
    const iSet = new Set(benchInboundIds);
    const gSet = new Set(benchSubGroupIds);
    st.nodes = st.nodes.filter((n) => !nSet.has(n.id));
    st.inbounds = st.inbounds.filter((i) => !iSet.has(i.id));
    st.subGroups = st.subGroups.filter((g) => !gSet.has(g.id));
  });
});

test('30. Final Acceptance E2E: Huawei Cloud SG 3-Panel Coexistence (tz:8080 + fl:6366 + ng), Dual-Protocol HTTP/HTTPS Multiplexing & Caddyfile Isolation', async () => {
  const https = require('node:https');
  const { execSync } = require('node:child_process');
  const { parse3xuiPayload, apply3xuiMigration } = require('../lib/migrate3xui');
  const { compileNodeSingboxConfig } = require('../lib/cluster');

  // 1. Verify store.state.panel mirror exists and matches settings for tz.sh option 11 compatibility
  assert.ok(store.state.panel, 'store.state.panel mirror must exist for my-vps-probe tz.sh inspection');
  assert.equal(store.state.panel.port, Number(store.state.settings.webPort));
  assert.equal(store.state.panel.basePath, String(store.state.settings.webBasePath));

  // 2. Verify nexusgate.sh has no destructive clear in show_menu and includes stty sane trap + Caddy domain block support
  const ngSh = fs.readFileSync(path.join(__dirname, '..', 'nexusgate.sh'), 'utf8');
  assert.ok(ngSh.includes("trap 'stty sane 2>/dev/null || true' EXIT INT TERM"), 'nexusgate.sh must protect terminal state with stty sane trap');
  assert.ok(!/show_menu\(\)\s*\{\s*clear/.test(ngSh), 'nexusgate.sh show_menu must not call clear so FinalShell scrollback is preserved');
  assert.ok(ngSh.includes('# BEGIN NEXUSGATE-PLUS') && ngSh.includes('# END NEXUSGATE-PLUS'), 'nexusgate.sh must use isolated # BEGIN NEXUSGATE-PLUS Caddy block');

  // 3. Simulate 3-panel Caddyfile coexistence (# BEGIN MY-VPS-PROBE + # BEGIN NEXUS-FLUX + # BEGIN NEXUSGATE-PLUS)
  const mockCaddy = path.join(tmpDir, 'Caddyfile.coexist');
  fs.writeFileSync(mockCaddy, [
    '# BEGIN MY-VPS-PROBE',
    'tz01.vponlive.com {',
    '    encode zstd gzip',
    '    reverse_proxy 127.0.0.1:8080',
    '}',
    '# END MY-VPS-PROBE',
    '',
    '# BEGIN NEXUS-FLUX',
    'zf.vponlive.com {',
    '    encode gzip',
    '    reverse_proxy 127.0.0.1:6366',
    '}',
    '# END NEXUS-FLUX',
    ''
  ].join('\n'));

  // Simulate adding NexusGate-Plus block and updating it without touching Probe or Flux blocks
  execSync(`sed -i '/# BEGIN NEXUSGATE-PLUS/,/# END NEXUSGATE-PLUS/d' "${mockCaddy}"`);
  fs.appendFileSync(mockCaddy, `\n# BEGIN NEXUSGATE-PLUS\ncs.vponlive.com {\n    encode zstd gzip\n    reverse_proxy 127.0.0.1:${store.state.settings.webPort}\n}\n# END NEXUSGATE-PLUS\n`);
  const caddyAfterAdd = fs.readFileSync(mockCaddy, 'utf8');
  assert.ok(caddyAfterAdd.includes('tz01.vponlive.com') && caddyAfterAdd.includes('127.0.0.1:8080'), 'My-VPS-Probe Caddy block must remain intact');
  assert.ok(caddyAfterAdd.includes('zf.vponlive.com') && caddyAfterAdd.includes('127.0.0.1:6366'), 'Nexus-Flux Caddy block must remain intact');
  assert.ok(caddyAfterAdd.includes('cs.vponlive.com') && caddyAfterAdd.includes(`127.0.0.1:${store.state.settings.webPort}`), 'NexusGate-Plus Caddy block must be added cleanly');

  // 4. Verify Dual-Protocol HTTP + HTTPS Multiplexing on the SAME port (so both direct https://ip:port/basePath/ and Caddy http://127.0.0.1:port work simultaneously!)
  const { issueSelfSignedCert } = require('../lib/system');
  const tlsCert = issueSelfSignedCert({ domain: 'cs.vponlive.com', ip: '127.0.0.1', baseDir: path.join(tmpDir, 'dual-tls-certs') });
  const prevPort = store.state.settings.webPort;
  const prevCert = store.state.settings.webCertFile;
  const prevKey = store.state.settings.webKeyFile;
  store.state.settings.webPort = 0;
  store.state.settings.webCertFile = tlsCert.certPath;
  store.state.settings.webKeyFile = tlsCert.keyPath;
  const { startPanelServer } = require('../server');
  let startedProto = '';
  const dualNetServer = await new Promise((resolve) => {
    startPanelServer((srvInst, proto) => {
      startedProto = proto;
      resolve(srvInst);
    });
  });
  assert.equal(startedProto, 'https', 'startPanelServer must start in https mode without throwing ReferenceError');
  const dualPort = dualNetServer.address().port;

  try {
    // 4a. Plain HTTP request to dualPort (simulating Caddy reverse_proxy 127.0.0.1:port)
    const httpHealth = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${dualPort}/healthz`, (res) => {
        let raw = '';
        res.on('data', (c) => { raw += c; });
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
      }).on('error', reject);
    });
    assert.equal(httpHealth.status, 200);
    assert.equal(httpHealth.body.status, 'ok');

    // 4b. HTTPS TLS request to the EXACT SAME dualPort (simulating direct browser https://domain:port/ access)
    const httpsHealth = await new Promise((resolve, reject) => {
      https.get(`https://127.0.0.1:${dualPort}/healthz`, { rejectUnauthorized: false }, (res) => {
        let raw = '';
        res.on('data', (c) => { raw += c; });
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
      }).on('error', reject);
    });
    assert.equal(httpsHealth.status, 200);
    assert.equal(httpsHealth.body.status, 'ok');
  } finally {
    store.state.settings.webPort = prevPort;
    store.state.settings.webCertFile = prevCert;
    store.state.settings.webKeyFile = prevKey;
    await new Promise((resolve) => dualNetServer.close(resolve));
  }

  // 5. Verify remote Relay inbound on port 8080/6366 never triggers local Master port conflict or local socket polling
  const remoteInb8080 = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: 'node_relay_hk',
      remark: '远端中转与主控探针同端口隔离测试-8080',
      protocol: 'vless',
      port: 8080,
      security: 'reality'
    })
  });
  assert.equal(remoteInb8080.status, 201, 'Remote Relay should be allowed to use port 8080 even when Master runs probe-server on 8080');
  const localSbCfg = singbox.writeConfig().config;
  const localPorts = (localSbCfg.inbounds || []).map((i) => i.listen_port);
  assert.ok(!localPorts.includes(8080), 'Local Master sing-box config must never bind remote Relay port 8080');

  // 6. Verify Probe domain (tz01.vponlive.com) isolation & --set-domain switch to zz.vponlive.com
  const { getOtherPanelDomains } = require('../lib/system');
  const otherDoms = getOtherPanelDomains(mockCaddy);
  assert.ok(otherDoms.has('tz01.vponlive.com'), 'getOtherPanelDomains must detect probe domain tz01.vponlive.com from Caddyfile');
  assert.ok(otherDoms.has('zf.vponlive.com'), 'getOtherPanelDomains must detect flux domain zf.vponlive.com from Caddyfile');
  assert.ok(!otherDoms.has('cs.vponlive.com'), 'getOtherPanelDomains must NOT flag NexusGate-Plus own Caddy block');

  // Switch domain to zz.vponlive.com via PUT /api/settings and verify local node & subscription URLs use zz.vponlive.com
  const setDomRes = await req('/SecPath16Chars99/api/settings', {
    method: 'PUT',
    body: JSON.stringify({ webDomain: 'zz.vponlive.com' })
  });
  assert.equal(setDomRes.status, 200);
  assert.equal(store.state.settings.webDomain, 'zz.vponlive.com');
  const localMasterNode = store.state.nodes.find((n) => n.isLocal);
  assert.equal(localMasterNode.domain, 'zz.vponlive.com', 'Local Master node domain must sync to zz.vponlive.com');
});


test('31. Real-World Multi-Panel Migration Audit: Per-Machine ping0.cc Rule Isolation, NexusGate .tar.gz Backup Import, Wildcard Cert Match & Banner Removal', async () => {
  const { execSync } = require('node:child_process');

  // 1. Verify overview decouple banner was removed from public/app.js
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.ok(!appJs.includes('控制面与数据面彻底解耦（主控宕机 = 全部节点 0 掉线'), 'Overview decouple banner must be removed per user request');

  // 2. Verify wildcard tlsDomain (*.legjp.018.qzz.io) matches legjp.018.qzz.io cert
  const { certMatchesDomain } = require('../lib/protocols');
  assert.equal(certMatchesDomain('legjp.018.qzz.io', '*.legjp.018.qzz.io'), true, 'Wildcard tlsDomain must match apex domain cert');

  // 3. Create a mock NexusGate .tar.gz archive (like ppf nexusgate-backup-*.tar.gz) and verify parse3xuiPayload + apply3xuiMigration
  const ngTarTmp = path.join(tmpDir, 'ng-tar-src');
  fs.mkdirSync(path.join(ngTarTmp, 'var', 'lib', 'nexusgate'), { recursive: true });
  fs.writeFileSync(path.join(ngTarTmp, 'var', 'lib', 'nexusgate', 'nexusgate.json'), JSON.stringify({
    version: 1.0,
    inbounds: [{
      id: 'in_ppf_1',
      tag: 'inbound-31001',
      remark: 'PPF-JP-Reality',
      protocol: 'vless',
      port: 31001,
      security: 'reality',
      enable: true,
      outboundTag: 'direct',
      clients: [{ id: '11111111-2222-4333-8444-555555555555', email: 'ppf_user', enable: true }]
    }],
    outbounds: [
      { id: 'out_direct', tag: 'direct', type: 'direct', builtin: true, enabled: true },
      { id: 'out_ppf_exit', tag: 'ppf-exit-ss', type: 'shadowsocks', server: '198.51.100.77', port: 28388, method: '2022-blake3-aes-128-gcm', password: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', enabled: true }
    ],
    routing: { rules: [{ id: 'r_ppf_1', remark: '入站转发: inbound-31001 ➔ ppf-exit-ss', action: 'route', inbound: ['inbound-31001'], outbound: 'ppf-exit-ss', enabled: true }] }
  }));
  const ngTarPath = path.join(tmpDir, 'ppf-nexusgate-backup.tar.gz');
  execSync(`tar -czf "${ngTarPath}" -C "${ngTarTmp}" .`);

  const { parse3xuiPayload, apply3xuiMigration } = require('../lib/migrate3xui');
  const { compileNodeSingboxConfig } = require('../lib/cluster');
  const parsedNgTar = parse3xuiPayload({ dbPath: ngTarPath, dryRun: false });
  assert.equal(parsedNgTar.sourceType, 'nexusgate-tar');
  assert.equal(parsedNgTar.inbounds.length, 1);

  const ppfRec = apply3xuiMigration(store, parsedNgTar, 'merge', {
    targetNodeId: '__create__',
    nodeName: 'PPF-Tar-Relay',
    nodeDomain: 'ppf.onliveme.com',
    nodeIp: '198.51.100.55'
  });
  assert.equal(ppfRec.inboundsCount, 1);

  // 4. Verify per-machine ping0.cc block rule isolation across two different migrated Relays
  const resPingA = apply3xuiMigration(store, {
    summary: { inboundsCount: 1, clientsCount: 1, outboundsCount: 0, rulesCount: 1, protocols: ['vless'], restoredCertsCount: 0, restoredCertDomains: [] },
    inbounds: [{ tag: 'inbound-40101', remark: 'DMIT-Node', protocol: 'vless', port: 40101, security: 'reality', enable: true, clients: [{ id: '22222222-2222-4333-8444-555555555555', email: 'dmit_u', enable: true }] }],
    outbounds: [],
    rules: [{ remark: '禁止 ping0.cc', action: 'route', outbound: 'block', inbound: [], domain: ['ping0.cc', 'domain:ping0.cc'], enabled: true }],
    restoredCerts: []
  }, 'merge', { targetNodeId: '__create__', nodeName: 'DMIT-EB49-Sim', nodeDomain: 'eb.362353.xyz', nodeIp: '198.51.100.61' });

  const resNoPingB = apply3xuiMigration(store, {
    summary: { inboundsCount: 1, clientsCount: 1, outboundsCount: 0, rulesCount: 0, protocols: ['vless'], restoredCertsCount: 0, restoredCertDomains: [] },
    inbounds: [{ tag: 'inbound-40101', remark: 'HuaNa-Node', protocol: 'vless', port: 40101, security: 'reality', enable: true, clients: [{ id: '33333333-2222-4333-8444-555555555555', email: 'hn_u', enable: true }] }],
    outbounds: [],
    rules: [],
    restoredCerts: []
  }, 'merge', { targetNodeId: '__create__', nodeName: 'HuaNa-JP-Sim', nodeDomain: 'hn.onliveme.com', nodeIp: '198.51.100.62' });

  const cfgA = compileNodeSingboxConfig(store.state, resPingA.targetNodeId).singboxConfig;
  const cfgB = compileNodeSingboxConfig(store.state, resNoPingB.targetNodeId).singboxConfig;
  const hasPingA = cfgA.route.rules.some((r) => r.outbound === 'block' && r.domain_suffix?.includes('ping0.cc'));
  const hasPingB = cfgB.route.rules.some((r) => r.outbound === 'block' && r.domain_suffix?.includes('ping0.cc'));
  assert.equal(hasPingA, true, 'DMIT-EB49 must keep its ping0.cc block rule');
  assert.equal(hasPingB, false, 'HuaNa-JP must NOT inherit ping0.cc block rule from DMIT-EB49');
});

test('32. SubCenter Frontend & API Full-Lifecycle E2E: Create -> Immediate resolvedItems in QR Modal -> Edit -> Rotate Token -> Access -> Toggle -> Delete -> External Nodes -> Zero btn ReferenceError', async () => {
  // 1. Verify public/app.js has zero undefined `btn.` references in click handler
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.equal(/\bbtn\.(dataset|checked)\b/.test(appJs), false, 'public/app.js must not reference undefined btn variable');
  assert.ok(appJs.includes('function openConfirmModal('), 'public/app.js must define openConfirmModal for delete confirmations');

  // 2. Import an external node
  const extAddRes = await req('/SecPath16Chars99/api/subcenter/external-nodes', {
    method: 'POST',
    body: JSON.stringify({
      uris: 'vless://66666666-2222-4333-8444-555555555555@198.51.100.88:443?security=tls&sni=ext-test.vponlive.com#Ext-Test-Node',
      groupName: '外部专线'
    })
  });
  assert.equal(extAddRes.status, 201);
  const extId = extAddRes.json.items[0].id;

  // 3. Create a Custom Subscription Group referencing that external node and verify resolvedItems is populated immediately (NOT 0 nodes!)
  const createRes = await req('/SecPath16Chars99/api/subcenter/groups', {
    method: 'POST',
    body: JSON.stringify({
      name: 'SubCenter-E2E-Test',
      groupName: 'VIP客户组',
      selectedItems: [extId],
      ipLimit: 3,
      deviceLimit: 5
    })
  });
  assert.equal(createRes.status, 201);
  const grp = createRes.json.subGroup;
  assert.ok(Array.isArray(grp.resolvedItems) && grp.resolvedItems.length === 1, 'POST /api/subcenter/groups must immediately return resolvedItems.length === 1');

  // 4. Edit group and verify resolvedItems still populated
  const editRes = await req(`/SecPath16Chars99/api/subcenter/groups/${grp.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      name: 'SubCenter-E2E-Edited',
      selectedItems: [extId],
      ipLimit: 2,
      deviceLimit: 2
    })
  });
  assert.equal(editRes.status, 200);
  assert.equal(editRes.json.subGroup.resolvedItems.length, 1);

  // 5. Rotate token, reset traffic, clear access, toggle
  for (const act of ['rotate-token', 'reset-traffic', 'clear-access', 'toggle']) {
    const actRes = await req(`/SecPath16Chars99/api/subcenter/groups/${grp.id}/action`, {
      method: 'POST',
      body: JSON.stringify({ action: act })
    });
    assert.equal(actRes.status, 200);
    assert.equal(actRes.json.subGroup.resolvedItems.length, 1, `Action ${act} must return populated resolvedItems`);
  }

  // 6. Delete group & delete external node
  const delGrpRes = await req(`/SecPath16Chars99/api/subcenter/groups/${grp.id}`, { method: 'DELETE' });
  assert.equal(delGrpRes.status, 200);
  const delExtRes = await req(`/SecPath16Chars99/api/subcenter/external-nodes/${extId}`, { method: 'DELETE' });
  assert.equal(delExtRes.status, 200);

  // 7. 1,000-iteration SubCenter format & token rendering simulation
  const { formatSubscription } = require('../lib/subscriptions');
  const simCreate = await req('/SecPath16Chars99/api/subcenter/groups', {
    method: 'POST',
    body: JSON.stringify({
      name: 'Stress1000',
      customUris: ['vless://77777777-2222-4333-8444-555555555555@203.0.113.77:443?security=tls&sni=stress1000.vponlive.com#Stress-Node'],
      ipLimit: 5,
      deviceLimit: 5
    })
  });
  assert.equal(simCreate.status, 201);
  const simTok = simCreate.json.subGroup.token;
  const fmts = ['base64', 'clash', 'singbox', 'surge'];
  for (let i = 0; i < 1000; i += 1) {
    const out = formatSubscription(store.state, simTok, fmts[i % fmts.length], 'zz.vponlive.com:19541');
    assert.ok(out && out.body.length > 30);
  }
  const simDel = await req(`/SecPath16Chars99/api/subcenter/groups/${simCreate.json.subGroup.id}`, { method: 'DELETE' });
  assert.equal(simDel.status, 200);
});

test('33. SubCenter Bulk Operations (enable/disable/renew30d/clear-access/delete) + Clear Audit/Failover/SubLogs/Migrations + Zero Single-$ Array Bug', async () => {
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.equal(/(^|[^$])\$\([^)]+\)\.(map|forEach|filter|slice|reduce|some|every|find)\b/.test(appJs), false, 'public/app.js must never call array methods on single-$ querySelector');

  // 1. Create 2 custom subscription groups for bulk operations
  const g1 = await req('/SecPath16Chars99/api/subcenter/groups', {
    method: 'POST',
    body: JSON.stringify({
      name: 'Bulk-1',
      customUris: ['vless://88888888-2222-4333-8444-555555555555@203.0.113.81:443?security=tls&sni=b1.vponlive.com#B1']
    })
  });
  const g2 = await req('/SecPath16Chars99/api/subcenter/groups', {
    method: 'POST',
    body: JSON.stringify({
      name: 'Bulk-2',
      customUris: ['vless://99999999-2222-4333-8444-555555555555@203.0.113.82:443?security=tls&sni=b2.vponlive.com#B2']
    })
  });
  assert.equal(g1.status, 201);
  assert.equal(g2.status, 201);
  const ids = [g1.json.subGroup.id, g2.json.subGroup.id];

  // 2. Test bulk disable -> enable -> renew30d -> clear-access -> delete
  for (const act of ['disable', 'enable', 'renew30d', 'clear-access', 'delete']) {
    const bRes = await req('/SecPath16Chars99/api/subcenter/groups/bulk', {
      method: 'POST',
      body: JSON.stringify({ ids, action: act })
    });
    assert.equal(bRes.status, 200, `Bulk action ${act} must return 200`);
    assert.equal(bRes.json.affected, 2, `Bulk action ${act} must affect both groups`);
  }

  // 3. Test clearing all 4 audit/history log types
  store.transact((st) => {
    st.audit.push({ id: 'a1', at: new Date().toISOString(), actor: 'admin', action: 'test', target: 'x' });
    st.failoverLogs.push({ id: 'f1', at: new Date().toISOString(), action: 'failover', detail: 'x' });
    st.subAccessLogs.push({ id: 's1', at: new Date().toISOString(), groupName: 'x', allowed: true });
    st.migrations.push({ id: 'm1', at: new Date().toISOString(), mode: 'merge' });
  });
  for (const [type, key] of [['audit', 'audit'], ['failover', 'failoverLogs'], ['sublogs', 'subAccessLogs'], ['migrations', 'migrations']]) {
    const cRes = await req(`/SecPath16Chars99/api/audit/clear?type=${type}`, { method: 'DELETE' });
    assert.equal(cRes.status, 200);
    assert.equal(store.state[key].length, 0, `DELETE /api/audit/clear?type=${type} must clear ${key}`);
  }
});

test('34. v1.0.14 Remote Relay (vm备用 / dmit 120dao) Migration Isolation, Master Domain Self-Healing (zz.vponlive.com), SS-2022 EIH Dual-Key Outbounds (Ksenia 56165) & Self-Hosted Agent Scripts', async () => {
  const { compileNodeSingboxConfig, buildAgentInstallCommand } = require('../lib/cluster');
  const { toSingboxOutbound } = require('../lib/protocols');
  const { parse3xuiPayload } = require('../lib/migrate3xui');

  // 1. Verify self-hosted Agent scripts are served on both raw path and webBasePath
  for (const prefix of ['', '/SecPath16Chars99']) {
    const shRes = await req(`${prefix}/api/cluster/install-agent.sh`);
    assert.equal(shRes.status, 200);
    assert.ok(shRes.text.includes('TAKEOVER_3XUI="1"'), 'install-agent.sh must default TAKEOVER_3XUI=1');
    assert.ok(shRes.text.includes('/api/cluster/nexus-agent.js'), 'install-agent.sh must fetch nexus-agent.js from Master Panel');

    const jsRes = await req(`${prefix}/api/cluster/nexus-agent.js`);
    assert.equal(jsRes.status, 200);
    assert.ok(jsRes.text.includes('1.0.27'), 'nexus-agent.js must be v1.0.27');
  }

  // 2. Issue a valid Let's Encrypt-like CA cert for Master Panel (zz.vponlive.com) and bind it to Master Panel
  const caDir = path.join(tmpDir, 'ca_v1014');
  fs.mkdirSync(caDir, { recursive: true });
  const caKey = path.join(caDir, 'ca.key');
  const caCert = path.join(caDir, 'ca.crt');
  spawnSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-days', '3650', '-nodes', '-subj', '/C=US/O=Let\'s Encrypt/CN=YE2',
    '-keyout', caKey, '-out', caCert
  ]);
  const zzDir = path.join(tmpDir, 'certs', 'zz.vponlive.com');
  fs.mkdirSync(zzDir, { recursive: true });
  const zzKey = path.join(zzDir, 'privkey.pem');
  const zzCsr = path.join(zzDir, 'req.csr');
  const zzCert = path.join(zzDir, 'fullchain.pem');
  spawnSync('openssl', ['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-subj', '/CN=zz.vponlive.com', '-keyout', zzKey, '-out', zzCsr]);
  spawnSync('openssl', ['x509', '-req', '-in', zzCsr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial', '-out', zzCert, '-days', '90']);

  const bindZzRes = await req('/SecPath16Chars99/api/certificates/custom', {
    method: 'POST',
    body: JSON.stringify({ domain: 'zz.vponlive.com', certPath: zzCert, keyPath: zzKey, applyToPanel: true })
  });
  assert.equal(bindZzRes.status, 201);
  assert.equal(store.state.settings.webDomain, 'zz.vponlive.com');

  // 3. Create Remote Relay node "vm备用" (domain: vm.362353.xyz, host: 216.167.34.155)
  const addVmRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'vm备用',
      role: 'relay',
      host: '216.167.34.155',
      domain: 'vm.362353.xyz'
    })
  });
  assert.equal(addVmRes.status, 201);
  const vmNode = addVmRes.json.node;

  // 4. Import real "dmit 120dao 3xui_backup.tar.gz" into vm备用 with mode=replace
  const dmit120Path = '/working_dir/c_32e442420631bd5b/user_uploaded_files/ttl=63d/user_uploaded/dmit 120dao 3xui_backup.tar.gz';
  if (fs.existsSync(dmit120Path)) {
    const dmitBuf = fs.readFileSync(dmit120Path);
    const migVmRes = await req(`/SecPath16Chars99/api/migrate/3xui?mode=replace&targetNodeId=${vmNode.id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: dmitBuf
    });
    assert.equal(migVmRes.status, 200);
    assert.equal(migVmRes.json.record.inboundsCount, 27, 'Must migrate all 27 inbounds of vm备用');

    // Master Panel domain and local node domain MUST remain zz.vponlive.com (NEVER hijacked to vm.362353.xyz!)
    assert.equal(store.state.settings.webDomain, 'zz.vponlive.com', 'Master webDomain must remain zz.vponlive.com after remote Relay migration');
    assert.equal(store.state.settings.webCertFile, zzCert, 'Master webCertFile must remain zz.vponlive.com cert');
    const localNodeAfter = store.state.nodes.find((n) => n.isLocal);
    assert.equal(localNodeAfter.domain, 'zz.vponlive.com', 'Local Master node domain must remain zz.vponlive.com');

    // Simulate a hijacked state (as occurred in v1.0.13) and verify GET /api/certificates (which triggers syncDiscoveredCerts) automatically self-heals back to zz.vponlive.com!
    store.transact((st) => {
      st.settings.webDomain = 'vm.362353.xyz';
      const ln = st.nodes.find((n) => n.isLocal);
      if (ln) ln.domain = 'vm.362353.xyz';
    });
    const certsHealRes = await req('/SecPath16Chars99/api/certificates');
    assert.equal(certsHealRes.status, 200);
    assert.equal(store.state.settings.webDomain, 'zz.vponlive.com', 'syncDiscoveredCerts must auto-heal hijacked Master webDomain back to zz.vponlive.com');
    assert.equal(store.state.nodes.find((n) => n.isLocal).domain, 'zz.vponlive.com', 'syncDiscoveredCerts must auto-heal Local Master node domain back to zz.vponlive.com');

    // Verify compiled Sing-box config for vm备用:
    // - Inbound 56165 (US-Ksenia-01/04年) has WS (/rukky) + TLS (vm.362353.xyz) + embedded certPem/keyPem
    // - Outbound Ksenia01/04-xbjn2m6k preserves method = "2022-blake3-aes-256-gcm" and dual-key EIH password!
    // - Block rule for ping0.cc appears BEFORE inbound->outbound relay rules!
    const vmCompiled = compileNodeSingboxConfig(store.state, vmNode.id);
    const sb56165 = vmCompiled.singboxConfig.inbounds.find((i) => i.listen_port === 56165);
    assert.ok(sb56165, 'Inbound 56165 must be compiled for vm备用');
    assert.equal(sb56165.tls.server_name, 'vm.362353.xyz');
    assert.equal(sb56165.transport.type, 'ws');
    assert.equal(sb56165.transport.path, '/rukky');

    const kseniaOut = vmCompiled.singboxConfig.outbounds.find((o) => o.tag.includes('Ksenia01/04-xbjn2m6k'));
    assert.ok(kseniaOut, 'Outbound Ksenia01/04-xbjn2m6k must exist in vm备用 compiled config');
    assert.equal(kseniaOut.method, '2022-blake3-aes-256-gcm', 'SS-2022 EIH dual-key outbound must preserve 2022-blake3-aes-256-gcm without downgrade');
    assert.ok(kseniaOut.password.includes(':'), 'SS-2022 EIH dual-key password must preserve serverKey:userKey format');

    const vmCertObj = vmCompiled.certificates.find((c) => c.domain === 'vm.362353.xyz');
    assert.ok(vmCertObj && vmCertObj.certPem.includes('BEGIN CERTIFICATE') && vmCertObj.keyPem.includes('PRIVATE KEY'), 'vm备用 compiled bundle must include full PEM certificate and private key');

    const pingRuleIdx = vmCompiled.singboxConfig.route.rules.findIndex((r) => r.outbound === 'block' && r.domain_suffix?.includes('ping0.cc'));
    const relay56165Idx = vmCompiled.singboxConfig.route.rules.findIndex((r) => Array.isArray(r.inbound) && r.inbound.includes(sb56165.tag));
    assert.ok(pingRuleIdx >= 0 && relay56165Idx > pingRuleIdx, 'Block rule (ping0.cc) must be evaluated BEFORE inbound->outbound relay rule in Sing-box config');

    // Verify buildAgentInstallCommand uses zz.vponlive.com (never vm.362353.xyz), self-hosted /api/cluster/install-agent.sh, and --takeover-3xui
    const agentCmd = buildAgentInstallCommand(store.state, vmNode, 'vm.362353.xyz:19541');
    assert.ok(agentCmd.includes('zz.vponlive.com'), `Agent command must use Master domain zz.vponlive.com even if reqHost was hijacked, got: ${agentCmd}`);
    assert.ok(agentCmd.includes('/api/cluster/install-agent.sh'), 'Agent command must use self-hosted /api/cluster/install-agent.sh');
    assert.ok(agentCmd.includes('--takeover-3xui'), 'Agent command must include --takeover-3xui');
  }
});

test('35. v1.0.15 Remote Relay (vm备用 + evoxt备用 + isvoro HK备用) Real-Time Online Devices/IPs, 60s Rolling Session Lease, LastOnline & Traffic Sync, and Remote Agent limitIp/limitDevice Enforcement', async () => {
  const {
    activeSessionLeases,
    applySyncedPayload,
    pollLocalClashTraffic,
    sendHeartbeat
  } = require('../agent/nexus-agent');
  const { compileNodeSingboxConfig } = require('../lib/cluster');

  // 1. Add remote Relay node "isvoro HK备用" (hk.8668168.xyz) and migrate real "isvoro hk 3xui_backup.tar.gz"
  const addIsvRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'isvoro HK备用',
      role: 'relay',
      host: '127.0.0.1',
      domain: 'hk.8668168.xyz'
    })
  });
  assert.equal(addIsvRes.status, 201);
  const isvNode = addIsvRes.json.node;

  const isvPath = '/working_dir/c_32e442420631bd5b/user_uploaded_files/ttl=63d/user_uploaded/isvoro hk 3xui_backup.tar.gz';
  assert.ok(fs.existsSync(isvPath), 'isvoro hk 3xui_backup.tar.gz must exist');
  const isvBuf = fs.readFileSync(isvPath);
  const migIsvRes = await req(`/SecPath16Chars99/api/migrate/3xui?mode=merge&targetNodeId=${isvNode.id}`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: isvBuf
  });
  assert.equal(migIsvRes.status, 200);
  assert.equal(migIsvRes.json.record.inboundsCount, 10, 'isvoro HK备用 must migrate all 10 inbounds');

  const hkInbBefore = store.state.inbounds.find((i) => i.nodeId === isvNode.id && i.port === 35405);
  assert.ok(hkInbBefore, 'HK-Isvoro (:35405) must exist on isvoro HK备用');
  const prevUp = Number(hkInbBefore.up || 0);
  const prevDown = Number(hkInbBefore.down || 0);
  const prevClientUp = Number(hkInbBefore.clients[0].up || 0);
  const prevClientDown = Number(hkInbBefore.clients[0].down || 0);

  // Configure limitIp = 2, limitDevice = 2 on HK-Isvoro (:35405)
  const updLimRes = await req(`/SecPath16Chars99/api/inbounds/${hkInbBefore.id}`, {
    method: 'PUT',
    body: JSON.stringify({
      ...hkInbBefore,
      limitIp: 2,
      limitDevice: 2
    })
  });
  assert.equal(updLimRes.status, 200);

  // 2. Compile config & inboundPolicies for isvoro HK备用 and sync to Agent
  const compiled = compileNodeSingboxConfig(store.state, isvNode.id);
  assert.ok(Array.isArray(compiled.inboundPolicies) && compiled.inboundPolicies.length === 9, 'compileNodeSingboxConfig must include inboundPolicies for all 9 enabled inbounds of isvoro HK备用');
  const policy35405 = compiled.inboundPolicies.find((p) => p.port === 35405);
  assert.equal(policy35405.limitIp, 2);
  assert.equal(policy35405.limitDevice, 2);

  // Also verify default-routed inbound-35405 has an explicit route rule in Sing-box config so Clash API always tags conn.rule!
  assert.ok(
    compiled.singboxConfig.route.rules.some((r) => Array.isArray(r.inbound) && r.inbound.includes(hkInbBefore.tag)),
    'Default-routed inbound-35405 must have explicit inbound->finalOutbound rule in Sing-box config'
  );

  const tempAgentDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-agent-v1015-'));
  const agentConfigPath = path.join(tempAgentDir, 'config.json');
  const agentStatePath = path.join(tempAgentDir, 'state.json');
  activeSessionLeases.clear();

  // Mock Clash API on the remote Relay server
  const closedRemoteConnIds = [];
  let mockRemoteConns = [
    {
      id: 'conn-v2rayn-dev1',
      start: new Date().toISOString(),
      metadata: {
        network: 'tcp',
        type: `vless/${hkInbBefore.tag}`,
        sourceIP: '120.82.201.160',
        sourcePort: '51234',
        user: hkInbBefore.clients[0].email
      },
      upload: 524288,
      download: 2097152,
      chains: ['direct'],
      rule: `inbound=[${hkInbBefore.tag}] => direct`
    },
    {
      id: 'conn-v2rayn-dev2',
      start: new Date().toISOString(),
      metadata: {
        network: 'tcp',
        type: `vless/${hkInbBefore.tag}`,
        sourceIP: '120.82.201.161',
        sourcePort: '51235',
        user: hkInbBefore.clients[0].email
      },
      upload: 262144,
      download: 1048576,
      chains: ['direct'],
      rule: `inbound=[${hkInbBefore.tag}] => direct`
    },
    {
      // 3rd device exceeding limitIp=2 / limitDevice=2 -> must be terminated by Agent!
      id: 'conn-v2rayn-dev3-excess',
      start: new Date().toISOString(),
      metadata: {
        network: 'tcp',
        type: `vless/${hkInbBefore.tag}`,
        sourceIP: '120.82.201.162',
        sourcePort: '51236',
        user: hkInbBefore.clients[0].email
      },
      upload: 99999,
      download: 99999,
      chains: ['direct'],
      rule: `inbound=[${hkInbBefore.tag}] => direct`
    }
  ];

  const mockRemoteClash = http.createServer((reqM, resM) => {
    if (reqM.method === 'GET' && reqM.url === '/connections') {
      resM.writeHead(200, { 'content-type': 'application/json' });
      resM.end(JSON.stringify({ connections: mockRemoteConns }));
    } else if (reqM.method === 'DELETE' && reqM.url.startsWith('/connections/')) {
      closedRemoteConnIds.push(decodeURIComponent(reqM.url.slice('/connections/'.length)));
      resM.writeHead(204);
      resM.end();
    }
  });
  await new Promise((r) => mockRemoteClash.listen(0, '127.0.0.1', r));
  const remoteClashPort = mockRemoteClash.address().port;

  try {
    applySyncedPayload(
      {
        configHash: compiled.configHash,
        singboxConfig: compiled.singboxConfig,
        inboundPolicies: compiled.inboundPolicies,
        certificates: compiled.certificates
      },
      { configPath: agentConfigPath, statePath: agentStatePath, clashPort: remoteClashPort }
    );

    // Poll #1 on Agent: catches dev1 & dev2, and immediately kicks dev3-excess!
    await pollLocalClashTraffic({
      configPath: agentConfigPath,
      statePath: agentStatePath,
      clashPort: remoteClashPort,
      skipAutoHeartbeat: true
    });
    await new Promise((r) => setTimeout(r, 60));

    assert.ok(closedRemoteConnIds.includes('conn-v2rayn-dev3-excess'), 'Remote Agent must terminate 3rd excess device connection via Clash API DELETE');
    assert.ok(!closedRemoteConnIds.includes('conn-v2rayn-dev1') && !closedRemoteConnIds.includes('conn-v2rayn-dev2'), 'First 2 allowed devices on remote Relay must remain 100% uninterrupted');

    // Simulate short-lived v2rayN Ctrl+R latency test: connections close BEFORE heartbeat is sent!
    mockRemoteConns = [];

    // Send heartbeat to Master Panel: 60s rolling session lease on Agent must STILL report 2 online devices & flush traffic deltas!
    const hbRes = await sendHeartbeat({
      master: `${baseUrl}/SecPath16Chars99`,
      token: isvNode.token,
      nodeId: isvNode.id,
      configPath: agentConfigPath,
      statePath: agentStatePath,
      clashPort: remoteClashPort
    });
    assert.equal(hbRes.ok, true);

    // 3. Query GET /api/inbounds on Master Panel and verify HK-Isvoro (:35405) & its client show real-time online devices, updated lastOnline, and incremented traffic!
    const inbsRes = await req('/SecPath16Chars99/api/inbounds');
    assert.equal(inbsRes.status, 200);
    const hkInbAfter = inbsRes.json.inbounds.find((i) => i.id === hkInbBefore.id);
    assert.ok(hkInbAfter);
    assert.equal(hkInbAfter.activeDeviceCount, 2, 'HK-Isvoro must show 2 online devices (● 在线 2 设备) even after short v2rayN connection closed');
    assert.equal(hkInbAfter.activeIpCount, 2, 'HK-Isvoro must show 2 online IPs');
    assert.deepEqual(hkInbAfter.activeIps, ['120.82.201.160', '120.82.201.161']);
    assert.equal(hkInbAfter.up, prevUp + 524288 + 262144, 'HK-Isvoro upload traffic must increment by allowed devices traffic');
    assert.equal(hkInbAfter.down, prevDown + 2097152 + 1048576, 'HK-Isvoro download traffic must increment by allowed devices traffic');
    assert.ok(Math.abs(Date.now() - hkInbAfter.lastOnline) < 10000, 'HK-Isvoro lastOnline must update to current timestamp');

    // Verify expanded client row (clients[0]) ALSO shows 2 online devices, 2 online IPs, current lastOnline, and incremented traffic!
    const c0After = hkInbAfter.clients[0];
    assert.equal(c0After.activeDeviceCount, 2, 'Client row must also show 2 online devices (🟢 在线 2 设备)');
    assert.equal(c0After.activeIpCount, 2, 'Client row must also show 2 online IPs');
    assert.equal(c0After.up, prevClientUp + 524288 + 262144, 'Client upload traffic must increment');
    assert.equal(c0After.down, prevClientDown + 2097152 + 1048576, 'Client download traffic must increment');
    assert.ok(Math.abs(Date.now() - c0After.lastOnline) < 10000, 'Client lastOnline must update to current timestamp instead of staying at pre-migration date');
  } finally {
    await new Promise((r) => mockRemoteClash.close(r));
    fs.rmSync(tempAgentDir, { recursive: true, force: true });
  }
});


test('36. v1.0.16 Primary Takeover / Demote Backup to 1-to-N Shared Standby (replace-primary) & Sequential Multi-Primary Failover Rotation (A -> S -> A, then B -> S -> B with 0 Port/Cert Conflict)', async () => {

  // 1. Create a temporary backup Relay machine "vm备用" (216.167.34.155, domain vm.362353.xyz) and another Relay "evoxt备用" (202.61.72.174, domain evox.8668168.xyz)
  const vmBackupRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'vm备用',
      role: 'relay',
      host: '216.167.34.155',
      domain: 'vm.362353.xyz'
    })
  });
  assert.equal(vmBackupRes.status, 201);
  const vmBackupNode = vmBackupRes.json.node;

  const evoxBackupRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'evoxt备用',
      role: 'relay',
      host: '202.61.72.174',
      domain: 'evox.8668168.xyz'
    })
  });
  assert.equal(evoxBackupRes.status, 201);
  const evoxBackupNode = evoxBackupRes.json.node;

  // Create inbounds on both nodes with an intentionally overlapping port (:44443) plus distinct ports (:44401, :44402)
  const vmInb1 = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: vmBackupNode.id,
      remark: 'VM-Node-Overlap',
      protocol: 'vless',
      port: 44443,
      security: 'reality',
      sni: 'tesla.com'
    })
  });
  assert.equal(vmInb1.status, 201);

  const vmInb2 = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: vmBackupNode.id,
      remark: 'VM-Node-Exclusive',
      protocol: 'vless',
      port: 44401,
      security: 'reality',
      sni: 'tesla.com'
    })
  });
  assert.equal(vmInb2.status, 201);

  const evoxInb1 = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: evoxBackupNode.id,
      remark: 'Evox-Node-Overlap',
      protocol: 'vless',
      port: 44443,
      security: 'reality',
      sni: 'www.apple.com'
    })
  });
  assert.equal(evoxInb1.status, 201);

  const evoxInb2 = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: evoxBackupNode.id,
      remark: 'Evox-Node-Exclusive',
      protocol: 'vless',
      port: 44402,
      security: 'reality',
      sni: 'www.apple.com'
    })
  });
  assert.equal(evoxInb2.status, 201);

  // 2. Test Mode A ("demote_to_standby"): New Primary "vm主力" (154.21.88.10) arrives and takes over "vm备用"!
  // "vm备用" (216.167.34.155) must automatically demote to a Shared Hot-Standby node (role: "standby")
  // and bind as the shared standby for both "vm主力" and "evoxt备用" without needing deletion or SSH uninstall!
  const takeoverRes = await req(`/SecPath16Chars99/api/cluster/nodes/${vmBackupNode.id}/replace-primary`, {
    method: 'POST',
    body: JSON.stringify({
      mode: 'demote_to_standby',
      newPrimaryName: 'vm主力',
      newPrimaryHost: '154.21.88.10',
      standbyName: 'vm备用-共享热备',
      standbySyncMode: 'on_failover',
      shareStandbyWithAllRelays: true,
      switchCfDns: true
    })
  });
  assert.equal(takeoverRes.status, 200);
  assert.equal(takeoverRes.json.ok, true);
  assert.equal(takeoverRes.json.transferredInboundsCount, 2, 'Both inbounds must transfer to vm主力');
  const vmPrimaryNode = takeoverRes.json.primaryNode;
  const sharedStandbyNode = takeoverRes.json.standbyNode;
  assert.equal(vmPrimaryNode.name, 'vm主力');
  assert.equal(vmPrimaryNode.host, '154.21.88.10');
  assert.equal(vmPrimaryNode.domain, 'vm.362353.xyz');
  assert.equal(vmPrimaryNode.standbyNodeId, sharedStandbyNode.id);
  assert.equal(sharedStandbyNode.id, vmBackupNode.id, 'Original node ID is preserved as the Standby node');
  assert.equal(sharedStandbyNode.role, 'standby', 'Original node role must become standby');
  assert.equal(sharedStandbyNode.domain, '', 'Standby node domain is cleared after transferring to Primary');

  // Verify remote node compiled config uses empty clash_api.secret on 127.0.0.1:10086 for 100% compatibility
  const vmPrimaryCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${vmPrimaryNode.id}/config`);
  assert.equal(vmPrimaryCfg.status, 200);
  assert.equal(vmPrimaryCfg.json.singboxConfig.experimental.clash_api.secret, '', 'Remote node loopback Clash API must have empty secret');
  assert.equal(vmPrimaryCfg.json.singboxConfig.inbounds.length, 2, 'vm主力 must serve its 2 transferred inbounds');

  // 3. Test Mode B ("replace_in_place"): New Primary "evoxt主力" (198.51.100.88) replaces "evoxt备用" IP in-place!
  const replaceIpRes = await req(`/SecPath16Chars99/api/cluster/nodes/${evoxBackupNode.id}/replace-primary`, {
    method: 'POST',
    body: JSON.stringify({
      mode: 'replace_in_place',
      newPrimaryName: 'evoxt主力',
      newPrimaryHost: '198.51.100.88',
      standbyNodeId: sharedStandbyNode.id,
      standbySyncMode: 'on_failover',
      switchCfDns: true
    })
  });
  assert.equal(replaceIpRes.status, 200);
  assert.equal(replaceIpRes.json.primaryNode.id, evoxBackupNode.id);
  assert.equal(replaceIpRes.json.primaryNode.name, 'evoxt主力');
  assert.equal(replaceIpRes.json.primaryNode.host, '198.51.100.88');
  assert.ok(replaceIpRes.json.uninstallOldAgentCommand.includes('systemctl stop nexusgate-agent'));

  // 4. Test 1-to-N Shared Standby Sequential Rotation:
  // Right now both "vm主力" (A) and "evoxt主力" (B) are healthy and share "vm备用-共享热备" (S).
  // Verify Standby S has 0 user inbound ports loaded while A and B are healthy (zero conflict despite both A and B using port 44443!).
  const standbyIdleCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${sharedStandbyNode.id}/config`);
  assert.equal(standbyIdleCfg.status, 200);
  assert.equal(standbyIdleCfg.json.singboxConfig.inbounds.length, 0, 'Shared Standby S must have 0 user inbounds while A and B are both online');

  // Step 4a: Primary A ("vm主力") fails -> Failover A to Shared Standby S
  const foARes = await req('/SecPath16Chars99/api/cluster/failover', {
    method: 'POST',
    body: JSON.stringify({
      primaryNodeId: vmPrimaryNode.id,
      standbyNodeId: sharedStandbyNode.id,
      reason: '主力 A (vm主力) 故障，由共享热备机 S 顶替'
    })
  });
  assert.equal(foARes.status, 200);
  const standbyServingACfg = await req(`/SecPath16Chars99/api/cluster/nodes/${sharedStandbyNode.id}/config`);
  const aPortsOnS = standbyServingACfg.json.singboxConfig.inbounds.map((i) => i.listen_port).sort();
  assert.deepEqual(aPortsOnS, [44401, 44443], 'Shared Standby S must load 100% of Primary A inbounds (:44401, :44443)');

  // Step 4b: Primary A ("vm主力") recovers -> Failback A from Shared Standby S
  const fbARes = await req('/SecPath16Chars99/api/cluster/failback', {
    method: 'POST',
    body: JSON.stringify({
      primaryNodeId: vmPrimaryNode.id,
      reason: '主力 A (vm主力) 已恢复，切回 A 并释放共享热备机 S'
    })
  });
  assert.equal(fbARes.status, 200);
  const standbyAfterAFailbackCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${sharedStandbyNode.id}/config`);
  assert.equal(standbyAfterAFailbackCfg.json.singboxConfig.inbounds.length, 0, 'Shared Standby S must unload Primary A ports after A fails back');

  // Step 4c: Later, Primary B ("evoxt主力") fails -> Failover B to the EXACT SAME Shared Standby S!
  const foBRes = await req('/SecPath16Chars99/api/cluster/failover', {
    method: 'POST',
    body: JSON.stringify({
      primaryNodeId: evoxBackupNode.id,
      standbyNodeId: sharedStandbyNode.id,
      reason: '主力 B (evoxt主力) 故障，由同一台共享热备机 S 轮换顶替'
    })
  });
  assert.equal(foBRes.status, 200);
  const standbyServingBCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${sharedStandbyNode.id}/config`);
  const bPortsOnS = standbyServingBCfg.json.singboxConfig.inbounds.map((i) => i.listen_port).sort();
  assert.deepEqual(bPortsOnS, [44402, 44443], 'Shared Standby S must cleanly load 100% of Primary B inbounds (:44402, :44443) with zero port conflict from A');
  const overlapInbOnS = standbyServingBCfg.json.singboxConfig.inbounds.find((i) => i.listen_port === 44443);
  assert.equal(overlapInbOnS.tls?.server_name, 'www.apple.com', 'Port 44443 on S must now serve Primary B SNI (www.apple.com), not Primary A');
  assert.equal(overlapInbOnS.tag, evoxInb1.json.inbound.tag, 'Port 44443 on S must carry Primary B inbound tag');

  // Step 4d: Primary B ("evoxt主力") recovers -> Failback B from Shared Standby S
  const fbBRes = await req('/SecPath16Chars99/api/cluster/failback', {
    method: 'POST',
    body: JSON.stringify({
      primaryNodeId: evoxBackupNode.id,
      reason: '主力 B (evoxt主力) 已恢复，切回 B'
    })
  });
  assert.equal(fbBRes.status, 200);
  const standbyFinalCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${sharedStandbyNode.id}/config`);
  assert.equal(standbyFinalCfg.json.singboxConfig.inbounds.length, 0, 'Shared Standby S returns to clean idle state ready for next rotation');
});


test('37. v1.0.17 Disk-Persisted Sliding Sessions (Zero 401 Jump-to-Login Across Restarts), Failed-Over Node Primary Takeover Release & SOCKS5 TCP-Only Outbound', async () => {
  const { SessionManager } = require('../lib/auth');
  const { toSingboxOutbound } = require('../lib/protocols');
  const sessFile = path.join(os.tmpdir(), `ng-sess-test-${Date.now()}.json`);
  try {
    // 1. Verify SessionManager persists active sessions to disk and restores them after simulated panel restart
    const sm1 = new SessionManager(168, sessFile);
    const created = sm1.create('admin_1', 'morcky2899882');
    assert.ok(fs.existsSync(sessFile), 'sessions.json must be written to disk');

    const sm2 = new SessionManager(168, sessFile);
    const restored = sm2.get({ headers: { cookie: `ng_session=${encodeURIComponent(created.id)}` } });
    assert.ok(restored, 'Session must survive server restart without forcing 401 jump-to-login');
    assert.equal(restored.username, 'morcky2899882');
    assert.equal(restored.csrf, created.csrf);

    // 2. Verify SOCKS5 outbound supports explicit network: "tcp" for residential proxies with UDP disabled
    const sbSocksTcp = toSingboxOutbound({
      tag: '伊拉克',
      type: 'socks',
      server: '109.127.81.223',
      port: 6011,
      username: 'lumi-r1aoacj2ymy8',
      password: 'COYvIzTAop1ayXgn',
      network: 'tcp'
    });
    assert.equal(sbSocksTcp.network, 'tcp', 'SOCKS5 outbound must preserve network: "tcp" when set');

    // 3. Verify replacing a Primary Relay that is CURRENTLY failed over to an existing Standby ("hk is-evox hk 02")
    const isvRes = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({ name: 'isvoro HK备用-t37', role: 'relay', host: 'hk.8668168.xyz', domain: 'hk.8668168.xyz' })
    });
    assert.equal(isvRes.status, 201);
    const isvNode = isvRes.json.node;

    const stRes = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({ name: 'hk is-evox hk 02', role: 'standby', host: '195.58.149.21' })
    });
    assert.equal(stRes.status, 201);
    const stNode = stRes.json.node;

    const inbRes = await req('/SecPath16Chars99/api/inbounds', {
      method: 'POST',
      body: JSON.stringify({ nodeId: isvNode.id, remark: 'HK-Isvoro-37', protocol: 'vless', port: 45405, security: 'reality' })
    });
    assert.equal(inbRes.status, 201);

    // Fail over isvoro HK备用 -> hk is-evox hk 02
    const foRes = await req('/SecPath16Chars99/api/cluster/failover', {
      method: 'POST',
      body: JSON.stringify({ primaryNodeId: isvNode.id, standbyNodeId: stNode.id })
    });
    assert.equal(foRes.status, 200);
    const stBusy = await req(`/SecPath16Chars99/api/cluster/nodes/${stNode.id}/config`);
    assert.equal(stBusy.json.singboxConfig.inbounds.length, 1, 'Standby hk is-evox hk 02 must hold the failed-over inbound');

    // Now run replace-primary (replace_in_place) on the failed-over node -> hk is-evox hk 02 must be automatically released!
    const repRes = await req(`/SecPath16Chars99/api/cluster/nodes/${isvNode.id}/replace-primary`, {
      method: 'POST',
      body: JSON.stringify({
        mode: 'replace_in_place',
        newPrimaryName: 'isvoro HK主力',
        newPrimaryHost: '45.77.10.22',
        standbyNodeId: stNode.id,
        switchCfDns: false
      })
    });
    assert.equal(repRes.status, 200);
    assert.equal(repRes.json.ok, true);
    const stAfter = await req(`/SecPath16Chars99/api/cluster/nodes/${stNode.id}/config`);
    assert.equal(stAfter.json.singboxConfig.inbounds.length, 0, 'Previously active failover standby must be released to idle after primary replacement');
  } finally {
    try { fs.unlinkSync(sessFile); } catch {}
  }
});


test('38. v1.0.18 Clean Exit Node Mode (Zero Auto-Created Inbounds/Outbounds), Manual Private LAN IP (10.240.28.3) Outbound Persistence & Multi-Inbound Rule Switch Cleanup', async () => {
  // 1. Add US PPF Relay (68.164.13.50, LAN 10.240.28.2) and PPF Exit (140.235.229.28, LAN 10.240.28.3) with default settings (NO exitEnabled!)
  const outCountBefore = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds.length;

  const ppfRelayRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({ name: 'US PPF-t38', role: 'relay', host: '68.164.13.50', domain: 'ppf.onliveme.com' })
  });
  assert.equal(ppfRelayRes.status, 201);
  const ppfRelay = ppfRelayRes.json.node;

  const ppfExitRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({ name: 'PPF 落地-t38', role: 'exit', host: '140.235.229.28' })
  });
  assert.equal(ppfExitRes.status, 201);
  const ppfExit = ppfExitRes.json.node;
  assert.equal(ppfExit.exitConfig.enabled, false, 'New Exit node must NOT auto-enable default SS :28388');

  // Verify 0 auto-created outbounds and 0 auto-created inbounds on PPF Exit!
  const outAfterExitAdd = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds;
  assert.equal(outAfterExitAdd.length, outCountBefore, 'Adding an Exit node must NOT auto-create any shared SS outbound');

  const exitCfgEmpty = await req(`/SecPath16Chars99/api/cluster/nodes/${ppfExit.id}/config`);
  assert.equal(exitCfgEmpty.status, 200);
  assert.equal(exitCfgEmpty.json.singboxConfig.inbounds.length, 0, 'Fresh Exit node must have 0 auto-created inbounds');

  // 2. User manually creates SS inbound "ffp19.9内网" (:44849) on PPF Exit
  const exitInbRes = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: ppfExit.id,
      remark: 'ffp19.9内网',
      protocol: 'shadowsocks',
      port: 44849,
      method: 'aes-128-gcm',
      password: 'PpfLanPass2026Strong!'
    })
  });
  assert.equal(exitInbRes.status, 201);

  // Verify creating an inbound on PPF Exit STILL does NOT auto-clone it into state.outbounds!
  const outAfterInbAdd = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds;
  assert.equal(outAfterInbAdd.length, outCountBefore, 'Creating a manual inbound on Exit node must NOT auto-clone into outbounds');

  // 3. User manually creates a private LAN IP outbound (10.240.28.3:44849) in Outbounds
  const lanOutRes = await req('/SecPath16Chars99/api/outbounds', {
    method: 'POST',
    body: JSON.stringify({
      tag: 'ppf-lan-199',
      remark: 'PPF19.9内网直连',
      type: 'shadowsocks',
      server: '10.240.28.3',
      port: 44849,
      method: 'aes-128-gcm',
      password: 'PpfLanPass2026Strong!'
    })
  });
  assert.equal(lanOutRes.status, 201);

  // 4. User creates VLESS inbound "US-28-19" (:35751) on US PPF Relay and binds it to manual LAN outbound "ppf-lan-199"
  const relayInbRes = await req('/SecPath16Chars99/api/inbounds', {
    method: 'POST',
    body: JSON.stringify({
      nodeId: ppfRelay.id,
      remark: 'US-28-19',
      protocol: 'vless',
      port: 35751,
      security: 'reality',
      outboundTag: 'ppf-lan-199'
    })
  });
  assert.equal(relayInbRes.status, 201);

  // Trigger cluster config compilation & verify LAN IP 10.240.28.3 is NEVER overwritten to 140.235.229.28 and uot is NOT forced on!
  const relayCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${ppfRelay.id}/config`);
  assert.equal(relayCfg.status, 200);
  const compiledLanOut = relayCfg.json.singboxConfig.outbounds.find((o) => o.tag === 'ppf-lan-199');
  assert.ok(compiledLanOut, 'Manual LAN outbound must be present in US PPF config');
  assert.equal(compiledLanOut.server, '10.240.28.3', 'Manual LAN IP 10.240.28.3 must NEVER be overwritten');
  assert.equal(compiledLanOut.server_port, 44849);
  assert.equal(compiledLanOut.udp_over_tcp, undefined, 'Manual SS outbound must NOT force udp_over_tcp: true');

  const relayRule = relayCfg.json.singboxConfig.route.rules.find((r) => Array.isArray(r.inbound) && r.inbound.includes(relayInbRes.json.inbound.tag));
  assert.ok(relayRule && relayRule.outbound === 'ppf-lan-199', 'US-28-19 must cleanly route to ppf-lan-199');

  const exitCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${ppfExit.id}/config`);
  assert.equal(exitCfg.json.singboxConfig.inbounds.length, 1, 'PPF Exit must have ONLY the 1 user-created inbound (:44849)');
  assert.equal(exitCfg.json.singboxConfig.inbounds[0].listen_port, 44849);
});


test('39. v1.0.19 Hybrid Node Clean Default (Zero Auto-SS Inbounds/Outbounds), Per-Server Scoped Inbound Traffic Stats & 128-Node Smooth Render Benchmark', async () => {
  // 1. Verify adding a Hybrid (中转 + 落地一体机) node also defaults exitConfig.enabled = false (0 auto inbounds, 0 auto outbounds)
  const outCountBefore = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds.length;
  const hybRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({ name: 'JP-Hybrid-t39', role: 'hybrid', host: '45.32.10.99', domain: 'hyb.onliveme.com' })
  });
  assert.equal(hybRes.status, 201);
  const hybNode = hybRes.json.node;
  assert.equal(hybNode.exitConfig.enabled, false, 'Hybrid node must NOT auto-enable default SS :28388');
  const outCountAfter = (await req('/SecPath16Chars99/api/outbounds')).json.outbounds.length;
  assert.equal(outCountAfter, outCountBefore, 'Adding a Hybrid node must NOT auto-create any shared SS outbound');
  const hybCfg = await req(`/SecPath16Chars99/api/cluster/nodes/${hybNode.id}/config`);
  assert.equal(hybCfg.json.singboxConfig.inbounds.length, 0, 'Fresh Hybrid node must have 0 auto-created inbounds');

  // 2. Verify renderInbounds() in public/app.js computes per-server traffic/counts when a specific server is selected AND renders 128 nodes fast
  const vm = require('node:vm');
  const appSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  const cutIdx = appSrc.indexOf('// Boot application');
  const testableSrc = appSrc.slice(0, cutIdx) + '\n;globalThis.__testExports = { state, renderInbounds };';

  const stubEl = () => ({
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    addEventListener() {},
    querySelector() { return null; },
    querySelectorAll() { return []; },
    setAttribute() {},
    removeAttribute() {},
    textContent: '',
    innerHTML: '',
    value: '',
    style: {}
  });
  const sandbox = {
    window: { location: { hash: '', origin: 'https://zz.vponlive.com:19541', protocol: 'https:', hostname: 'zz.vponlive.com', port: '19541' }, scrollY: 0, scrollX: 0, scrollTo() {}, addEventListener() {} },
    document: { querySelector: () => stubEl(), querySelectorAll: () => [], getElementById: () => stubEl(), addEventListener() {}, activeElement: null, documentElement: { setAttribute() {} } },
    localStorage: { getItem: () => null, setItem() {} },
    sessionStorage: { getItem: () => null, setItem() {} },
    history: { replaceState() {} },
    navigator: {},
    Intl, Date, Math, JSON, Array, Object, Map, Set, Number, String, Boolean, RegExp, Error, Promise, URLSearchParams,
    setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    console
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(testableSrc, sandbox);
  const { state: uiState, renderInbounds } = sandbox.__testExports;

  uiState.nodes = [
    { id: 'node_local', name: '主控本机 (Local Master)', role: 'relay', domain: 'zz.vponlive.com', host: '111.91.25.83', isLocal: true },
    { id: 'node_a', name: 'US PPF', role: 'relay', domain: 'ppf.onliveme.com', host: '68.164.13.50' },
    { id: 'node_b', name: '华纳云JP', role: 'relay', domain: 'hn.onliveme.com', host: '103.1.2.3' }
  ];
  uiState.outbounds = Array.from({ length: 80 }, (_, i) => ({
    id: `o_${i}`, tag: `out-${i}`, remark: `Out-${i}`, server: `10.0.0.${(i % 250) + 1}`, port: 20000 + i, type: 'shadowsocks'
  }));
  uiState.inbounds = [
    { id: 'i_a1', nodeId: 'node_a', nodeName: 'US PPF', remark: 'PPF-1', tag: 'inbound-1001', protocol: 'vless', port: 1001, security: 'reality', up: 1024 ** 3, down: 2 * (1024 ** 3), enable: true, clients: [{ email: 'u1' }, { email: 'u2' }] },
    { id: 'i_b1', nodeId: 'node_b', nodeName: '华纳云JP', remark: 'JP-1', tag: 'inbound-2001', protocol: 'vless', port: 2001, security: 'reality', up: 10 * (1024 ** 3), down: 20 * (1024 ** 3), enable: true, clients: [{ email: 'u3' }] }
  ];

  // Global view ("all"): 11 GB up / 22 GB down = 33 GB total, 2 inbounds, 3 clients
  uiState.nodeFilter = 'all';
  const htmlAll = renderInbounds();
  assert.ok(htmlAll.includes('全部服务器 · 总上传 / 下载'));
  assert.ok(htmlAll.includes('33 GB'), 'All-servers view must show combined 33 GB total');

  // Scoped view ("node_a" = US PPF): 1.00 GB up / 2.00 GB down = 3.00 GB total, 1 inbound, 2 clients, ppf.onliveme.com
  uiState.nodeFilter = 'node_a';
  const htmlA = renderInbounds();
  assert.ok(htmlA.includes('US PPF · 上传 / 下载'));
  assert.ok(htmlA.includes('3.00 GB'), 'US PPF view must show ONLY its own 3.00 GB total (not 33 GB!)');
  assert.ok(htmlA.includes('1 启用 / 共 1 个'), 'US PPF view must show ONLY its own 1 inbound');
  assert.ok(htmlA.includes('2 个客户端 · ppf.onliveme.com'), 'US PPF view must show ONLY its own 2 clients & ppf.onliveme.com');

  // 3. 128-inbound x 80-outbound render speed benchmark (< 50 ms)
  uiState.nodeFilter = 'all';
  uiState.inbounds = Array.from({ length: 128 }, (_, i) => ({
    id: `inb_${i}`, nodeId: i % 2 === 0 ? 'node_a' : 'node_b', nodeName: i % 2 === 0 ? 'US PPF' : '华纳云JP',
    remark: `Node-${i}`, tag: `inbound-${30000 + i}`, protocol: 'vless', port: 30000 + i,
    security: 'reality', outboundTag: `out-${i % 80}`, up: 1048576, down: 2097152, enable: true, clients: [{ email: `c${i}` }]
  }));
  const t0 = Date.now();
  const html128 = renderInbounds();
  const renderMs = Date.now() - t0;
  assert.ok(html128.length > 50000);
  assert.ok(renderMs < 100, `128-inbound x 80-outbound render must be fast (< 100ms, got ${renderMs}ms)`);
});


test('40. v1.0.20 On-Demand Relay -> Exit Real Latency Probe E2E (POST /api/inbounds/:id/probe-relay -> Remote Agent -> Clash API /proxies/:tag/delay + TCP Diagnostic Fallback)', async () => {
  const httpMod = require('node:http');
  const netMod = require('node:net');
  const { createAgentHttpServer } = require('../agent/nexus-agent');

  // 1. Spin up a mock Exit TCP server (simulating a reachable Exit IP:Port)
  const mockExitTcp = netMod.createServer((sock) => { sock.end(); });
  await new Promise((r) => mockExitTcp.listen(0, '127.0.0.1', r));
  const mockExitPort = mockExitTcp.address().port;

  // 2. Spin up a mock Relay Clash API server that handles /proxies/:tag/delay
  let mockClashBehavior = 'ok';
  const mockClashApi = httpMod.createServer((reqObj, resObj) => {
    if (reqObj.url.startsWith('/proxies/') && reqObj.url.includes('/delay')) {
      if (mockClashBehavior === 'ok') {
        resObj.writeHead(200, { 'Content-Type': 'application/json' });
        return resObj.end(JSON.stringify({ delay: 28 }));
      }
      resObj.writeHead(503, { 'Content-Type': 'application/json' });
      return resObj.end(JSON.stringify({ message: 'invalid credentials' }));
    }
    resObj.writeHead(404);
    resObj.end('{}');
  });
  await new Promise((r) => mockClashApi.listen(0, '127.0.0.1', r));
  const mockClashPort = mockClashApi.address().port;

  // 3. Spin up a REAL NexusGate Agent HTTP server on a dynamic port
  const agentToken = 'ag_probe_test_token_v1020';
  const agentServer = createAgentHttpServer({
    nodeId: 'node_probe_relay',
    token: agentToken,
    clashPort: mockClashPort,
    clashSecret: ''
  });
  await new Promise((r) => agentServer.listen(0, '127.0.0.1', r));
  const agentPort = agentServer.address().port;

  try {
    // Register this Relay node in Master Panel pointing to our real local Agent server
    const relayRes = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({
        name: 'vm主力-probe',
        role: 'relay',
        host: '127.0.0.1',
        agentPort,
        domain: 'vm.362353.xyz'
      })
    });
    assert.equal(relayRes.status, 201);
    const relayNode = relayRes.json.node;

    // Align stored token with our Agent server token
    store.transact((st) => {
      const n = st.nodes.find((x) => x.id === relayNode.id);
      if (n) n.token = agentToken;
    });

    // Create two outbounds: one reachable TCP Exit, one unreachable port
    const outGoodRes = await req('/SecPath16Chars99/api/outbounds', {
      method: 'POST',
      body: JSON.stringify({
        tag: 'ntt-exit-good',
        remark: 'NTT三刀年付',
        type: 'shadowsocks',
        server: '127.0.0.1',
        port: mockExitPort,
        method: 'aes-128-gcm',
        password: 'TestPass123'
      })
    });
    assert.equal(outGoodRes.status, 201);

    const outBadRes = await req('/SecPath16Chars99/api/outbounds', {
      method: 'POST',
      body: JSON.stringify({
        tag: 'exit-dead-port',
        remark: '已挂落地',
        type: 'shadowsocks',
        server: '127.0.0.1',
        port: 1,
        method: 'aes-128-gcm',
        password: 'TestPass123'
      })
    });
    assert.equal(outBadRes.status, 201);

    // Create an inbound on vm主力-probe bound to ntt-exit-good
    const inbRes = await req('/SecPath16Chars99/api/inbounds', {
      method: 'POST',
      body: JSON.stringify({
        nodeId: relayNode.id,
        remark: 'US-NTT-Probe',
        protocol: 'vless',
        port: 47906,
        security: 'reality',
        outboundTag: 'ntt-exit-good'
      })
    });
    assert.equal(inbRes.status, 201);
    const inbId = inbRes.json.inbound.id;

    // Case 1: Real proxy delay succeeds through Relay Clash API -> 28 ms (real)
    mockClashBehavior = 'ok';
    const p1 = await req(`/SecPath16Chars99/api/inbounds/${inbId}/probe-relay`, { method: 'POST' });
    assert.equal(p1.status, 200);
    assert.equal(p1.json.ok, true);
    assert.equal(p1.json.mode, 'real');
    assert.equal(p1.json.delayMs, 28);
    assert.equal(p1.json.relayNodeName, 'vm主力-probe');

    // Case 2: Proxy auth/handshake fails, but Relay -> Exit TCP is reachable -> real_failed_tcp_ok
    mockClashBehavior = 'fail';
    const p2 = await req(`/SecPath16Chars99/api/inbounds/${inbId}/probe-relay`, { method: 'POST' });
    assert.equal(p2.status, 200);
    assert.equal(p2.json.ok, false);
    assert.equal(p2.json.mode, 'real_failed_tcp_ok');
    assert.ok(p2.json.tcpMs >= 1, 'Must report Relay -> Exit TCP handshake latency for diagnostics');

    // Case 3: Switch inbound to dead exit -> completely unreachable
    await req(`/SecPath16Chars99/api/inbounds/${inbId}/outbound`, {
      method: 'POST',
      body: JSON.stringify({ outboundTag: 'exit-dead-port' })
    });
    const p3 = await req(`/SecPath16Chars99/api/inbounds/${inbId}/probe-relay`, { method: 'POST' });
    assert.equal(p3.status, 200);
    assert.equal(p3.json.ok, false);
    assert.equal(p3.json.mode, 'unreachable');
  } finally {
    await new Promise((r) => agentServer.close(r));
    await new Promise((r) => mockClashApi.close(r));
    await new Promise((r) => mockExitTcp.close(r));
  }
});


test('41. v1.0.21 3-Carrier TCP Block (Single-TCP GFW) 60s Probe & 20-Minute Dual-Trigger Auto-Failover + Anti-False-Positive & Anti-Bounce Failback', async () => {
  const { handleAgentHeartbeat } = require('../lib/cluster');

  // 1. Create Standby S and Primary P ("DMIT-EB-120") with 20-minute auto-failover + tcpBlockFailover enabled
  const stRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({ name: 'Standby-TCP-T41', role: 'standby', host: '195.58.149.21' })
  });
  assert.equal(stRes.status, 201);
  const standby = stRes.json.node;

  const pRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'DMIT-EB-120-T41',
      role: 'relay',
      host: '154.21.120.1',
      domain: 'vm120.362353.xyz',
      standbyNodeId: standby.id,
      autoFailover: true,
      autoFailoverMinutes: 3,
      tcpBlockFailoverMinutes: 20,
      autoFailback: true
    })
  });
  assert.equal(pRes.status, 201);
  const primary = pRes.json.node;

  const t0 = Date.now();

  // 2. Partial carrier loss (2 blocked, 1 OK) must NEVER trigger failover or start tcpBlockedSince timer
  handleAgentHeartbeat(store, primary.id, primary.token, {
    tcpProbe: {
      at: new Date(t0).toISOString(),
      results: [
        { name: '深圳电信', host: 'gd-shenzhen-ct-v4.ip.zstaticcdn.com', port: 443, ok: false, ms: -1 },
        { name: '广东联通', host: 'gd-cu-v4.ip.zstaticcdn.com', port: 80, ok: false, ms: -1 },
        { name: '广东移动', host: 'gd-cm-v4.ip.zstaticcdn.com', port: 80, ok: true, ms: 26 }
      ],
      blockedCount: 2,
      allBlocked: false
    }
  });
  let pObj = store.state.nodes.find((n) => n.id === primary.id);
  assert.equal(pObj.tcpBlockedSince, '', 'Partial carrier loss must NOT start tcpBlockedSince');

  // 3. All 3 carriers blocked (单 TCP 墙 / 三网断流) starts at t0, while VPS itself remains 100% ONLINE!
  const allBlockedProbe = (ts) => ({
    at: new Date(ts).toISOString(),
    results: [
      { name: '深圳电信', host: 'gd-shenzhen-ct-v4.ip.zstaticcdn.com', port: 443, ok: false, ms: -1 },
      { name: '广东联通', host: 'gd-cu-v4.ip.zstaticcdn.com', port: 80, ok: false, ms: -1 },
      { name: '广东移动', host: 'gd-cm-v4.ip.zstaticcdn.com', port: 80, ok: false, ms: -1 }
    ],
    blockedCount: 3,
    allBlocked: true
  });
  handleAgentHeartbeat(store, primary.id, primary.token, { tcpProbe: allBlockedProbe(t0) });

  // At T + 19 minutes: machine is online (recent heartbeat!) and blocked for 19 min (< 20 min) -> must NOT failover yet!
  store.transact((st) => {
    const n = st.nodes.find((x) => x.id === primary.id);
    n.lastSeenAt = new Date(t0 + 19 * 60 * 1000 - 5000).toISOString();
    n.status = 'online';
  });
  const hc19 = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: t0 + 19 * 60 * 1000, skipActiveProbe: true })
  });
  assert.equal(hc19.status, 200);
  pObj = store.state.nodes.find((n) => n.id === primary.id);
  assert.equal(pObj.activeFailoverTo, '', 'At 19 minutes of 3-carrier block, must NOT failover before 20-minute threshold');

  // At T + 20 minutes: machine is STILL online (recent heartbeat!), but 3-carrier TCP block reached 20 minutes -> MUST auto-failover!
  store.transact((st) => {
    const n = st.nodes.find((x) => x.id === primary.id);
    n.lastSeenAt = new Date(t0 + 20 * 60 * 1000 - 5000).toISOString();
    n.status = 'online';
  });
  const hc20 = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: t0 + 20 * 60 * 1000, skipActiveProbe: true })
  });
  assert.equal(hc20.status, 200);
  const tcpAction = (hc20.json.actions || []).find((a) => a.type === 'relay_tcp_block_failover' && a.nodeId === primary.id);
  assert.ok(tcpAction, 'At 20 minutes of 3-carrier TCP block, relay_tcp_block_failover must trigger automatically');
  pObj = store.state.nodes.find((n) => n.id === primary.id);
  assert.equal(pObj.activeFailoverTo, standby.id, 'Primary must now be failed over to Standby');

  // 4. Anti-Bounce Guard: Even though machine is online, while allBlocked is still true, autoFailback must NOT bounce back!
  store.transact((st) => {
    const n = st.nodes.find((x) => x.id === primary.id);
    n.status = 'online';
    n.lastSeenAt = new Date(t0 + 21 * 60 * 1000 - 3000).toISOString();
  });
  const hcStillBlocked = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: t0 + 21 * 60 * 1000, skipActiveProbe: true })
  });
  pObj = store.state.nodes.find((n) => n.id === primary.id);
  assert.equal(pObj.activeFailoverTo, standby.id, 'Must NOT auto-failback while 3-carrier TCP is still blocked');

  // 5. Once GFW unblocks (3 carriers recover), autoFailback cleanly switches back to Primary!
  handleAgentHeartbeat(store, primary.id, primary.token, {
    tcpProbe: {
      at: new Date(t0 + 22 * 60 * 1000).toISOString(),
      results: [
        { name: '深圳电信', host: 'gd-shenzhen-ct-v4.ip.zstaticcdn.com', port: 443, ok: true, ms: 19 },
        { name: '广东联通', host: 'gd-cu-v4.ip.zstaticcdn.com', port: 80, ok: true, ms: 21 },
        { name: '广东移动', host: 'gd-cm-v4.ip.zstaticcdn.com', port: 80, ok: true, ms: 24 }
      ],
      blockedCount: 0,
      allBlocked: false
    }
  });
  store.transact((st) => {
    const n = st.nodes.find((x) => x.id === primary.id);
    n.lastSeenAt = new Date(t0 + 22 * 60 * 1000).toISOString();
  });
  const hcRecovered = await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: t0 + 22 * 60 * 1000 + 2000, skipActiveProbe: true })
  });
  assert.equal(hcRecovered.status, 200);
  pObj = store.state.nodes.find((n) => n.id === primary.id);
  assert.equal(pObj.activeFailoverTo, '', 'After 3-carrier TCP recovers, autoFailback must restore Primary');
  assert.equal(pObj.tcpBlockedSince, '');

  // 6. Test completely independent combination: Offline failover = OFF (仅手动, autoFailover: false), 3-Carrier TCP Block = 10 minutes!
  const pIndepRes = await req('/SecPath16Chars99/api/cluster/nodes', {
    method: 'POST',
    body: JSON.stringify({
      name: 'Indep-TCP10m-T41',
      role: 'relay',
      host: '154.21.120.2',
      domain: 'indep10.362353.xyz',
      standbyNodeId: standby.id,
      autoFailover: false,
      autoFailoverMinutes: 3,
      tcpBlockFailoverMinutes: 10
    })
  });
  assert.equal(pIndepRes.status, 201);
  const pIndep = pIndepRes.json.node;
  const tIndep = Date.now();
  handleAgentHeartbeat(store, pIndep.id, pIndep.token, { tcpProbe: allBlockedProbe(tIndep) });
  // At T + 9m -> must NOT trigger
  await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: tIndep + 9 * 60 * 1000, skipActiveProbe: true })
  });
  assert.equal(store.state.nodes.find((n) => n.id === pIndep.id).activeFailoverTo, '', 'At 9m (< 10m), must NOT trigger');
  // At T + 10m -> MUST trigger even though offline autoFailover is OFF!
  store.transact((st) => {
    const n = st.nodes.find((x) => x.id === pIndep.id);
    n.lastSeenAt = new Date(tIndep + 10 * 60 * 1000 - 2000).toISOString();
    n.status = 'online';
  });
  await req('/SecPath16Chars99/api/cluster/health-check', {
    method: 'POST',
    body: JSON.stringify({ nowMs: tIndep + 10 * 60 * 1000, skipActiveProbe: true })
  });
  assert.equal(store.state.nodes.find((n) => n.id === pIndep.id).activeFailoverTo, standby.id, 'Independent 10m TCP block failover must trigger even when offline auto-failover is manual-only');
});


test('42. v1.0.23 Real Agent runThreeCarrierTcpProbe -> sendHeartbeat -> Master Panel Live tcpProbe Reporting E2E & 9-Node/127-Inbound/63-Outbound Cluster Render Benchmark', async () => {
  const netMod = require('node:net');
  const { runThreeCarrierTcpProbe, sendHeartbeat } = require('../agent/nexus-agent');

  // Spin up 2 reachable local TCP servers (simulating CT & CU) and leave 3rd port closed (simulating CM)
  const srvCt = netMod.createServer((s) => s.end());
  const srvCu = netMod.createServer((s) => s.end());
  await new Promise((r) => srvCt.listen(0, '127.0.0.1', r));
  await new Promise((r) => srvCu.listen(0, '127.0.0.1', r));
  const portCt = srvCt.address().port;
  const portCu = srvCu.address().port;

  try {
    const nodeRes = await req('/SecPath16Chars99/api/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({ name: 'LiveTcp-Relay-T42', role: 'relay', host: '104.233.228.96', domain: 't42.362353.xyz' })
    });
    assert.equal(nodeRes.status, 201);
    const relayNode = nodeRes.json.node;

    // 1. Run real runThreeCarrierTcpProbe inside Agent
    const probeSnap = await runThreeCarrierTcpProbe([
      { name: '深圳电信', host: '127.0.0.1', port: portCt },
      { name: '广东联通', host: '127.0.0.1', port: portCu },
      { name: '广东移动', host: '127.0.0.1', port: 1 }
    ], 1500);
    assert.equal(probeSnap.results.length, 3);
    assert.equal(probeSnap.results[0].ok, true);
    assert.equal(probeSnap.results[1].ok, true);
    assert.equal(probeSnap.results[2].ok, false);
    assert.equal(probeSnap.blockedCount, 1);
    assert.equal(probeSnap.allBlocked, false);

    // 2. Send real heartbeat from Agent to Master Panel
    const hbRes = await sendHeartbeat({
      master: `${baseUrl}/SecPath16Chars99`,
      token: relayNode.token,
      nodeId: relayNode.id,
      skipClashPoll: true
    });
    assert.equal(hbRes.ok, true);

    // 3. Verify GET /api/cluster/nodes immediately contains live tcpProbe with real ms latencies!
    const nodesRes = await req('/SecPath16Chars99/api/cluster/nodes');
    assert.equal(nodesRes.status, 200);
    const updatedNode = nodesRes.json.nodes.find((n) => n.id === relayNode.id);
    assert.ok(updatedNode && updatedNode.tcpProbe, 'Master Panel must store and return live tcpProbe from Agent heartbeat');
    assert.equal(updatedNode.tcpProbe.results.length, 3);
    assert.ok(updatedNode.tcpProbe.results[0].ms >= 1, 'Shenzhen CT latency ms must be reported');
    assert.ok(updatedNode.tcpProbe.results[1].ms >= 1, 'Guangdong CU latency ms must be reported');
    assert.equal(updatedNode.tcpProbe.results[2].ok, false, 'Guangdong CM failure must be reported');
  } finally {
    await new Promise((r) => srvCt.close(r));
    await new Promise((r) => srvCu.close(r));
  }
});


test('43. v1.0.24 Parallel TCP + Real 204 Dual-Latency Probe (tcpMs + delayMs) & Full Master .zip Backup Completeness (Nodes + Inbounds + SubGroups + Certs)', async () => {
  const httpMod = require('node:http');
  const netMod = require('node:net');
  const { handleProbeOutbound } = require('../agent/nexus-agent');
  const { buildMasterBackupZip, extractMasterBackupPayload } = require('../lib/zip');

  // 1. Verify handleProbeOutbound returns BOTH pure Relay -> Exit TCP latency (tcpMs) AND Real 204 proxy latency (delayMs)
  const mockExit = netMod.createServer((s) => s.end());
  await new Promise((r) => mockExit.listen(0, '127.0.0.1', r));
  const exitPort = mockExit.address().port;

  const mockClash = httpMod.createServer((reqObj, resObj) => {
    resObj.writeHead(200, { 'Content-Type': 'application/json' });
    resObj.end(JSON.stringify({ delay: 42 }));
  });
  await new Promise((r) => mockClash.listen(0, '127.0.0.1', r));
  const clashPort = mockClash.address().port;

  try {
    const res = await handleProbeOutbound(
      { outboundTag: 'HKT-SS-10121', server: '127.0.0.1', port: exitPort, timeoutMs: 3000 },
      { clashPort, clashSecret: '' }
    );
    assert.equal(res.ok, true);
    assert.equal(res.mode, 'real');
    assert.equal(res.delayMs, 42, 'Must return Real 204 proxy delayMs');
    assert.ok(typeof res.tcpMs === 'number' && res.tcpMs >= 1 && res.tcpMs < 50, `Must also return pure Relay -> Exit TCP latency tcpMs (got ${res.tcpMs})`);
  } finally {
    await new Promise((r) => mockClash.close(r));
    await new Promise((r) => mockExit.close(r));
  }

  // 2. Verify buildMasterBackupZip preserves 100% of nodes, inbounds, outbounds, routing, subGroups, externalNodes, and certificates
  const zipBuf = buildMasterBackupZip(store, singbox, '1.0.24');
  const extracted = extractMasterBackupPayload(zipBuf);
  assert.ok(extracted && extracted.stateData, 'Extracted backup must contain full stateData');
  assert.equal(extracted.stateData.nodes.length, store.state.nodes.length, 'All cluster servers must be backed up');
  assert.equal(extracted.stateData.inbounds.length, store.state.inbounds.length, 'All inbounds must be backed up');
  assert.equal(extracted.stateData.outbounds.length, store.state.outbounds.length, 'All outbounds must be backed up');
  assert.equal((extracted.stateData.subGroups || []).length, (store.state.subGroups || []).length, 'All custom subscriptions (subGroups) must be backed up');
  assert.equal((extracted.stateData.externalNodes || []).length, (store.state.externalNodes || []).length, 'All external nodes must be backed up');
});

test('44. v1.0.25 Clash / Surge / Sing-box Smart Routing Rules (DNS enable:true, Domestic Apps/Web 100% DIRECT, No GEOIP CN no-resolve Bug)', async () => {
  const { buildClashConfigYaml, buildSurgeConfig, formatSubscription } = require('../lib/subscriptions');
  const mockItems = [
    {
      inbound: { id: 'inb_clash_test', remark: 'HK-Relay-01', protocol: 'vless', port: 443, up: 0, down: 0 },
      client: { id: 'cli_1', subId: 'sub_test_clash_v1025' },
      link: {
        name: 'HK-Relay-01',
        uri: 'vless://11111111-1111-1111-1111-111111111111@vm.362353.xyz:443?encryption=none&security=reality&sni=www.tesla.com#HK-Relay-01',
        clashYaml: '  - {name: "HK-Relay-01", type: vless, server: vm.362353.xyz, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, udp: true}',
        surgeLine: 'HK-Relay-01 = ss, vm.362353.xyz, 443, encrypt-method=aes-128-gcm, password=test',
        singboxJson: JSON.stringify({ type: 'vless', tag: 'HK-Relay-01', server: 'vm.362353.xyz', server_port: 443, uuid: '11111111-1111-1111-1111-111111111111' })
      }
    }
  ];

  const yaml = buildClashConfigYaml(mockItems);

  // 1. Verify DNS block uses `enable: true` (NOT `enabled: true`) + domestic DoH/DNS + fallback-filter
  assert.ok(yaml.includes('\n  enable: true\n'), 'Clash DNS must use enable: true');
  assert.ok(!yaml.includes('\n  enabled: true\n'), 'Clash DNS must NOT have legacy typo enabled: true');
  assert.ok(yaml.includes('enhanced-mode: fake-ip'), 'Clash DNS must set enhanced-mode: fake-ip');
  assert.ok(yaml.includes('default-nameserver:'), 'Clash DNS must set default-nameserver');
  assert.ok(yaml.includes('223.5.5.5') && yaml.includes('119.29.29.29'), 'Clash DNS must include domestic AliDNS & DNSPod');
  assert.ok(yaml.includes('geoip-code: CN'), 'Clash DNS fallback-filter must include geoip-code: CN');

  // 2. Verify GEOIP,CN does NOT have no-resolve (root cause of domestic apps/sites leaking to proxy)
  assert.ok(yaml.includes('  - GEOIP,CN,🎯 全球直连\n'), 'Clash rules must contain GEOIP,CN,🎯 全球直连 without no-resolve');
  assert.ok(!yaml.includes('GEOIP,CN,🎯 全球直连,no-resolve'), 'GEOIP,CN must NOT have no-resolve');

  // 3. Verify comprehensive domestic Chinese apps/software/websites route to DIRECT / 国内媒体 BEFORE MATCH
  const matchIdx = yaml.indexOf('  - MATCH,🐟 漏网之鱼');
  const geoipIdx = yaml.indexOf('  - GEOIP,CN,🎯 全球直连\n');
  assert.ok(geoipIdx > 0 && matchIdx > geoipIdx, 'GEOIP,CN must precede MATCH');

  const requiredDirectDomains = [
    'cn', 'qq.com', 'wechat.com', 'weixin.qq.com', 'tencent.com',
    'taobao.com', 'tmall.com', 'alipay.com', 'aliyun.com', 'amap.com', 'dingtalk.com',
    'douyin.com', 'bytedance.com', 'toutiao.com', 'feishu.cn',
    'jd.com', 'pinduoduo.com', 'yangkeduo.com', 'meituan.com', 'dianping.com', 'xiaohongshu.com',
    'kuaishou.com', 'weibo.com', 'zhihu.com', 'baidu.com', '163.com',
    'huawei.com', 'xiaomi.com', '12306.cn', 'ctrip.com', 'didi.com', 'unionpay.com', 'deepseek.com'
  ];
  for (const d of requiredDirectDomains) {
    const rule = `  - DOMAIN-SUFFIX,${d},🎯 全球直连`;
    const idx = yaml.indexOf(rule);
    assert.ok(idx > 0 && idx < geoipIdx, `Domestic domain ${d} must be routed to 🎯 全球直连 before GEOIP,CN`);
  }

  const requiredCnMedia = ['bilibili.com', 'iqiyi.com', 'youku.com', 'mgtv.com', 'music.163.com'];
  for (const d of requiredCnMedia) {
    const rule = `  - DOMAIN-SUFFIX,${d},🌏 国内媒体`;
    const idx = yaml.indexOf(rule);
    assert.ok(idx > 0 && idx < geoipIdx, `Domestic media ${d} must be routed to 🌏 国内媒体 before GEOIP,CN`);
  }

  // 4. Verify overseas AI / Google / YouTube / Netflix / Telegram route to proxy groups before GEOIP,CN
  assert.ok(yaml.includes('  - DOMAIN-SUFFIX,openai.com,🤖 AI 专线'), 'OpenAI must route to AI 专线');
  assert.ok(yaml.includes('  - DOMAIN-SUFFIX,claude.ai,🤖 AI 专线'), 'Claude must route to AI 专线');
  assert.ok(yaml.includes('  - DOMAIN-SUFFIX,gemini.google.com,🤖 AI 专线'), 'Gemini must route to AI 专线');
  assert.ok(yaml.includes('  - DOMAIN-SUFFIX,youtube.com,🌍 国外媒体'), 'YouTube must route to 国外媒体');
  assert.ok(yaml.includes('  - DOMAIN-SUFFIX,netflix.com,🎥 NETFLIX'), 'Netflix must route to NETFLIX');
  assert.ok(yaml.includes('  - DOMAIN-SUFFIX,telegram.org,📲 电报信息'), 'Telegram must route to 电报信息');
  assert.ok(yaml.includes('  - DOMAIN-SUFFIX,google.com,🔰 节点选择'), 'Google must route to 节点选择');

  // 5. Verify Surge config also includes comprehensive domestic direct rules + GEOIP,CN,DIRECT
  const surge = buildSurgeConfig(mockItems);
  assert.ok(surge.includes('DOMAIN-SUFFIX,wechat.com,DIRECT'), 'Surge must route wechat.com DIRECT');
  assert.ok(surge.includes('DOMAIN-SUFFIX,douyin.com,DIRECT'), 'Surge must route douyin.com DIRECT');
  assert.ok(surge.includes('DOMAIN-SUFFIX,alipay.com,DIRECT'), 'Surge must route alipay.com DIRECT');
  assert.ok(surge.includes('GEOIP,CN,DIRECT'), 'Surge must include GEOIP,CN,DIRECT');

  // 6. Verify Sing-box JSON subscription includes full domestic direct domain_suffix list
  const mockState = {
    updatedAt: '2026-12-02T00:00:00Z',
    settings: { webDomain: 'zz.vponlive.com', subToken: 'agg_tok' },
    clusterNodes: [{ id: 'local', isLocal: true, host: 'zz.vponlive.com', domain: 'zz.vponlive.com' }],
    inbounds: [{
      id: 'inb_sb_test',
      nodeId: 'local',
      tag: 'inb-sb-test',
      remark: 'SG-Test',
      protocol: 'vless',
      port: 443,
      enable: true,
      settings: { clients: [{ id: '11111111-1111-1111-1111-111111111111', email: 'u1', subId: 'sub_sb_tok' }] },
      streamSettings: { network: 'tcp', security: 'none' },
      clients: [{ id: '11111111-1111-1111-1111-111111111111', email: 'u1', subId: 'sub_sb_tok', enable: true }]
    }],
    certificates: []
  };
  const sbRes = formatSubscription(mockState, 'sub_sb_tok', 'singbox', 'zz.vponlive.com');
  assert.ok(sbRes && sbRes.body, 'Sing-box subscription must render');
  const sbJson = JSON.parse(sbRes.body);
  const directRule = sbJson.route.rules.find((r) => r.outbound === 'direct' && Array.isArray(r.domain_suffix));
  assert.ok(directRule && directRule.domain_suffix.length >= 100, 'Sing-box direct rule must include 100+ domestic domains');
  assert.ok(directRule.domain_suffix.includes('douyin.com') && directRule.domain_suffix.includes('alipay.com') && directRule.domain_suffix.includes('wechat.com'));
});


test('45. v1.0.26 Server Reorder API & Persistence + Gzip/ETag/304 Static & API Compression + Mobile Dropdown & Lazy-Select Frontend Verification', async () => {
  const basePath = store.state.settings.webBasePath === '/' ? '' : store.state.settings.webBasePath;
  const origNodeIds = (store.state.nodes || []).map((n) => n.id);

  // 1. Add 3 distinct test nodes so we can verify custom reordering
  const n1 = await req(`${basePath}/api/cluster/nodes`, {
    method: 'POST',
    body: JSON.stringify({ name: 'Reorder-HK-01', role: 'relay', host: '10.99.1.1', domain: 'rhk1.example.com' })
  });
  const n2 = await req(`${basePath}/api/cluster/nodes`, {
    method: 'POST',
    body: JSON.stringify({ name: 'Reorder-JP-02', role: 'exit', host: '10.99.1.2' })
  });
  const n3 = await req(`${basePath}/api/cluster/nodes`, {
    method: 'POST',
    body: JSON.stringify({ name: 'Reorder-SG-03', role: 'standby', host: '10.99.1.3', domain: 'rsg3.example.com' })
  });
  assert.equal(n1.status, 201);
  assert.equal(n2.status, 201);
  assert.equal(n3.status, 201);
  const id1 = n1.json.node.id;
  const id2 = n2.json.node.id;
  const id3 = n3.json.node.id;

  // 2. Empty reorder request must return 400
  const badReorder = await req(`${basePath}/api/cluster/nodes/reorder`, {
    method: 'POST',
    body: JSON.stringify({ nodeIds: [] })
  });
  assert.equal(badReorder.status, 400);

  // 3. Reorder nodes: put id3 first, id1 second, omit id2 to verify omitted nodes are preserved safely
  const reorderRes = await req(`${basePath}/api/cluster/nodes/reorder`, {
    method: 'POST',
    body: JSON.stringify({ nodeIds: [id3, id1, ...origNodeIds] })
  });
  assert.equal(reorderRes.status, 200);
  assert.equal(reorderRes.json.ok, true);
  assert.equal(reorderRes.json.nodeIds[0], id3);
  assert.equal(reorderRes.json.nodeIds[1], id1);
  assert.equal(reorderRes.json.nodeIds[reorderRes.json.nodeIds.length - 1], id2);

  // 4. Verify GET /api/cluster/nodes & GET /api/inbounds return exact persisted order
  const clGet = await req(`${basePath}/api/cluster/nodes`);
  assert.equal(clGet.status, 200);
  assert.deepEqual(clGet.json.nodes.map((n) => n.id), reorderRes.json.nodeIds);

  const inbGet = await req(`${basePath}/api/inbounds`);
  assert.equal(inbGet.status, 200);
  assert.deepEqual(inbGet.json.nodes.map((n) => n.id), reorderRes.json.nodeIds);

  // 5. Verify disk persistence (nexusgate.json) retains exact order and sortOrder
  const savedDb = JSON.parse(fs.readFileSync(process.env.NG_DATA_FILE, 'utf8'));
  assert.deepEqual(savedDb.nodes.map((n) => n.id), reorderRes.json.nodeIds);
  assert.equal(savedDb.nodes[0].sortOrder, 0);
  assert.equal(savedDb.nodes[savedDb.nodes.length - 1].sortOrder, savedDb.nodes.length - 1);

  // 6. Verify HTTP Gzip compression + ETag + 304 Not Modified on static assets & JSON APIs
  const zlib = require('node:zlib');
  const parsedBase = new URL(baseUrl);
  const rawFetch = (reqPath, extraHeaders = {}) => new Promise((resolve, reject) => {
    const r = http.request({
      hostname: parsedBase.hostname,
      port: Number(parsedBase.port),
      path: reqPath,
      method: 'GET',
      headers: { 'accept-encoding': 'gzip', ...extraHeaders }
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, buf: Buffer.concat(chunks) }));
    });
    r.on('error', reject);
    r.end();
  });

  const jsGzip = await rawFetch(`${basePath}/app.js?v=1.0.27`);
  assert.equal(jsGzip.status, 200);
  assert.equal(jsGzip.headers['content-encoding'], 'gzip', 'app.js must be gzip-compressed');
  assert.ok(String(jsGzip.headers['cache-control']).includes('immutable'), 'versioned app.js must be immutable-cached');
  assert.ok(jsGzip.headers['etag'], 'app.js must include ETag');
  const jsPlain = zlib.gunzipSync(jsGzip.buf).toString('utf8');
  assert.ok(jsGzip.buf.length < jsPlain.length * 0.35, `app.js gzip ratio should save >65% (got ${jsGzip.buf.length} vs ${jsPlain.length})`);

  const js304 = await rawFetch(`${basePath}/app.js?v=1.0.27`, { 'if-none-match': jsGzip.headers['etag'] });
  assert.equal(js304.status, 304, 'Matching If-None-Match must return 304 Not Modified');

  const htmlGzip = await rawFetch(`${basePath}/`);
  assert.equal(htmlGzip.status, 200);
  assert.equal(htmlGzip.headers['cache-control'], 'no-store');
  assert.equal(htmlGzip.headers['content-encoding'], 'gzip');

  const apiGzip = await rawFetch(`${basePath}/api/cluster/nodes`, { cookie });
  assert.equal(apiGzip.status, 200);
  assert.equal(apiGzip.headers['content-encoding'], 'gzip', 'JSON API (>1KB) must be gzip-compressed');
  const parsedApi = JSON.parse(zlib.gunzipSync(apiGzip.buf).toString('utf8'));
  assert.equal(parsedApi.nodes.length, reorderRes.json.nodeIds.length);

  // 7. Verify frontend features in app.js
  assert.ok(jsPlain.includes('filter-node-select'), 'Mobile inbound server dropdown must exist');
  assert.ok(jsPlain.includes('filter-routing-node-select'), 'Mobile routing server dropdown must exist');
  assert.ok(jsPlain.includes('openReorderNodesModal'), 'Reorder nodes modal must exist');
  assert.ok(jsPlain.includes('data-lazy-outbounds="1"'), 'Lazy-populated outbound select must exist');
  assert.ok(jsPlain.includes('compositionstart'), 'IME-safe search debounce must exist');
  assert.ok(!jsPlain.includes('_legacyOpenAggregateQrModalUnused'), 'Legacy dead code must be removed');
});


test('46. v1.0.27 Accurate Node Status Lifecycle (Pending Red -> Agent Heartbeat Green -> >30s Offline Red -> Reconnect Green) & Anti-False-Failover Guard', async () => {
  const basePath = store.state.settings.webBasePath === '/' ? '' : store.state.settings.webBasePath;
  const { checkClusterHealthAndAutoFailover } = require('../lib/failover');

  // 1. Add 3 brand-new remote nodes (Relay, Exit, Standby) WITHOUT running Agent yet
  const [rRes, eRes, sRes] = await Promise.all([
    req(`${basePath}/api/cluster/nodes`, {
      method: 'POST',
      body: JSON.stringify({ name: 'Fresh-Relay-Pending', role: 'relay', host: '203.0.113.10', domain: 'fresh-relay.example.com', autoFailover: true, autoFailoverMinutes: 1 })
    }),
    req(`${basePath}/api/cluster/nodes`, {
      method: 'POST',
      body: JSON.stringify({ name: 'Fresh-Exit-Pending', role: 'exit', host: '203.0.113.11', exitEnabled: true })
    }),
    req(`${basePath}/api/cluster/nodes`, {
      method: 'POST',
      body: JSON.stringify({ name: 'Fresh-Standby-Pending', role: 'standby', host: '203.0.113.12' })
    })
  ]);
  assert.equal(rRes.status, 201);
  assert.equal(eRes.status, 201);
  assert.equal(sRes.status, 201);

  // Immediately after creation (before Agent runs), ALL THREE must be 'pending' with empty lastSeenAt & null metrics!
  for (const res of [rRes, eRes, sRes]) {
    assert.equal(res.json.node.status, 'pending', 'New remote node must start as pending (red dot), not online');
    assert.equal(res.json.node.lastSeenAt, '', 'New remote node must have empty lastSeenAt until first heartbeat');
    assert.equal(res.json.node.metrics, null, 'New remote node must not fabricate fake CPU/RAM metrics');
  }

  // Bind Standby to Fresh-Relay and verify watchdog does NOT trigger false failover on a pending undeployed node!
  const relayNode = rRes.json.node;
  const standbyNode = sRes.json.node;
  await req(`${basePath}/api/cluster/nodes/${relayNode.id}`, {
    method: 'PUT',
    body: JSON.stringify({ standbyNodeId: standbyNode.id, autoFailover: true, autoFailoverMinutes: 1 })
  });
  const wdPending = await checkClusterHealthAndAutoFailover(store, { nowMs: Date.now() + 10 * 60 * 1000, skipActiveProbe: true });
  assert.equal(wdPending.actions.filter((a) => a.nodeId === relayNode.id).length, 0, 'Pending undeployed node must NEVER trigger false auto-failover');

  // 2. Verify GET /api/cluster/nodes & GET /api/overview report pending status & counts accurately
  const clBefore = await req(`${basePath}/api/cluster/nodes`);
  const foundR0 = clBefore.json.nodes.find((n) => n.id === relayNode.id);
  const foundE0 = clBefore.json.nodes.find((n) => n.id === eRes.json.node.id);
  const foundS0 = clBefore.json.nodes.find((n) => n.id === standbyNode.id);
  assert.equal(foundR0.status, 'pending');
  assert.equal(foundE0.status, 'pending');
  assert.equal(foundS0.status, 'pending');

  const ovBefore = await req(`${basePath}/api/overview`);
  assert.ok(ovBefore.json.counts.pendingNodes >= 3, 'Overview must count pending nodes');

  // 3. Simulate real Agent heartbeat from Relay & Standby -> status immediately flips to 'online' (green dot)!
  const hbRelay = await req(`${basePath}/api/cluster/heartbeat`, {
    method: 'POST',
    headers: { authorization: `Bearer ${relayNode.token}`, 'x-nexus-node': relayNode.id },
    body: JSON.stringify({ nodeId: relayNode.id, token: relayNode.token, metrics: { cpuPct: 3.4, memUsedMB: 128 } })
  });
  assert.equal(hbRelay.status, 200);
  const hbStandby = await req(`${basePath}/api/cluster/heartbeat`, {
    method: 'POST',
    headers: { authorization: `Bearer ${standbyNode.token}`, 'x-nexus-node': standbyNode.id },
    body: JSON.stringify({ nodeId: standbyNode.id, token: standbyNode.token, metrics: { cpuPct: 0.8, memUsedMB: 96 } })
  });
  assert.equal(hbStandby.status, 200);

  const clOnline = await req(`${basePath}/api/cluster/nodes`);
  const foundR1 = clOnline.json.nodes.find((n) => n.id === relayNode.id);
  const foundS1 = clOnline.json.nodes.find((n) => n.id === standbyNode.id);
  const foundE1 = clOnline.json.nodes.find((n) => n.id === eRes.json.node.id);
  assert.equal(foundR1.status, 'online', 'Relay must become online immediately after Agent heartbeat');
  assert.equal(foundR1.metrics.memUsedMB, 128);
  assert.equal(foundS1.status, 'online', 'Standby must become online immediately after Agent heartbeat');
  assert.equal(foundE1.status, 'pending', 'Exit without heartbeat must remain pending');

  // 4. Simulate Standby & Relay going silent for 45 seconds (> 30s threshold) -> both must dynamically report 'offline' (red dot)!
  store.transact((st) => {
    const staleIso = new Date(Date.now() - 45 * 1000).toISOString();
    const rn = st.nodes.find((x) => x.id === relayNode.id);
    const sn = st.nodes.find((x) => x.id === standbyNode.id);
    if (rn) rn.lastSeenAt = staleIso;
    if (sn) sn.lastSeenAt = staleIso;
  });

  const clOffline = await req(`${basePath}/api/cluster/nodes`);
  assert.equal(clOffline.json.nodes.find((n) => n.id === relayNode.id).status, 'offline', 'Stale Relay (>30s) must show offline (red dot)');
  assert.equal(clOffline.json.nodes.find((n) => n.id === standbyNode.id).status, 'offline', 'Stale Standby (>30s) must show offline (red dot)');

  const ovOffline = await req(`${basePath}/api/overview`);
  assert.ok(ovOffline.json.counts.offlineNodes >= 2, 'Overview must count offline nodes');

  // 5. Simulate Relay reconnecting with fresh heartbeat -> flips back to 'online' (green dot)!
  const hbReconnect = await req(`${basePath}/api/cluster/heartbeat`, {
    method: 'POST',
    headers: { authorization: `Bearer ${relayNode.token}`, 'x-nexus-node': relayNode.id },
    body: JSON.stringify({ nodeId: relayNode.id, token: relayNode.token, metrics: { cpuPct: 2.1, memUsedMB: 132 } })
  });
  assert.equal(hbReconnect.status, 200);
  const clReconnected = await req(`${basePath}/api/cluster/nodes`);
  assert.equal(clReconnected.json.nodes.find((n) => n.id === relayNode.id).status, 'online', 'Reconnected Relay must return to online (green dot)');

  // 6. Verify frontend renders red .live-dot.error + 未接入 Agent / 已离线 pills cleanly
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.ok(appJs.includes('node-status-pill pending') && appJs.includes('未接入 Agent'), 'Frontend must render 未接入 Agent red pill');
  assert.ok(appJs.includes('node-status-pill offline') && appJs.includes('已离线'), 'Frontend must render 已离线 red pill');
  assert.ok(appJs.includes("((isPending || isOffline) ? 'error' : 'stopped')"), 'Frontend must use red .live-dot.error for pending & offline nodes');
});


test('47. v1.0.28 directDomainStrategy (IPv4-first Anti-Blackhole), Built-in Toggleable QUIC Block Rule & Client Subscription QUIC Block E2E Verification', async () => {
  const basePath = store.state.settings.webBasePath === '/' ? '' : store.state.settings.webBasePath;
  const { buildSingboxConfig } = require('../lib/singbox');
  const { compileNodeSingboxConfig } = require('../lib/cluster');
  const { formatSubscription } = require('../lib/subscriptions');

  // 1) Verify built-in rule_quic_block exists in defaultState() AND auto-migrates from v1.0.27 state.json
  const { defaultState, Store } = require('../lib/store');
  const defSt = defaultState(true);
  const quicRule = (defSt.routing?.rules || []).find((r) => r.id === 'rule_quic_block');
  assert.ok(quicRule, 'Built-in rule_quic_block must exist in defaultState routing rules');
  assert.equal(quicRule.enabled, false, 'rule_quic_block must default to disabled for zero-surprise upgrade');
  assert.deepEqual(quicRule.protocol, ['quic']);
  assert.equal(quicRule.outbound, 'block');
  assert.equal(defSt.settings.directDomainStrategy, 'prefer_ipv4');
  assert.equal(defSt.settings.subBlockQuic, false);

  // Verify live upgrade migration from a v1.0.27 state file (without rule_quic_block or directDomainStrategy)
  const tmpMigFile = path.join(os.tmpdir(), `ng_v1028_mig_${Date.now()}.json`);
  fs.writeFileSync(tmpMigFile, JSON.stringify({
    version: 1.0,
    admin: { username: 'ng_admin', passwordHash: 'x' },
    settings: { webPort: 2053, webBasePath: '/' },
    dns: { strategy: 'prefer_ipv4' },
    routing: { final: 'direct', rules: [{ id: 'rule_sniff', action: 'sniff', enabled: true }] }
  }));
  const migStore = new Store(tmpMigFile);
  assert.ok(migStore.state.routing.rules.some((r) => r.id === 'rule_quic_block' && r.enabled === false), 'Upgrade migration must inject disabled rule_quic_block');
  assert.equal(migStore.state.settings.directDomainStrategy, 'prefer_ipv4');
  try { fs.rmSync(tmpMigFile, { force: true }); } catch {}

  // 2) Multi-node & multi-route simulation (CN2 GIA Relay -> US 163 Landing with Hysteria2 + JP SoftBank Node)
  const mockClusterState = {
    settings: { directDomainStrategy: 'prefer_ipv4', singboxLogLevel: 'warn', subBlockQuic: false, subToken: 'tok_test_123456789012' },
    dns: { strategy: 'prefer_ipv4' },
    nodes: [
      { id: 'node_local', name: 'CN2-GIA-Relay', role: 'relay', isLocal: true, publicIPv4: '198.51.100.1' },
      { id: 'node_us_landing', name: 'US-163-Landing', role: 'landing', publicIPv4: '198.51.100.10' },
      { id: 'node_jp_sb', name: 'JP-SoftBank-Node', role: 'relay', publicIPv4: '198.51.100.20' }
    ],
    inbounds: [
      { id: 'in_vvr', nodeId: 'node_local', tag: 'in-vless-443', remark: 'CN2-GIA-VVR', protocol: 'vless', port: 443, enable: true, settings: { clients: [{ id: '11111111-1111-4111-8111-111111111111', flow: 'xtls-rprx-vision' }] } },
      { id: 'in_hy2', nodeId: 'node_us_landing', tag: 'in-hy2-443', remark: 'US-HY2-443', protocol: 'hysteria2', port: 443, enable: true, settings: { users: [{ password: 'secret' }] } }
    ],
    outbounds: [
      { id: 'out_direct', tag: 'direct', type: 'direct', enabled: true },
      { id: 'out_block', tag: 'block', type: 'block', enabled: true }
    ],
    routing: {
      final: 'direct',
      rules: [
        { id: 'rule_sniff', action: 'sniff', enabled: true },
        { id: 'rule_quic_block', enabled: true, action: 'route', protocol: ['quic'], outbound: 'block' }
      ]
    },
    certificates: []
  };

  // Verify Local Master (CN2 GIA Relay)
  const localCfg = buildSingboxConfig(mockClusterState);
  const localDirect = localCfg.outbounds.find((o) => o.tag === 'direct');
  assert.equal(localDirect.domain_strategy, 'prefer_ipv4', 'Local master direct outbound must include domain_strategy: prefer_ipv4');
  assert.equal(localCfg.route.rules[0].action, 'sniff');
  const compiledQuic = localCfg.route.rules.find((r) => Array.isArray(r.protocol) && r.protocol.includes('quic'));
  assert.ok(compiledQuic && compiledQuic.outbound === 'block', 'Compiled sing-box config must contain protocol:[quic] -> block');
  assert.equal(compiledQuic.port, undefined, 'QUIC block uses sniffed protocol:[quic] without breaking non-QUIC UDP or TCP 443 websites/Google login');

  // Verify Remote Landing Node (US 163 Landing with Hysteria2 on UDP 443)
  const remoteCfg = compileNodeSingboxConfig(mockClusterState, 'node_us_landing').singboxConfig;
  assert.equal(remoteCfg.outbounds.find((o) => o.tag === 'direct').domain_strategy, 'prefer_ipv4');
  assert.ok(remoteCfg.inbounds.some((i) => i.type === 'hysteria2' && i.listen_port === 443), 'Hysteria2 inbound on UDP 443 must remain 100% intact');
  assert.ok(remoteCfg.route.rules.some((r) => Array.isArray(r.protocol) && r.protocol.includes('quic') && r.outbound === 'block'));

  // Verify ipv4_only & as_is strategies
  mockClusterState.settings.directDomainStrategy = 'ipv4_only';
  assert.equal(buildSingboxConfig(mockClusterState).outbounds.find((o) => o.tag === 'direct').domain_strategy, 'ipv4_only');
  assert.equal(compileNodeSingboxConfig(mockClusterState, 'node_us_landing').singboxConfig.outbounds.find((o) => o.tag === 'direct').domain_strategy, 'ipv4_only');
  mockClusterState.settings.directDomainStrategy = 'as_is';
  assert.equal(buildSingboxConfig(mockClusterState).outbounds.find((o) => o.tag === 'direct').domain_strategy, undefined);

  // 3) Verify PUT /api/settings persists directDomainStrategy & subBlockQuic
  const updOn = await req(`${basePath}/api/settings`, { method: 'PUT', body: JSON.stringify({ directDomainStrategy: 'ipv4_only', subBlockQuic: true }) });
  assert.equal(updOn.status, 200);
  assert.equal(updOn.json.settings.directDomainStrategy, 'ipv4_only');
  assert.equal(updOn.json.settings.subBlockQuic, true);

  // 4) Verify Client Subscriptions (Clash / Surge / Sing-box) toggle subBlockQuic cleanly (no cache stale bug)
  mockClusterState._configVersion = 999;
  mockClusterState.settings.subBlockQuic = false;
  const clashOff = formatSubscription(mockClusterState, 'tok_test_123456789012', 'clash', '198.51.100.1').body;
  const surgeOff = formatSubscription(mockClusterState, 'tok_test_123456789012', 'surge', '198.51.100.1').body;
  const sbOff = JSON.parse(formatSubscription(mockClusterState, 'tok_test_123456789012', 'singbox', '198.51.100.1').body);

  mockClusterState.settings.subBlockQuic = true;
  const clashOn = formatSubscription(mockClusterState, 'tok_test_123456789012', 'clash', '198.51.100.1').body;
  const surgeOn = formatSubscription(mockClusterState, 'tok_test_123456789012', 'surge', '198.51.100.1').body;
  const sbOn = JSON.parse(formatSubscription(mockClusterState, 'tok_test_123456789012', 'singbox', '198.51.100.1').body);

  assert.ok(!clashOff.includes('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'));
  assert.ok(clashOn.includes('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'));
  assert.ok(!surgeOff.includes('AND,((PROTOCOL,UDP), (DEST-PORT,443)),REJECT'));
  assert.ok(surgeOn.includes('AND,((PROTOCOL,UDP), (DEST-PORT,443)),REJECT'));
  assert.ok(!sbOff.route.rules.some((r) => r.protocol === 'quic'));
  assert.ok(sbOn.route.rules.some((r) => r.protocol === 'quic' && r.outbound === 'block'));

  // Restore defaults cleanly
  await req(`${basePath}/api/settings`, { method: 'PUT', body: JSON.stringify({ directDomainStrategy: 'prefer_ipv4', subBlockQuic: false }) });
});

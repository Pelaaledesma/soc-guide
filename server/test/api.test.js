'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const { loadConfig } = require('../config');
const { createServer } = require('../index');
const { classify, isPrivateIp } = require('../ioc');
const { buildPayload } = require('../notify');

const TOKEN = 'test-token-123';
const SECRETS = ['vt-secret-key', 'abuse-secret-key', 'otx-secret-key', 'hive-secret-key', TOKEN];
const MAL_HASH = 'a'.repeat(64);
const hits = { hook: [], hive: [] };

let upstream, up, apiServers = [];

function readBody(req) {
  return new Promise((r) => { let s = ''; req.on('data', (c) => (s += c)); req.on('end', () => r(s)); });
}
const jsonRes = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };

before(async () => {
  upstream = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    const p = u.pathname;
    // VirusTotal
    if (p.startsWith('/vt/')) {
      if (req.headers['x-apikey'] !== 'vt-secret-key') return jsonRes(res, 401, {});
      const stats = (m, s = 0) => ({ data: { attributes: { last_analysis_stats: { malicious: m, suspicious: s, harmless: 60, undetected: 10 }, reputation: -5, country: 'US' } } });
      if (p === '/vt/ip_addresses/1.2.3.4') return jsonRes(res, 200, stats(10));
      if (p === '/vt/ip_addresses/8.8.8.8') return jsonRes(res, 200, stats(0));
      if (p === '/vt/domains/evil.com') return jsonRes(res, 200, stats(1));
      if (p === `/vt/files/${MAL_HASH}`) return jsonRes(res, 404, {});
      return jsonRes(res, 404, {});
    }
    // AbuseIPDB
    if (p === '/abuse/check') {
      if (req.headers.key !== 'abuse-secret-key') return jsonRes(res, 401, {});
      const score = u.searchParams.get('ipAddress') === '1.2.3.4' ? 90 : 0;
      return jsonRes(res, 200, { data: { abuseConfidenceScore: score, totalReports: score ? 40 : 0, countryCode: 'RU', isp: 'X' } });
    }
    // OTX
    if (p.startsWith('/otx/indicators/')) {
      if (req.headers['x-otx-api-key'] !== 'otx-secret-key') return jsonRes(res, 403, {});
      const pulses = p.includes('1.2.3.4') ? 7 : p.includes('evil.com') ? 2 : 0;
      return jsonRes(res, 200, { pulse_info: { count: pulses } });
    }
    // Webhook y TheHive
    if (p === '/hook') { hits.hook.push(JSON.parse(await readBody(req))); return jsonRes(res, 200, {}); }
    if (p === '/hook500') { await readBody(req); return jsonRes(res, 500, {}); }
    if (p === '/thehive/api/v1/alert') {
      hits.hive.push({ auth: req.headers.authorization, body: JSON.parse(await readBody(req)) });
      return jsonRes(res, 201, { _id: '~4096' });
    }
    return jsonRes(res, 404, {});
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  up = `http://127.0.0.1:${upstream.address().port}`;
});

after(async () => {
  upstream.close();
  await Promise.all(apiServers.map((s) => new Promise((r) => s.close(r))));
});

async function start(env = {}) {
  const cfg = loadConfig({
    APP_TOKEN: TOKEN,
    VT_API_KEY: 'vt-secret-key', ABUSEIPDB_API_KEY: 'abuse-secret-key', OTX_API_KEY: 'otx-secret-key',
    VT_BASE_URL: `${up}/vt`, ABUSEIPDB_BASE_URL: `${up}/abuse`, OTX_BASE_URL: `${up}/otx`,
    WEBHOOK_URL: `${up}/hook`, THEHIVE_URL: `${up}/thehive`, THEHIVE_API_KEY: 'hive-secret-key',
    ALLOW_INSECURE_UPSTREAM: '1', ALLOWED_ORIGINS: 'https://app.example', LOG: '0',
    UPSTREAM_TIMEOUT_MS: '2000',
    ...env,
  });
  const server = createServer(cfg);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  apiServers.push(server);
  return `http://127.0.0.1:${server.address().port}`;
}

const call = (base, p, { method = 'GET', body, token = TOKEN, headers = {}, raw } = {}) =>
  fetch(base + p, {
    method,
    headers: { ...(body !== undefined || raw ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
    body: raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined,
  });

// ───────── clasificación de indicadores ─────────
test('classify: tipos, defang y errores', () => {
  assert.equal(classify('8.8.8.8').type, 'ip');
  assert.equal(classify('2001:db8::1').type, 'ip');
  assert.deepEqual(['md5', 'sha1', 'sha256'], [classify('a'.repeat(32)).algo, classify('b'.repeat(40)).algo, classify('c'.repeat(64)).algo]);
  assert.equal(classify('hxxps://evil[.]com/login').value, 'https://evil.com/login');
  assert.equal(classify('hxxps://evil[.]com/login').type, 'url');
  assert.equal(classify('Evil[.]COM').value, 'evil.com');
  assert.equal(classify('not an ioc').error !== undefined, true);
  assert.notEqual(classify('999.1.1.1').type, 'ip');
  assert.equal(classify('x'.repeat(3000)).error !== undefined, true);
});

test('isPrivateIp', () => {
  for (const ip of ['10.0.0.1', '192.168.1.5', '172.16.0.1', '172.31.255.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '::1', 'fd00::1', 'fe80::1']) assert.equal(isPrivateIp(ip), true, ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '2001:4860:4860::8888']) assert.equal(isPrivateIp(ip), false, ip);
});

// ───────── públicos ─────────
test('health es público y no filtra secretos', async () => {
  const base = await start();
  const res = await call(base, '/api/health', { token: null });
  assert.equal(res.status, 200);
  const text = await res.text();
  const j = JSON.parse(text);
  assert.equal(j.ok, true);
  assert.deepEqual(j.providers, { virustotal: true, abuseipdb: true, otx: true, webhook: true, thehive: true });
  for (const s of SECRETS) assert.equal(text.includes(s), false);
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
});

test('contenido: lista, sección, búsqueda, 404 y validación', async () => {
  const base = await start();
  const list = await (await call(base, '/api/content', { token: null })).json();
  assert.equal(list.count, list.sections.length);
  assert.ok(list.count >= 24);
  assert.ok(list.sections.every((s) => s.id && s.title));
  const sec = await (await call(base, '/api/content/triage', { token: null })).json();
  assert.equal(sec.id, 'triage');
  assert.ok(Array.isArray(sec.content));
  assert.equal((await call(base, '/api/content/no-existe', { token: null })).status, 404);
  const s = await (await call(base, '/api/search?q=kerberoasting', { token: null })).json();
  assert.ok(s.results.length > 0 && s.results[0].matches >= 1);
  assert.equal((await call(base, '/api/search?q=a', { token: null })).status, 400);
  assert.equal((await call(base, '/api/content/%E0%A4%A', { token: null })).status, 400);
});

// ───────── autenticación ─────────
test('endpoints protegidos: 401 sin token o con token malo', async () => {
  const base = await start();
  for (const p of ['/api/enrich', '/api/notify', '/api/tickets/thehive']) {
    assert.equal((await call(base, p, { method: 'POST', body: {}, token: null })).status, 401, p);
    assert.equal((await call(base, p, { method: 'POST', body: {}, token: 'malo' })).status, 401, p);
  }
});

test('sin APP_TOKEN los endpoints protegidos quedan deshabilitados (503)', async () => {
  const base = await start({ APP_TOKEN: '' });
  const r = await call(base, '/api/enrich', { method: 'POST', body: { indicators: ['8.8.8.8'] }, token: 'cualquiera' });
  assert.equal(r.status, 503);
});

// ───────── enriquecimiento ─────────
test('enrich: veredictos por fuente, agregación, privadas, defang e inválidos', async () => {
  const base = await start();
  const r = await call(base, '/api/enrich', { method: 'POST', body: { indicators: ['1.2.3.4', '8.8.8.8', '10.0.0.5', 'hxxp://evil[.]com/path', 'evil[.]com', 'basura!!', MAL_HASH] } });
  assert.equal(r.status, 200);
  const { results } = await r.json();
  const by = Object.fromEntries(results.map((x) => [x.indicator, x]));

  const bad = by['1.2.3.4'];
  assert.equal(bad.status, 'malicious');
  assert.deepEqual(bad.sources.map((s) => s.source), ['VirusTotal', 'AbuseIPDB', 'AlienVault OTX']);
  assert.equal(bad.sources[0].status, 'malicious');
  assert.equal(bad.sources[1].details.score, 90);
  assert.equal(bad.sources[2].details.pulses, 7);
  assert.match(bad.sources[0].link, /virustotal\.com\/gui\/ip-address\/1\.2\.3\.4/);

  assert.equal(by['8.8.8.8'].status, 'clean');
  assert.equal(by['10.0.0.5'].status, 'skipped');
  assert.equal(by['10.0.0.5'].sources.length, 0);
  assert.equal(by['basura!!'].status, 'invalid');

  assert.equal(by['http://evil.com/path'].type, 'url'); // hxxp + [.] se normalizan
  const dom = by['evil.com'];
  assert.equal(dom.status, 'suspicious');
  assert.deepEqual(dom.sources.map((s) => s.source), ['VirusTotal', 'AlienVault OTX']); // AbuseIPDB solo para IPs

  const file = by[MAL_HASH];
  assert.equal(file.sources[0].status, 'unknown'); // 404 en VT
  assert.equal(file.algo, 'sha256');
  for (const k of Object.keys(by)) assert.equal(JSON.stringify(by[k]).includes('secret'), false);
});

test('enrich: sin claves → not_configured; con API caída → error por fuente (sin romper)', async () => {
  const noKeys = await start({ VT_API_KEY: '', ABUSEIPDB_API_KEY: '', OTX_API_KEY: '' });
  const r1 = await (await call(noKeys, '/api/enrich', { method: 'POST', body: { indicators: ['1.2.3.4'] } })).json();
  assert.ok(r1.results[0].sources.every((s) => s.status === 'not_configured'));
  assert.equal(r1.results[0].status, 'unknown');

  const down = await start({ VT_BASE_URL: 'http://127.0.0.1:9/vt', ABUSEIPDB_BASE_URL: 'http://127.0.0.1:9/a', OTX_BASE_URL: 'http://127.0.0.1:9/o' });
  const r2 = await call(down, '/api/enrich', { method: 'POST', body: { indicators: ['1.2.3.4'] } });
  assert.equal(r2.status, 200);
  assert.ok((await r2.json()).results[0].sources.every((s) => s.status === 'error'));

  const badKey = await start({ VT_API_KEY: 'otra' });
  const r3 = await (await call(badKey, '/api/enrich', { method: 'POST', body: { indicators: ['1.2.3.4'] } })).json();
  assert.match(r3.results[0].sources[0].summary, /inválida/);
});

test('enrich: validaciones de entrada', async () => {
  const base = await start();
  const post = (b, extra) => call(base, '/api/enrich', { method: 'POST', body: b, ...extra });
  assert.equal((await post({})).status, 400);
  assert.equal((await post({ indicators: [] })).status, 400);
  assert.equal((await post({ indicators: Array(11).fill('8.8.8.8') })).status, 400);
  assert.equal((await call(base, '/api/enrich', { method: 'POST', raw: '{no es json' })).status, 400);
  assert.equal((await call(base, '/api/enrich', { method: 'POST', raw: JSON.stringify({ indicators: ['8.8.8.8'] }), headers: { 'content-type': 'text/plain' } })).status, 415);
  const big = await call(base, '/api/enrich', { method: 'POST', body: { indicators: ['8.8.8.8'], pad: 'x'.repeat(30 * 1024) } });
  assert.equal(big.status, 413);
});

// ───────── notificaciones y tickets ─────────
test('notify: formato Slack, Teams y genérico', async () => {
  for (const [format, check] of [
    ['slack', (p) => assert.match(p.text, /\[HIGH\] Alerta &lt;&amp;&gt; test/)],
    ['teams', (p) => assert.equal(p.attachments[0].contentType, 'application/vnd.microsoft.card.adaptive')],
    ['generic', (p) => assert.equal(p.severity, 'high')],
  ]) {
    hits.hook.length = 0;
    const base = await start({ WEBHOOK_FORMAT: format });
    const r = await call(base, '/api/notify', { method: 'POST', body: { title: 'Alerta <&> test', text: 'detalle', severity: 'HIGH', link: 'https://soc-guide.onrender.com/#triage' } });
    assert.equal(r.status, 200, format);
    assert.equal(hits.hook.length, 1);
    check(hits.hook[0]);
  }
  // Slack escapa <, > y &
  assert.match(buildPayload('slack', { title: 'a <b> & c', text: '', severity: 'low', link: null }).text, /a &lt;b&gt; &amp; c/);
});

test('notify: validaciones y errores', async () => {
  const base = await start();
  const post = (b) => call(base, '/api/notify', { method: 'POST', body: b });
  assert.equal((await post({})).status, 400);
  assert.equal((await post({ title: 'x', severity: 'enorme' })).status, 400);
  assert.equal((await post({ title: 'x', link: 'javascript:alert(1)' })).status, 400);
  assert.equal((await post({ title: 'x', link: 'no-es-url' })).status, 400);
  assert.equal((await call(await start({ WEBHOOK_URL: '' }), '/api/notify', { method: 'POST', body: { title: 'x' } })).status, 503);
  assert.equal((await call(await start({ WEBHOOK_URL: `${up}/hook500` }), '/api/notify', { method: 'POST', body: { title: 'x' } })).status, 502);
  // https obligatorio fuera de los tests
  assert.equal((await call(await start({ ALLOW_INSECURE_UPSTREAM: '0' }), '/api/notify', { method: 'POST', body: { title: 'x' } })).status, 502);
});

test('TheHive: alerta con observables normalizados', async () => {
  hits.hive.length = 0;
  const base = await start();
  const r = await call(base, '/api/tickets/thehive', {
    method: 'POST',
    body: { title: 'C2 detectado', description: 'beaconing', severity: 'critical', tags: ['c2', 'T1071'], observables: [{ value: '1.2.3.4', message: 'IP C2' }, { value: 'evil[.]com' }, { value: 'basura' }, { value: MAL_HASH }] },
  });
  assert.equal(r.status, 200);
  const out = await r.json();
  assert.equal(out.id, '~4096');
  const h = hits.hive[0];
  assert.equal(h.auth, 'Bearer hive-secret-key');
  assert.equal(h.body.severity, 4);
  assert.deepEqual(h.body.tags, ['soc-guide', 'c2', 'T1071']);
  assert.deepEqual(h.body.observables.map((o) => [o.dataType, o.data]), [['ip', '1.2.3.4'], ['domain', 'evil.com'], ['hash', MAL_HASH]]);
  assert.ok(h.body.sourceRef);

  assert.equal((await call(await start({ THEHIVE_URL: '' }), '/api/tickets/thehive', { method: 'POST', body: { title: 'x' } })).status, 503);
  assert.equal((await call(base, '/api/tickets/thehive', { method: 'POST', body: {} })).status, 400);
});

// ───────── CORS, límites, rutas ─────────
test('CORS: solo se reflejan los orígenes permitidos en rutas protegidas', async () => {
  const base = await start();
  const ok = await call(base, '/api/enrich', { method: 'OPTIONS', token: null, headers: { origin: 'https://app.example' } });
  assert.equal(ok.status, 204);
  assert.equal(ok.headers.get('access-control-allow-origin'), 'https://app.example');
  assert.match(ok.headers.get('access-control-allow-headers'), /authorization/);
  const bad = await call(base, '/api/enrich', { method: 'OPTIONS', token: null, headers: { origin: 'https://evil.example' } });
  assert.equal(bad.headers.get('access-control-allow-origin'), null);
  const post = await call(base, '/api/enrich', { method: 'POST', body: { indicators: ['8.8.8.8'] }, headers: { origin: 'https://evil.example' } });
  assert.equal(post.headers.get('access-control-allow-origin'), null);
  const local = await call(await start({ ALLOW_LOCALHOST: '1' }), '/api/enrich', { method: 'OPTIONS', token: null, headers: { origin: 'http://localhost:8080' } });
  assert.equal(local.headers.get('access-control-allow-origin'), 'http://localhost:8080');
});

test('límite de peticiones (429) y rutas desconocidas (404)', async () => {
  const base = await start({ RATE_ENRICH: '3' });
  const codes = [];
  for (let i = 0; i < 5; i++) codes.push((await call(base, '/api/enrich', { method: 'POST', body: { indicators: ['8.8.8.8'] } })).status);
  assert.deepEqual(codes, [200, 200, 200, 429, 429]);
  assert.equal((await call(base, '/api/nada', { token: null })).status, 404);
  assert.equal((await call(base, '/api/enrich', { token: null })).status, 404); // GET no existe
});

test('con TRUST_PROXY el límite usa la última IP de X-Forwarded-For (no la que manda el cliente)', async () => {
  const base = await start({ RATE_ENRICH: '2', TRUST_PROXY: '1' });
  const go = (xff) => call(base, '/api/enrich', { method: 'POST', body: { indicators: ['8.8.8.8'] }, headers: { 'x-forwarded-for': xff } }).then((r) => r.status);
  // El cliente intenta rotar la primera entrada; la última (puesta por el proxy) es siempre la misma.
  assert.deepEqual([await go('1.1.1.1, 9.9.9.9'), await go('2.2.2.2, 9.9.9.9'), await go('3.3.3.3, 9.9.9.9')], [200, 200, 429]);
  assert.equal(await go('3.3.3.3, 8.8.4.4'), 200); // otra IP real sí tiene cupo
});

test('ninguna respuesta filtra secretos', async () => {
  const base = await start();
  const bodies = [];
  for (const [p, o] of [
    ['/api/health', { token: null }],
    ['/api/enrich', { method: 'POST', body: { indicators: ['1.2.3.4'] } }],
    ['/api/notify', { method: 'POST', body: { title: 't' } }],
    ['/api/tickets/thehive', { method: 'POST', body: { title: 't' } }],
    ['/api/enrich', { method: 'POST', body: { indicators: [] } }],
    ['/api/enrich', { method: 'POST', body: {}, token: 'malo' }],
  ]) bodies.push(await (await call(base, p, o)).text());
  const all = bodies.join('\n');
  for (const s of SECRETS) assert.equal(all.includes(s), false, `filtró ${s}`);
});

'use strict';
const http = require('node:http');
const crypto = require('node:crypto');
const { loadConfig } = require('./config');
const { enrich } = require('./ioc');
const { validateNotify, sendWebhook, validateTicket, createTheHiveAlert } = require('./notify');
const { createContentStore } = require('./content');

const VERSION = '1.0.0';
const MAX_BODY = 20 * 1024;
const LOCALHOST_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function makeLimiter(max, windowMs = 60_000) {
  const hits = new Map();
  return function allow(key) {
    const now = Date.now();
    const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (arr.length >= max) { hits.set(key, arr); return false; }
    arr.push(now);
    hits.set(key, arr);
    if (hits.size > 5000) for (const [k, v] of hits) if (!v.length || now - v[v.length - 1] > windowMs) hits.delete(k);
    return true;
  };
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const type = String(req.headers['content-type'] || '');
    if (!type.includes('application/json')) return reject(new HttpError(415, 'Content-Type debe ser application/json'));
    let size = 0;
    let tooBig = false;
    const chunks = [];
    req.on('data', (c) => {
      if (tooBig) return;
      size += c.length;
      if (size > MAX_BODY) { tooBig = true; chunks.length = 0; reject(new HttpError(413, 'Cuerpo demasiado grande')); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooBig) return;
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new HttpError(400, 'JSON inválido')); }
    });
    req.on('error', () => reject(new HttpError(400, 'Error leyendo la petición')));
  });
}

/** Los validadores lanzan Error con mensajes pensados para el usuario: se devuelven como 400. */
function validateOr400(fn, body) {
  try { return fn(body); } catch (err) { throw new HttpError(400, err.message); }
}

function createServer(userCfg) {
  const cfg = userCfg || loadConfig();
  const store = createContentStore(cfg.contentFile);
  const limits = {
    enrich: makeLimiter(cfg.rate.enrich),
    action: makeLimiter(cfg.rate.action),
    content: makeLimiter(cfg.rate.content),
  };

  function clientIp(req) {
    if (cfg.trustProxy) {
      const parts = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (parts.length) return parts[parts.length - 1];
    }
    return req.socket.remoteAddress || 'unknown';
  }

  function originAllowed(origin) {
    return !!origin && (cfg.allowedOrigins.includes(origin) || (cfg.allowLocalhost && LOCALHOST_RE.test(origin)));
  }

  function send(res, status, body, extra = {}) {
    const json = JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(json),
      'x-content-type-options': 'nosniff',
      ...extra,
    });
    res.end(json);
  }

  function requireAuth(req) {
    if (!cfg.appToken) throw new HttpError(503, 'Este endpoint está deshabilitado: falta APP_TOKEN en el servidor');
    const m = /^Bearer (.+)$/.exec(String(req.headers.authorization || ''));
    if (!m || !safeEqual(m[1], cfg.appToken)) throw new HttpError(401, 'Token inválido o ausente');
  }

  const providers = () => ({
    virustotal: !!cfg.vtKey,
    abuseipdb: !!cfg.abuseKey,
    otx: !!cfg.otxKey,
    webhook: !!cfg.webhookUrl,
    thehive: !!(cfg.thehiveUrl && cfg.thehiveKey),
  });

  async function route(req, res, url, cors) {
    const { pathname } = url;
    const method = req.method;
    const ip = clientIp(req);
    const publicHdr = { 'access-control-allow-origin': '*' };
    const noStore = { 'cache-control': 'no-store', ...cors };

    // ── públicos (solo lectura) ──
    if (method === 'GET' && pathname === '/api/health') {
      return send(res, 200, { ok: true, version: VERSION, auth_configured: !!cfg.appToken, providers: providers() }, { ...publicHdr, 'cache-control': 'no-store' });
    }
    if (method === 'GET' && (pathname === '/api/content' || pathname.startsWith('/api/content/') || pathname === '/api/search')) {
      if (!limits.content(`c:${ip}`)) throw new HttpError(429, 'Demasiadas peticiones');
      const cacheHdr = { ...publicHdr, 'cache-control': 'public, max-age=300' };
      if (pathname === '/api/content') return send(res, 200, store.list(), cacheHdr);
      if (pathname === '/api/search') {
        const q = (url.searchParams.get('q') || '').trim();
        if (q.length < 2 || q.length > 100) throw new HttpError(400, 'Parámetro q: entre 2 y 100 caracteres');
        return send(res, 200, { q, results: store.search(q) }, cacheHdr);
      }
      let id;
      try { id = decodeURIComponent(pathname.slice('/api/content/'.length)); } catch { throw new HttpError(400, 'Id inválido'); }
      const section = store.get(id);
      if (!section) throw new HttpError(404, 'Sección no encontrada');
      return send(res, 200, section, cacheHdr);
    }

    // ── protegidos (token) ──
    if (method === 'POST' && pathname === '/api/enrich') {
      requireAuth(req);
      if (!limits.enrich(`e:${ip}`)) throw new HttpError(429, 'Demasiadas peticiones');
      const body = await readJson(req);
      const list = Array.isArray(body.indicators) ? body.indicators : [];
      if (!list.length) throw new HttpError(400, 'Enviá "indicators": una lista de IPs, dominios, URLs o hashes');
      if (list.length > cfg.maxIndicators) throw new HttpError(400, `Máximo ${cfg.maxIndicators} indicadores por consulta`);
      return send(res, 200, { results: await enrich(list, cfg) }, noStore);
    }
    if (method === 'POST' && pathname === '/api/notify') {
      requireAuth(req);
      if (!limits.action(`a:${ip}`)) throw new HttpError(429, 'Demasiadas peticiones');
      const msg = validateOr400(validateNotify, await readJson(req));
      try {
        return send(res, 200, await sendWebhook(msg, cfg), noStore);
      } catch (err) {
        if (err.code === 'not_configured') throw new HttpError(503, err.message);
        throw new HttpError(502, err.message.startsWith('El webhook') || err.message.includes('https') ? err.message : 'No se pudo enviar al webhook');
      }
    }
    if (method === 'POST' && pathname === '/api/tickets/thehive') {
      requireAuth(req);
      if (!limits.action(`a:${ip}`)) throw new HttpError(429, 'Demasiadas peticiones');
      const t = validateOr400(validateTicket, await readJson(req));
      try {
        return send(res, 200, await createTheHiveAlert(t, cfg), noStore);
      } catch (err) {
        if (err.code === 'not_configured') throw new HttpError(503, err.message);
        throw new HttpError(502, /^TheHive|https/.test(err.message) ? err.message : 'No se pudo crear la alerta en TheHive');
      }
    }

    throw new HttpError(404, 'Ruta no encontrada');
  }

  return http.createServer(async (req, res) => {
    const started = Date.now();
    const url = new URL(req.url, 'http://localhost');
    const origin = req.headers.origin;
    const cors = originAllowed(origin)
      ? {
          'access-control-allow-origin': origin,
          'access-control-allow-headers': 'authorization, content-type',
          'access-control-allow-methods': 'GET, POST, OPTIONS',
          'access-control-max-age': '600',
          vary: 'Origin',
        }
      : {};
    try {
      if (req.method === 'OPTIONS') {
        // El preflight de las rutas públicas lo contesta cualquier origen; el de las protegidas, solo los permitidos.
        const isPublic = url.pathname === '/api/health' || url.pathname.startsWith('/api/content') || url.pathname === '/api/search';
        res.writeHead(204, isPublic
          ? { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, OPTIONS', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600' }
          : cors);
        return res.end();
      }
      await route(req, res, url, cors);
    } catch (err) {
      if (err instanceof HttpError) {
        const close = err.status === 413 ? { connection: 'close' } : {};
        send(res, err.status, { error: err.message }, { 'cache-control': 'no-store', ...close, ...cors });
      } else {
        if (cfg.log) console.error(JSON.stringify({ level: 'error', path: url.pathname, message: String(err && err.message) }));
        send(res, 500, { error: 'Error interno' }, { 'cache-control': 'no-store', ...cors });
      }
    } finally {
      // Nunca se registran cuerpos, cabeceras ni la query string (puede traer términos de búsqueda).
      if (cfg.log) console.log(JSON.stringify({ t: new Date().toISOString(), method: req.method, path: url.pathname, status: res.statusCode, ms: Date.now() - started }));
    }
  });
}

if (require.main === module) {
  const cfg = loadConfig();
  createServer(cfg).listen(cfg.port, () => {
    console.log(JSON.stringify({ level: 'info', message: `N3KØP SOC Guide API escuchando en :${cfg.port}`, auth: !!cfg.appToken }));
    if (!cfg.appToken) console.warn('AVISO: APP_TOKEN no está definido; /api/enrich, /api/notify y /api/tickets quedan deshabilitados.');
  });
}

module.exports = { createServer };

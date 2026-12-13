'use strict';
const net = require('node:net');

const SEVERITY = { malicious: 4, suspicious: 3, clean: 2, unknown: 1 };

/** Convierte "hxxp://evil[.]com" en "http://evil.com" (así se comparten IOCs entre analistas). */
function refang(s) {
  return String(s)
    .trim()
    .replace(/^hxxp/i, 'http')
    .replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.')
    .replace(/\[:\]/g, ':');
}

function isPrivateIp(ip) {
  const v = net.isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  if (v === 6) {
    const l = ip.toLowerCase();
    return l === '::1' || l === '::' || /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
  }
  return false;
}

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

/** Clasifica un indicador: ip | domain | url | hash. Devuelve { error } si no se reconoce. */
function classify(raw) {
  if (typeof raw !== 'string') return { raw: String(raw), error: 'Indicador inválido' };
  const value0 = refang(raw);
  if (!value0) return { raw, error: 'Indicador vacío' };
  if (value0.length > 2048) return { raw: raw.slice(0, 60), error: 'Indicador demasiado largo' };

  if (net.isIP(value0)) {
    return { raw, value: value0, type: 'ip', private: isPrivateIp(value0) };
  }
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(value0)) {
    const algo = { 32: 'md5', 40: 'sha1', 64: 'sha256' }[value0.length];
    return { raw, value: value0.toLowerCase(), type: 'hash', algo };
  }
  if (/^https?:\/\//i.test(value0)) {
    try {
      const u = new URL(value0);
      if (!u.hostname) throw new Error('sin host');
      return { raw, value: value0, type: 'url' };
    } catch {
      return { raw, error: 'URL inválida' };
    }
  }
  if (DOMAIN_RE.test(value0)) {
    return { raw, value: value0.toLowerCase(), type: 'domain' };
  }
  return { raw: raw.slice(0, 120), error: 'No se reconoce como IP, dominio, URL ni hash (MD5/SHA-1/SHA-256)' };
}

// ───────────────────────── proveedores ─────────────────────────

const notConfigured = (source) => ({ source, status: 'not_configured', summary: 'Sin clave de API configurada en el servidor' });

async function getJson(url, headers, cfg) {
  const res = await (cfg.fetch || fetch)(url, {
    headers: { accept: 'application/json', ...headers },
    signal: AbortSignal.timeout(cfg.timeoutMs),
  });
  let json = null;
  try { json = await res.json(); } catch { /* respuesta sin JSON */ }
  return { status: res.status, json };
}

function httpError(source, status) {
  if (status === 401 || status === 403) return { source, status: 'error', summary: 'Clave de API inválida o sin permisos' };
  if (status === 429) return { source, status: 'error', summary: 'Límite de consultas de la API alcanzado' };
  return { source, status: 'error', summary: `La API respondió HTTP ${status}` };
}

async function safe(source, fn) {
  try {
    return await fn();
  } catch (err) {
    const timeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return { source, status: 'error', summary: timeout ? 'La API no respondió a tiempo' : 'No se pudo consultar la API' };
  }
}

function virustotal(ind, cfg) {
  const source = 'VirusTotal';
  if (!cfg.vtKey) return notConfigured(source);
  return safe(source, async () => {
    const enc = encodeURIComponent(ind.value);
    let path, gui;
    if (ind.type === 'ip') { path = `/ip_addresses/${enc}`; gui = `ip-address/${enc}`; }
    else if (ind.type === 'domain') { path = `/domains/${enc}`; gui = `domain/${enc}`; }
    else if (ind.type === 'hash') { path = `/files/${enc}`; gui = `file/${enc}`; }
    else {
      const id = Buffer.from(ind.value).toString('base64url');
      path = `/urls/${id}`; gui = `url/${id}`;
    }
    const link = `https://www.virustotal.com/gui/${gui}`;
    const { status, json } = await getJson(cfg.vtBase + path, { 'x-apikey': cfg.vtKey }, cfg);
    if (status === 404) return { source, status: 'unknown', summary: 'No figura en VirusTotal', link };
    if (status !== 200) return httpError(source, status);
    const a = (json && json.data && json.data.attributes) || {};
    const s = a.last_analysis_stats || {};
    const mal = s.malicious || 0, sus = s.suspicious || 0;
    const total = Object.values(s).reduce((x, y) => x + (Number(y) || 0), 0);
    let verdict = 'clean';
    if (mal >= 3) verdict = 'malicious';
    else if (mal >= 1 || sus >= 1) verdict = 'suspicious';
    else if (total === 0) verdict = 'unknown';
    return {
      source, status: verdict, link,
      summary: `${mal} malicioso, ${sus} sospechoso de ${total} motores`,
      details: { malicious: mal, suspicious: sus, total, reputation: a.reputation, country: a.country, owner: a.as_owner },
    };
  });
}

function abuseipdb(ind, cfg) {
  const source = 'AbuseIPDB';
  if (!cfg.abuseKey) return notConfigured(source);
  return safe(source, async () => {
    const url = `${cfg.abuseBase}/check?ipAddress=${encodeURIComponent(ind.value)}&maxAgeInDays=90`;
    const link = `https://www.abuseipdb.com/check/${encodeURIComponent(ind.value)}`;
    const { status, json } = await getJson(url, { Key: cfg.abuseKey }, cfg);
    if (status !== 200) return httpError(source, status);
    const d = (json && json.data) || {};
    const score = Number(d.abuseConfidenceScore) || 0;
    const reports = Number(d.totalReports) || 0;
    let verdict = 'clean';
    if (score >= 75) verdict = 'malicious';
    else if (score >= 25) verdict = 'suspicious';
    return {
      source, status: verdict, link,
      summary: `Confianza de abuso ${score}%, ${reports} reportes (90 días)`,
      details: { score, reports, country: d.countryCode, isp: d.isp, usage: d.usageType },
    };
  });
}

function otx(ind, cfg) {
  const source = 'AlienVault OTX';
  if (!cfg.otxKey) return notConfigured(source);
  return safe(source, async () => {
    const enc = encodeURIComponent(ind.value);
    let kind, gui;
    if (ind.type === 'ip') { kind = net.isIP(ind.value) === 6 ? 'IPv6' : 'IPv4'; gui = 'ip'; }
    else if (ind.type === 'domain') { kind = 'domain'; gui = 'domain'; }
    else if (ind.type === 'hash') { kind = 'file'; gui = 'file'; }
    else { kind = 'url'; gui = 'url'; }
    const link = `https://otx.alienvault.com/indicator/${gui}/${enc}`;
    const { status, json } = await getJson(`${cfg.otxBase}/indicators/${kind}/${enc}/general`, { 'X-OTX-API-KEY': cfg.otxKey }, cfg);
    if (status === 404) return { source, status: 'unknown', summary: 'No figura en OTX', link };
    if (status !== 200) return httpError(source, status);
    const pulses = Number(json && json.pulse_info && json.pulse_info.count) || 0;
    let verdict = 'clean';
    if (pulses >= 5) verdict = 'malicious';
    else if (pulses >= 1) verdict = 'suspicious';
    return { source, status: verdict, link, summary: `Aparece en ${pulses} pulsos de inteligencia`, details: { pulses } };
  });
}

function overall(sources) {
  let best = 'unknown';
  for (const s of sources) {
    if ((SEVERITY[s.status] || 0) > (SEVERITY[best] || 0)) best = s.status;
  }
  return best;
}

async function enrichOne(ind, cfg) {
  if (ind.error) return { indicator: ind.raw, type: null, status: 'invalid', error: ind.error, sources: [] };
  const base = { indicator: ind.value, type: ind.type };
  if (ind.algo) base.algo = ind.algo;
  if (ind.private) {
    return { ...base, status: 'skipped', note: 'IP privada o reservada: no se consulta a servicios externos', sources: [] };
  }
  const jobs = [virustotal(ind, cfg), otx(ind, cfg)];
  if (ind.type === 'ip') jobs.splice(1, 0, abuseipdb(ind, cfg));
  const sources = await Promise.all(jobs);
  return { ...base, status: overall(sources), sources };
}

/** Enriquece una lista (máx. cfg.maxIndicators, sin duplicados). */
async function enrich(rawList, cfg) {
  const seen = new Set();
  const inds = [];
  for (const raw of rawList) {
    const ind = classify(raw);
    const key = ind.value || ind.raw;
    if (seen.has(key)) continue;
    seen.add(key);
    inds.push(ind);
  }
  return Promise.all(inds.map((i) => enrichOne(i, cfg)));
}

module.exports = { classify, refang, isPrivateIp, enrich, overall };

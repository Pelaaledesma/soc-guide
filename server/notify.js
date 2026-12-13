'use strict';
const crypto = require('node:crypto');
const { classify } = require('./ioc');

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const EMOJI = { info: 'ℹ️', low: '🟢', medium: '🟡', high: '🟠', critical: '🔴' };
const THEHIVE_SEV = { info: 1, low: 1, medium: 2, high: 3, critical: 4 };
const THEHIVE_TYPE = { ip: 'ip', domain: 'domain', url: 'url', hash: 'hash' };

function assertUpstream(url, cfg, what) {
  let u;
  try { u = new URL(url); } catch { throw new Error(`${what}: URL inválida`); }
  if (u.protocol !== 'https:' && !(cfg.allowInsecureUpstream && u.protocol === 'http:')) {
    throw new Error(`${what} debe usar https`);
  }
  return u;
}

const clip = (s, n) => String(s == null ? '' : s).slice(0, n);
const slackEscape = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function buildPayload(format, msg) {
  const sev = msg.severity;
  const head = `${EMOJI[sev]} [${sev.toUpperCase()}] ${msg.title}`;
  if (format === 'teams') {
    // Teams (Workflows): Adaptive Card dentro de un mensaje.
    const body = [
      { type: 'TextBlock', size: 'Medium', weight: 'Bolder', wrap: true, text: head },
      { type: 'TextBlock', wrap: true, text: msg.text || '' },
    ];
    if (msg.link) body.push({ type: 'TextBlock', wrap: true, text: `[Abrir en N3KØP SOC Guide](${msg.link})` });
    return {
      type: 'message',
      attachments: [{
        contentType: 'application/vnd.microsoft.card.adaptive',
        content: { type: 'AdaptiveCard', version: '1.4', body },
      }],
    };
  }
  if (format === 'generic') {
    return { title: msg.title, severity: sev, text: msg.text || '', link: msg.link || null, source: 'n3kop-soc-guide' };
  }
  // Slack (incoming webhook)
  const lines = [`*${slackEscape(head)}*`];
  if (msg.text) lines.push(slackEscape(msg.text));
  if (msg.link) lines.push(`<${msg.link}|Abrir en N3KØP SOC Guide>`);
  return { text: lines.join('\n') };
}

/** Valida el cuerpo de /api/notify. Lanza Error con mensaje apto para el usuario. */
function validateNotify(body) {
  const b = body || {};
  const title = clip(b.title, 200).trim();
  if (!title) throw new Error('Falta "title"');
  const severity = b.severity == null ? 'info' : String(b.severity).toLowerCase();
  if (!SEVERITIES.includes(severity)) throw new Error(`"severity" debe ser una de: ${SEVERITIES.join(', ')}`);
  let link = null;
  if (b.link != null && b.link !== '') {
    try {
      const u = new URL(String(b.link));
      if (!/^https?:$/.test(u.protocol)) throw new Error();
      link = u.toString();
    } catch { throw new Error('"link" debe ser una URL http(s)'); }
  }
  return { title, text: clip(b.text, 3000), severity, link };
}

async function sendWebhook(msg, cfg) {
  if (!cfg.webhookUrl) {
    const e = new Error('No hay WEBHOOK_URL configurado en el servidor');
    e.code = 'not_configured';
    throw e;
  }
  const u = assertUpstream(cfg.webhookUrl, cfg, 'WEBHOOK_URL');
  const res = await (cfg.fetch || fetch)(u, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(buildPayload(cfg.webhookFormat, msg)),
    signal: AbortSignal.timeout(cfg.timeoutMs),
  });
  if (!res.ok) throw new Error(`El webhook respondió HTTP ${res.status}`);
  return { ok: true, format: cfg.webhookFormat };
}

/** Valida el cuerpo de /api/tickets/thehive. */
function validateTicket(body) {
  const b = body || {};
  const title = clip(b.title, 200).trim();
  if (!title) throw new Error('Falta "title"');
  const severity = b.severity == null ? 'medium' : String(b.severity).toLowerCase();
  if (!SEVERITIES.includes(severity)) throw new Error(`"severity" debe ser una de: ${SEVERITIES.join(', ')}`);
  const tags = (Array.isArray(b.tags) ? b.tags : []).slice(0, 20).map((t) => clip(t, 60).trim()).filter(Boolean);
  const observables = [];
  for (const o of (Array.isArray(b.observables) ? b.observables : []).slice(0, 25)) {
    const c = classify(String((o && o.value) || ''));
    if (c.error || !THEHIVE_TYPE[c.type]) continue; // se ignoran los que no se reconocen
    observables.push({ dataType: THEHIVE_TYPE[c.type], data: c.value, message: clip(o.message, 300) || undefined });
  }
  return { title, description: clip(b.description, 8000) || title, severity, tags, observables };
}

async function createTheHiveAlert(t, cfg) {
  if (!cfg.thehiveUrl || !cfg.thehiveKey) {
    const e = new Error('TheHive no está configurado en el servidor');
    e.code = 'not_configured';
    throw e;
  }
  assertUpstream(cfg.thehiveUrl, cfg, 'THEHIVE_URL');
  const payload = {
    type: 'n3kop-soc-guide',
    source: 'N3KØP SOC Guide',
    sourceRef: crypto.randomUUID(),
    title: t.title,
    description: t.description,
    severity: THEHIVE_SEV[t.severity],
    tags: ['soc-guide', ...t.tags],
    observables: t.observables,
  };
  const res = await (cfg.fetch || fetch)(`${cfg.thehiveUrl}/api/v1/alert`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${cfg.thehiveKey}` },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(cfg.timeoutMs),
  });
  if (res.status === 401 || res.status === 403) throw new Error('TheHive rechazó la clave de API');
  if (!res.ok) throw new Error(`TheHive respondió HTTP ${res.status}`);
  let json = {};
  try { json = await res.json(); } catch { /* sin cuerpo */ }
  return { ok: true, id: json._id || json.id || null, sourceRef: payload.sourceRef };
}

module.exports = { validateNotify, sendWebhook, validateTicket, createTheHiveAlert, buildPayload, SEVERITIES };

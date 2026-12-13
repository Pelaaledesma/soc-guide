'use strict';
const path = require('node:path');

const list = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);
const int = (v, d) => (Number.isFinite(+v) && +v > 0 ? Math.floor(+v) : d);

/**
 * Todo se configura por variables de entorno. Los secretos (claves de API, token,
 * webhook) nunca salen del servidor: no se loguean ni se devuelven en ninguna respuesta.
 */
function loadConfig(env = process.env) {
  return {
    port: int(env.PORT, 8787),

    // Token que el frontend manda como "Authorization: Bearer ...".
    // Sin token configurado, los endpoints que consumen cuota o actúan hacia afuera quedan deshabilitados.
    appToken: env.APP_TOKEN || '',

    // CORS para los endpoints protegidos. El contenido público (GET) responde con "*".
    allowedOrigins: list(env.ALLOWED_ORIGINS || 'https://soc-guide.onrender.com'),
    allowLocalhost: env.ALLOW_LOCALHOST === '1',

    // Detrás de Render hay 1 proxy: la IP real del cliente es la ÚLTIMA entrada de X-Forwarded-For.
    trustProxy: env.TRUST_PROXY === '1',

    vtKey: env.VT_API_KEY || '',
    abuseKey: env.ABUSEIPDB_API_KEY || '',
    otxKey: env.OTX_API_KEY || '',
    vtBase: env.VT_BASE_URL || 'https://www.virustotal.com/api/v3',
    abuseBase: env.ABUSEIPDB_BASE_URL || 'https://api.abuseipdb.com/api/v2',
    otxBase: env.OTX_BASE_URL || 'https://otx.alienvault.com/api/v1',

    webhookUrl: env.WEBHOOK_URL || '',
    webhookFormat: ['slack', 'teams', 'generic'].includes(env.WEBHOOK_FORMAT) ? env.WEBHOOK_FORMAT : 'slack',

    thehiveUrl: (env.THEHIVE_URL || '').replace(/\/+$/, ''),
    thehiveKey: env.THEHIVE_API_KEY || '',

    // Solo para tests con servidores simulados en http://localhost.
    allowInsecureUpstream: env.ALLOW_INSECURE_UPSTREAM === '1',

    contentFile: env.CONTENT_FILE || path.join(__dirname, '..', 'data', 'sections.json'),
    timeoutMs: int(env.UPSTREAM_TIMEOUT_MS, 8000),
    maxIndicators: 10,

    // Peticiones por minuto y por IP.
    rate: {
      enrich: int(env.RATE_ENRICH, 20),
      action: int(env.RATE_ACTION, 15),
      content: int(env.RATE_CONTENT, 120),
    },

    log: env.LOG === '0' ? false : true,
  };
}

module.exports = { loadConfig };

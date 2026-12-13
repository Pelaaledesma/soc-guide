# API de N3KØP SOC Guide

Servicio liviano en **Node 18+ sin dependencias** (`server/`). Es **opcional**: la guía funciona igual sin él. Lo necesitan solo el enriquecimiento de IOCs, las notificaciones, TheHive y la API del contenido.

```
Navegador (sitio estático)  ──►  API (Render)  ──►  VirusTotal · AbuseIPDB · OTX
                                      │
                                      ├──►  Webhook (Slack / Teams / genérico)
                                      └──►  TheHive 5
```

Las claves de las APIs externas viven **solo en el servidor**. El navegador guarda únicamente la URL de la API y el token, en `localStorage`.

## Endpoints

| Método | Ruta | Auth | Qué hace |
|---|---|---|---|
| GET | `/api/health` | no | Estado y qué proveedores están configurados (sin revelar claves) |
| GET | `/api/content` | no | Lista de secciones (id, título, ícono, descripción) y grupos del índice |
| GET | `/api/content/:id` | no | Una sección completa en JSON |
| GET | `/api/search?q=` | no | Búsqueda de texto en todas las secciones (2 a 100 caracteres) |
| POST | `/api/enrich` | token | Enriquece hasta 10 indicadores |
| POST | `/api/notify` | token | Envía un mensaje al webhook configurado |
| POST | `/api/tickets/thehive` | token | Crea una alerta en TheHive 5 |

Los endpoints con token usan `Authorization: Bearer <APP_TOKEN>`. Si el servidor no tiene `APP_TOKEN`, quedan **deshabilitados** (503): nunca quedan abiertos por omisión.

### Enriquecer IOCs

```bash
curl -X POST https://TU-API.onrender.com/api/enrich \
  -H "Authorization: Bearer $APP_TOKEN" -H "Content-Type: application/json" \
  -d '{"indicators": ["1.2.3.4", "hxxps://evil[.]example/login", "44d88612fea8a8f36de82e1278abb02f"]}'
```

- Acepta **IP** (v4 y v6), **dominio**, **URL** y **hash** (MD5, SHA-1, SHA-256). Entiende el formato *defanged* (`hxxp://`, `[.]`).
- Las **IPs privadas o reservadas no se consultan** a terceros (estado `skipped`).
- Cada resultado trae un `status` agregado (el peor entre las fuentes) y el detalle por fuente:

| `status` | Significado |
|---|---|
| `malicious` | VirusTotal ≥ 3 motores, AbuseIPDB ≥ 75 % u OTX ≥ 5 pulsos |
| `suspicious` | VirusTotal 1 o 2 motores, AbuseIPDB ≥ 25 % u OTX 1 a 4 pulsos |
| `clean` | Sin detecciones |
| `unknown` | No figura en ninguna fuente consultada |
| `skipped` / `invalid` | IP privada / no se reconoce el indicador |

Si una fuente falla o no tiene clave, ese proveedor devuelve `error` o `not_configured` y **el resto sigue funcionando**.

> **Límites de las claves gratuitas.** VirusTotal permite 4 consultas por minuto y 500 por día; cada indicador cuenta como una consulta. Con 10 indicadores de una vez, VirusTotal responderá "límite alcanzado" para los últimos y los otros proveedores seguirán. AbuseIPDB (1000 por día) y OTX no suelen ser un problema.

### Notificar

```bash
curl -X POST https://TU-API.onrender.com/api/notify \
  -H "Authorization: Bearer $APP_TOKEN" -H "Content-Type: application/json" \
  -d '{"title": "C2 detectado en WIN-DC01", "text": "Beaconing a 1[.]2[.]3[.]4", "severity": "high", "link": "https://soc-guide.onrender.com/#playbooks"}'
```

`severity`: `info`, `low`, `medium`, `high` o `critical`. El formato lo define `WEBHOOK_FORMAT`: `slack` (por defecto), `teams` (tarjeta adaptable para Workflows) o `generic` (JSON simple).

### TheHive

```bash
curl -X POST https://TU-API.onrender.com/api/tickets/thehive \
  -H "Authorization: Bearer $APP_TOKEN" -H "Content-Type: application/json" \
  -d '{"title": "IOCs para revisar", "description": "…", "severity": "high", "tags": ["ioc"],
       "observables": [{"value": "1.2.3.4", "message": "IP de C2"}]}'
```

Crea una alerta de TheHive 5 con la etiqueta `soc-guide`. Los observables se clasifican solos (`ip`, `domain`, `url`, `hash`) y los que no se reconocen se descartan.

### Contenido

```bash
curl https://TU-API.onrender.com/api/content                   # índice
curl https://TU-API.onrender.com/api/content/ad-attacks        # una sección
curl "https://TU-API.onrender.com/api/search?q=kerberoasting"  # búsqueda
```

Es de solo lectura, público, con CORS abierto (`*`) y caché de 5 minutos. Sirve para que un bot, un wiki o un SIEM consulten las mismas fuentes que la guía. Se lee directo de `data/sections.json` y se recarga solo cuando el archivo cambia.

### Errores

Todas las respuestas de error son `{"error": "mensaje"}`:
`400` entrada inválida · `401` token inválido · `413` cuerpo mayor a 20 KB · `415` no es JSON · `429` demasiadas peticiones · `502` falló el servicio externo · `503` endpoint deshabilitado o sin configurar.

## Variables de entorno

Hay un ejemplo completo en [`server/example.env`](../server/example.env).

| Variable | Para qué |
|---|---|
| `APP_TOKEN` | **Obligatoria** para usar enriquecimiento, notificaciones y TheHive. Usá un valor largo y aleatorio |
| `ALLOWED_ORIGINS` | Orígenes que pueden llamar a los endpoints con token (por defecto `https://soc-guide.onrender.com`) |
| `ALLOW_LOCALHOST` | `1` para permitir `http://localhost:*` mientras desarrollás |
| `TRUST_PROXY` | `1` en Render: el límite de peticiones usa la IP real del cliente |
| `VT_API_KEY` · `ABUSEIPDB_API_KEY` · `OTX_API_KEY` | Claves de cada proveedor; las que falten se omiten |
| `WEBHOOK_URL` · `WEBHOOK_FORMAT` | Webhook entrante (debe ser `https`) y su formato |
| `THEHIVE_URL` · `THEHIVE_API_KEY` | Instancia de TheHive 5 (debe ser `https`) y clave |
| `RATE_ENRICH` · `RATE_ACTION` · `RATE_CONTENT` | Peticiones por minuto y por IP (20 / 15 / 120) |

## Seguridad

- **Token obligatorio** en todo lo que consume cuota o actúa hacia afuera, comparado en tiempo constante. Sin `APP_TOKEN`, esos endpoints no responden.
- **CORS restringido** a `ALLOWED_ORIGINS` en los endpoints con token.
- **Sin SSRF:** las URLs del webhook y de TheHive salen de variables de entorno, nunca de la petición; los indicadores solo se usan codificados dentro de las rutas de los proveedores.
- **Límite de peticiones** por IP, cuerpo máximo de 20 KB y tiempo máximo de 8 s por servicio externo.
- **Privacidad:** no se loguean cuerpos, cabeceras ni la query string. Las IPs privadas no salen de tu red.
- **El token vive en el navegador** (`localStorage`). Cualquier script del mismo origen podría leerlo, así que usá un token propio de este servicio y rotalo si dudás. No reutilices claves de otros sistemas.

## Desplegar en Render

El sitio estático sigue como está. La API es un servicio web aparte, definido en [`render.api.yaml`](../render.api.yaml) para no tocar tu `render.yaml`.

1. En Render: **New → Blueprint**, elegí este repo y, en *Blueprint file path*, `render.api.yaml`. (O creá un **Web Service** a mano: runtime Node, build vacío, start `node server/index.js`.)
2. Completá las variables marcadas como secretas: las claves que vayas a usar y, si querés notificaciones, `WEBHOOK_URL`. `APP_TOKEN` se genera solo; copialo desde *Environment*.
3. Copiá la URL del servicio (`https://soc-guide-api.onrender.com`).
4. En el sitio, abrí **⚙️ Integraciones**, pegá la URL y el token, y probá la conexión.

> En el plan gratuito de Render el servicio se duerme tras unos minutos sin uso y la primera consulta puede tardar cerca de un minuto en despertarlo.

## Desarrollo

```bash
node server/index.js     # escucha en :8787
npm test                 # 16 tests con APIs simuladas, sin red ni claves
```

## Abrir queries en tu SIEM (sin API)

Esto no usa el servidor: los links se arman en el navegador con las URLs que cargues en **⚙️ Integraciones**.

| Lenguaje | Destino | Notas |
|---|---|---|
| DQL | Wazuh Dashboard → Discover | Funciona en 4.4 o superior (elegí "anterior a 4.4" si no) |
| SPL | Splunk → Search | Abre con las últimas 24 h |
| ES\|QL | Kibana → Discover | Requiere Kibana 8.11 o superior |
| KQL | — | Sentinel no admite abrir una query por link sin el ID del workspace; usá "copiar" |

Cada bloque de una query tiene su propio botón de copiar y, si el SIEM está configurado, **Abrir en…**. Los comentarios no se envían al SIEM.

## Wazuh

Las pestañas **Wazuh (DQL)** y **Wazuh (reglas)** de la sección de queries traen filtros para Discover (`wazuh-alerts-*`) y reglas propias para `local_rules.xml`. Probá cada regla con `/var/ossec/bin/wazuh-logtest` antes de reiniciar el manager.

const crypto = require('crypto');
const { WebSocketServer } = require('ws');
const {
  registrarAuditoria,
  registrarParticipante,
  registrarSalidaParticipante,
  archivarYBorrarSala
} = require('./secureDb');
const almacen = require('../almacen');

const RTC_BASE = ['https:', '', 'rtc.live' + '.' + 'cloudflare' + '.com', 'v1'].join('/');
const pases = new Map();
const salas = new Map();
const cierresPendientes = new Map();
const sesionesSfu = new Map();
const tokensSfu = new Map();

function emitirTokenSfu(room) {
  const token = crypto.randomBytes(24).toString('base64url');
  tokensSfu.set(token, { room, expira: Date.now() + 4 * 60 * 60_000 });
  return token;
}

function validarTokenSfu(token, sessionId = null) {
  const datos = tokensSfu.get(token);
  if (!datos || datos.expira < Date.now()) {
    tokensSfu.delete(token);
    return null;
  }
  if (sessionId) {
    const ses = sesionesSfu.get(sessionId);
    if (!ses || ses.room !== datos.room) return null;
  }
  return datos;
}

function registrarSesionSfu(sessionId, room) {
  sesionesSfu.set(sessionId, { room, expira: Date.now() + 4 * 60 * 60_000 });
}



function validarEntornoCloudflare() {
  const requeridas = ['CF_APP_ID', 'CF_APP_SECRET', 'TURN_KEY_ID', 'TURN_KEY_API_TOKEN'];
  const faltantes = requeridas.filter((k) => !process.env[k]);
  if (faltantes.length) {
    throw new Error(`Faltan variables de entorno de Cloudflare Realtime: ${faltantes.join(', ')}`);
  }
}

async function cfFetch(ruta, { method = 'POST', token, body } = {}) {
  const headers = { Authorization: `Bearer ${token}` };
  const opts = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(`${RTC_BASE}${ruta}`, opts);
  const texto = await resp.text();
  let json;
  try { json = texto ? JSON.parse(texto) : {}; } catch { json = { raw: texto }; }
  if (!resp.ok) {
    const err = new Error(json.errorDescription || json.error || `Cloudflare HTTP ${resp.status}`);
    err.status = resp.status;
    err.detalle = json;
    console.error(`[cloudflare] ${method} ${ruta} -> ${resp.status}`, texto.slice(0, 500));
    throw err;
  }
  return json;
}

function generarIceServers() {
  return cfFetch(`/turn/keys/${process.env.TURN_KEY_ID}/credentials/generate-ice-servers`, {
    method: 'POST',
    token: process.env.TURN_KEY_API_TOKEN,
    body: { ttl: 86400 }
  });
}

function crearSesionSfu() {
  return cfFetch(`/apps/${process.env.CF_APP_ID}/sessions/new`, {
    method: 'POST',
    token: process.env.CF_APP_SECRET
  });
}

function negociarTracksSfu(sessionId, payload) {
  return cfFetch(`/apps/${process.env.CF_APP_ID}/sessions/${encodeURIComponent(sessionId)}/tracks/new`, {
    method: 'POST',
    token: process.env.CF_APP_SECRET,
    body: payload
  });
}

function renegociarSesionSfu(sessionId, payload) {
  return cfFetch(`/apps/${process.env.CF_APP_ID}/sessions/${encodeURIComponent(sessionId)}/renegotiate`, {
    method: 'PUT',
    token: process.env.CF_APP_SECRET,
    body: payload
  });
}

function cerrarTracksSfu(sessionId, payload) {
  return cfFetch(`/apps/${process.env.CF_APP_ID}/sessions/${encodeURIComponent(sessionId)}/tracks/close`, {
    method: 'PUT',
    token: process.env.CF_APP_SECRET,
    body: payload
  });
}

function emitirPaseSala({ room, identity, name, host = false }) {
  const token = crypto.randomBytes(24).toString('base64url');
  pases.set(token, { room, identity, name, host: !!host, expira: Date.now() + 5 * 60_000 });
  return token;
}

function consumirPaseSala(token) {
  const datos = pases.get(token);
  pases.delete(token);
  if (!datos || datos.expira < Date.now()) return null;
  return datos;
}

function serializarParticipante(p) {
  return {
    identity: p.identity,
    name: p.name,
    host: p.host,
    mic: p.mic,
    cam: p.cam,
    mano: p.mano,
    pubSessionId: p.pubSessionId || null,
    tracks: { ...p.tracks }
  };
}

function enviar(ws, mensaje) {
  if (ws && ws.readyState === 1) ws.send(JSON.stringify(mensaje));
}

function difundir(codigo, mensaje, exceptoIdentity = null) {
  const sala = salas.get(codigo);
  if (!sala) return;
  for (const p of sala.values()) {
    if (p.identity !== exceptoIdentity) enviar(p.ws, mensaje);
  }
}

function silenciarEnSala(codigo, { identity, excepto } = {}) {
  const sala = salas.get(codigo);
  if (!sala) return;
  for (const p of sala.values()) {
    if (identity && p.identity !== identity) continue;
    if (excepto && p.identity === excepto) continue;
    enviar(p.ws, { tipo: 'orden-silenciar' });
  }
}

function expulsarDeSala(codigo, identity) {
  const sala = salas.get(codigo);
  const p = sala && sala.get(identity);
  if (!p) return false;
  enviar(p.ws, { tipo: 'orden-expulsar' });
  try { p.ws.close(4004, 'expulsado'); } catch {}
  return true;
}

async function finalizarSalaEnVivo(codigo) {
  const sala = salas.get(codigo);
  if (!sala) return;
  for (const p of [...sala.values()]) {
    enviar(p.ws, { tipo: 'orden-finalizar' });
    try { p.ws.close(4005, 'finalizada'); } catch {}
  }
  clearTimeout(cierresPendientes.get(codigo)); 
  cierresPendientes.delete(codigo);
  salas.delete(codigo);
}

function adjuntarWebSocket(server) {
  const wss = new WebSocketServer({ server, path: '/ws' });

  const latido = setInterval(() => {
    wss.clients.forEach((cliente) => {
      if (cliente.vivo === false) {
        cliente.terminate();
        return;
      }
      cliente.vivo = false;
      try { cliente.ping(); } catch {}
    });
  }, 25000);
  wss.on('close', () => clearInterval(latido));

  wss.on('connection', async (ws, req) => {
    const url = new URL(req.url, 'http://localhost');
    const pase = consumirPaseSala(url.searchParams.get('ticket') || '');
    if (!pase) {
      ws.close(4001, 'Pase inválido o expirado');
      return;
    }

    ws.vivo = true;
    ws.on('pong', () => { ws.vivo = true; });

    const { room: codigo, identity, name, host } = pase;

    // 1. Cancelar borrado diferido si la sala estaba en periodo de gracia
    if (cierresPendientes.has(codigo)) {
      clearTimeout(cierresPendientes.get(codigo));
      cierresPendientes.delete(codigo);
    }

    // 2. Verificar que la sala siga activa en memoria/BD antes de resucitarla
    const infoSala = await almacen.obtener(codigo).catch(() => null);
    if (!infoSala && !salas.has(codigo)) {
      ws.close(4005, 'Sala finalizada');
      return;
    }

    if (!salas.has(codigo)) salas.set(codigo, new Map());
    const sala = salas.get(codigo);

    // 3. Si esta identidad ya tenía una conexión vieja (ej. cambio Wi-Fi -> 4G), cerrarla de inmediato
    const anterior = sala.get(identity);
    if (anterior) {
      sala.delete(identity);
      difundir(codigo, { tipo: 'participante-salio', identity });
      try { anterior.ws.close(4000, 'Reemplazado por nueva conexión'); } catch {}
    }

    ws.on('close', async () => {
      const actual = salas.get(codigo);
      if (actual && actual.get(identity) === estado) {
        actual.delete(identity);
        difundir(codigo, { tipo: 'participante-salio', identity });
      }
      try {
        await registrarSalidaParticipante(codigo, identity);
        if (actual && actual.size === 0 && !cierresPendientes.has(codigo)) {
          const timer = setTimeout(async () => {
            cierresPendientes.delete(codigo);
            const salaActual = salas.get(codigo);
            if (salaActual && salaActual.size > 0) return; // Alguien reconectó a tiempo
            salas.delete(codigo);
            try {
              const archivada = await archivarYBorrarSala(codigo, 'todos_salieron');
              if (archivada) {
                await registrarAuditoria({
                  codigoSala: codigo,
                  tipoEvento: 'SALA_FINALIZADA_WS',
                  detalle: { motivo: 'todos_salieron' }
                });
              }
              await almacen.eliminar(codigo);
            } catch (e) {
              console.error('[ws] Error archivando sala tras gracia:', e.message);
            }
          }, 45_000);
          cierresPendientes.set(codigo, timer);
        }
      } catch (err) {
        console.error('[ws] Error cerrando participante en TiDB:', err.message);
      }
    });

  return wss;
}

module.exports = {
  validarEntornoCloudflare,
  generarIceServers,
  crearSesionSfu,
  negociarTracksSfu,
  renegociarSesionSfu,
  cerrarTracksSfu,
  emitirPaseSala,
  silenciarEnSala,
  expulsarDeSala,
  finalizarSalaEnVivo,
  adjuntarWebSocket,
  emitirTokenSfu,
  validarTokenSfu,
  registrarSesionSfu
};
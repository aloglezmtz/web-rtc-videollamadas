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
// pases: token -> { room, identity, name, host, expira }
const pases = new Map();
// salas: codigo -> Map }>
const salas = new Map();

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
    if (!salas.has(codigo)) salas.set(codigo, new Map());
    const sala = salas.get(codigo);

    const estado = {
      identity,
      name,
      host,
      ws,
      mic: true,
      cam: true,
      mano: false,
      pubSessionId: null,
      tracks: {}
    };
    sala.set(identity, estado);

    try {
      await registrarParticipante(codigo, {
        identity,
        name,
        rol: host ? 'host' : 'invitado'
      });
    } catch (err) {
      console.error('[ws] Error registrando participante en TiDB:', err.message);
    }

    enviar(ws, {
      tipo: 'bienvenida',
      yo: serializarParticipante(estado),
      participantes: [...sala.values()]
        .filter((p) => p.identity !== identity)
        .map(serializarParticipante)
    });

    difundir(codigo, { tipo: 'participante-entro', participante: serializarParticipante(estado) }, identity);

    ws.on('message', (raw) => {
      let msg;
      try { msg = JSON.parse(raw.toString('utf8')); } catch { return; }

      if (msg.tipo === 'tracks-publicados') {
        if (typeof msg.sessionId === 'string') estado.pubSessionId = msg.sessionId;
        if (msg.tracks && typeof msg.tracks === 'object') {
          estado.tracks = { ...estado.tracks, ...msg.tracks };
        }
        difundir(codigo, {
          tipo: 'tracks-actualizados',
          identity,
          pubSessionId: estado.pubSessionId,
          tracks: { ...estado.tracks }
        }, identity);
      } else if (msg.tipo === 'tracks-cerrados' && Array.isArray(msg.nombres)) {
        msg.nombres.forEach((n) => { delete estado.tracks[n]; });
        difundir(codigo, {
          tipo: 'tracks-actualizados',
          identity,
          pubSessionId: estado.pubSessionId,
          tracks: { ...estado.tracks }
        }, identity);
      } else if (msg.tipo === 'estado') {
        if (typeof msg.mic === 'boolean') estado.mic = msg.mic;
        if (typeof msg.cam === 'boolean') estado.cam = msg.cam;
        if (typeof msg.mano === 'boolean') estado.mano = msg.mano;
        difundir(codigo, {
          tipo: 'estado-actualizado',
          identity,
          name,
          mic: estado.mic,
          cam: estado.cam,
          mano: estado.mano
        }, identity);
      } else if (msg.tipo === 'chat' && typeof msg.texto === 'string') {
        const texto = msg.texto.trim().slice(0, 500);
        if (texto) difundir(codigo, { tipo: 'chat', identity, name, texto }, identity);
      } else if (msg.tipo === 'emoji' && typeof msg.emoji === 'string') {
        difundir(codigo, { tipo: 'emoji', identity, name, emoji: msg.emoji.slice(0, 8) }, identity);
      } else if (msg.tipo === 'ping') {
        enviar(ws, { tipo: 'pong' });
      }
    });

    ws.on('close', async () => {
      const actual = salas.get(codigo);
      if (actual && actual.get(identity) === estado) {
        actual.delete(identity);
        difundir(codigo, { tipo: 'participante-salio', identity });
      }
      try {
        await registrarSalidaParticipante(codigo, identity);
        if (actual && actual.size === 0) {
          salas.delete(codigo);
          const archivada = await archivarYBorrarSala(codigo, 'todos_salieron');
          if (archivada) {
            await registrarAuditoria({
              codigoSala: codigo,
              tipoEvento: 'SALA_FINALIZADA_WS',
              detalle: { motivo: 'todos_salieron' }
            });
          }
          await almacen.eliminar(codigo);
        }
      } catch (err) {
        console.error('[ws] Error cerrando participante en TiDB:', err.message);
      }
    });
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
  adjuntarWebSocket
};
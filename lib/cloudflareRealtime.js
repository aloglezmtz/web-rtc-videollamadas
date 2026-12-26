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

function emitirPaseSala({ room, identity, name, host = false, clientId = '' }) {
  const token = crypto.randomBytes(24).toString('base64url');
  pases.set(token, { room, identity, name, host: !!host, clientId, expira: Date.now() + 5 * 60_000 });
  return token;
}

function consumirPaseSala(token, clientId) {
  const datos = pases.get(token);
  if (!datos || datos.expira < Date.now()) {
    pases.delete(token);
    return null;
  }
  if (datos.clientId && datos.clientId !== clientId) return null;
  if (datos.clientId) datos.expira = Date.now() + 4 * 60 * 60_000;
  else pases.delete(token);
  return datos;
}

function revocarPases(room, identity) {
  for (const [token, datos] of pases) {
    if (datos.room === room && (!identity || datos.identity === identity)) pases.delete(token);
  }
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
  if (identity) revocarPases(codigo, identity);
  const sala = salas.get(codigo);
  const p = sala && sala.get(identity);
  if (!p) return false;
  enviar(p.ws, { tipo: 'orden-expulsar' });
  try { p.ws.close(4004, 'expulsado'); } catch {}
  return true;
}

async function finalizarSalaEnVivo(codigo) {
  revocarPases(codigo);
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
  const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 });

  const latido = setInterval(() => {
    for (const [token, datos] of pases) {
      if (datos.expira < Date.now()) pases.delete(token);
    }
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
    const pase = consumirPaseSala(url.searchParams.get('ticket') || '', url.searchParams.get('clientId') || '');
    if (!pase) {
      ws.close(4001, 'Pase inválido o expirado');
      return;
    }

    ws.vivo = true;
    ws.on('pong', () => { ws.vivo = true; });

    const { room: codigo, identity, name, host, clientId } = pase;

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
    if (ws.readyState !== 1) return;

    if (!salas.has(codigo)) salas.set(codigo, new Map());
    const sala = salas.get(codigo);

    for (const p of [...sala.values()]) {
      if (p.identity !== identity && !(clientId && p.clientId === clientId)) continue;
      if (p.identity === identity) p.ws.reemplazado = true;
      sala.delete(p.identity);
      difundir(codigo, { tipo: 'participante-salio', identity: p.identity });
      try { p.ws.close(4000, 'Reemplazado por nueva conexión'); } catch {}
    }

    const estado = {
      ws,
      identity,
      clientId,
      name,
      host: !!host,
      mic: false,
      cam: false,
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

    if (ws.readyState !== 1 || sala.get(identity) !== estado) {
      if (sala.get(identity) === estado) sala.delete(identity);
      if (!ws.reemplazado) await registrarSalidaParticipante(codigo, identity).catch(() => {});
      return;
    }

    const otros = [...sala.values()]
      .filter((p) => p.identity !== identity)
      .map(serializarParticipante);

    enviar(ws, {
      tipo: 'bienvenida',
      yo: serializarParticipante(estado),
      participantes: otros
    });

    difundir(codigo, {
      tipo: 'participante-entro',
      participante: serializarParticipante(estado)
    }, identity);

    ws.on('message', (raw) => {
      ws.vivo = true;
      let msg;
      try {
        msg = JSON.parse(String(raw));
      } catch {
        return;
      }
      if (!msg || typeof msg.tipo !== 'string') return;

      if (msg.tipo === 'ping') {
        enviar(ws, { tipo: 'pong' });
        return;
      }

      if (msg.tipo === 'tracks-publicados') {
        if (typeof msg.sessionId === 'string' && sesionesSfu.has(msg.sessionId)) {
          if (estado.pubSessionId && estado.pubSessionId !== msg.sessionId) estado.tracks = {};
          estado.pubSessionId = msg.sessionId;
        }
        if (msg.tracks && typeof msg.tracks === 'object') {
          const limpios = {};
          for (const k of ['microphone', 'camera', 'screen']) {
            if (typeof msg.tracks[k] === 'string') limpios[k] = msg.tracks[k].slice(0, 64);
          }
          estado.tracks = { ...estado.tracks, ...limpios };
        }
        difundir(codigo, {
          tipo: 'tracks-actualizados',
          identity,
          pubSessionId: estado.pubSessionId,
          tracks: { ...estado.tracks }
        }, identity);
        return;
      }

      if (msg.tipo === 'tracks-cerrados') {
        if (!Array.isArray(msg.nombres)) return;
        for (const nombre of msg.nombres) delete estado.tracks[nombre];
        difundir(codigo, {
          tipo: 'tracks-actualizados',
          identity,
          pubSessionId: estado.pubSessionId,
          tracks: { ...estado.tracks }
        }, identity);
        return;
      }

      if (msg.tipo === 'estado') {
        if (typeof msg.mic === 'boolean') estado.mic = msg.mic;
        if (typeof msg.cam === 'boolean') estado.cam = msg.cam;
        if (typeof msg.mano === 'boolean') estado.mano = msg.mano;
        difundir(codigo, {
          tipo: 'estado-actualizado',
          identity,
          mic: estado.mic,
          cam: estado.cam,
          mano: estado.mano
        }, identity);
        return;
      }

      if (msg.tipo === 'chat') {
        const texto = String(msg.texto || '').trim().slice(0, 1000);
        if (!texto) return;
        difundir(codigo, {
          tipo: 'chat',
          identity,
          name: estado.name,
          texto,
          ts: Date.now()
        }, identity);
        return;
      }

      if (msg.tipo === 'emoji') {
        const emoji = String(msg.emoji || '').trim().slice(0, 8);
        if (!emoji) return;
        difundir(codigo, {
          tipo: 'emoji',
          identity,
          name: estado.name,
          emoji
        }, identity);
      }
    });

    ws.on('close', async () => {
      if (ws.reemplazado) return;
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
            if (salaActual && salaActual.size > 0) return;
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
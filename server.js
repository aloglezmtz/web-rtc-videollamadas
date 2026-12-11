process.env.TZ = 'America/Mexico_City';

const path = require('path');
const envPath = path.join(__dirname, '.env');
try {
  if (typeof process.loadEnvFile === 'function') process.loadEnvFile(envPath);
  else require('dotenv').config({ path: envPath });
} catch (err) {
  if (err.code !== 'ENOENT' && err.code !== 'MODULE_NOT_FOUND') throw err;
}

const express = require('express');
const crypto = require('crypto');
const { AccessToken, RoomServiceClient, TrackType } = require('livekit-server-sdk');
const { router: adminRouter } = require('./routes/admin');
const { resolverAgencia } = require('./lib/adminDb');
const almacen = require('./routes/almacen');
const { router: roomsRouter, registrarSalaActiva, webhookHandler } = require('./routes/rooms');
const {
  pool,
  registrarAuditoria,
  archivarYBorrarSala,
  expirarSalasViejas,
  validarHostKeySala,
  registrarGrabacionLocal,
  limpiarSesionesAdminExpiradas
} = require('./lib/secureDb');

const { LIVEKIT_URL, LIVEKIT_API_KEY: API_KEY, LIVEKIT_API_SECRET: API_SECRET } = process.env;
const faltantes = ['LIVEKIT_URL', 'LIVEKIT_API_KEY', 'LIVEKIT_API_SECRET'].filter((k) => !process.env[k]);
if (faltantes.length) {
  console.error(`Faltan variables de entorno: ${faltantes.join(', ')} (defínelas en .env o en Render)`);
  process.exit(1);
}

const app = express();
app.set('trust proxy', 1);

const URL_CLIENTE = LIVEKIT_URL.replace(/^http/, 'ws');
const URL_API = LIVEKIT_URL.replace(/^ws/, 'http');

const MAX_USUARIOS = 50;
const FORMATO_SALA = /^[a-z]{3}-[a-z]{4}-[a-z]{3}$/;

const salas = new RoomServiceClient(URL_API, API_KEY, API_SECRET);

app.post('/api/livekit/webhook', express.raw({ type: '*/*' }), webhookHandler);
app.use('/api/rooms', roomsRouter);

app.use(express.json());
app.use(express.static('public'));

app.use('/api/admin', adminRouter);
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public/admin.html')));

app.get('/livekit-client.js', (req, res) => {
  res.sendFile(path.join(__dirname, 'node_modules/livekit-client/dist/livekit-client.umd.js'));
});

function codigoSala() {
  const letras = 'abcdefghijkmnpqrstuvwxyz';
  const tramo = (n) => Array.from({ length: n }, () => letras[crypto.randomInt(letras.length)]).join('');
  return `${tramo(3)}-${tramo(4)}-${tramo(3)}`;
}

function hashClave(clave) {
  const sal = crypto.randomBytes(16).toString('hex');
  return sal + ':' + crypto.scryptSync(String(clave), sal, 32).toString('hex');
}

function claveValida(clave, guardado) {
  const [sal, hash] = guardado.split(':');
  const calculado = crypto.scryptSync(String(clave), sal, 32);
  return crypto.timingSafeEqual(calculado, Buffer.from(hash, 'hex'));
}

const fallos = new Map();
const VENTANA = 10 * 60 * 1000;

function bloqueado(clave) {
  const f = fallos.get(clave);
  return !!f && f.cuenta >= 10 && Date.now() - f.desde < VENTANA;
}

function registrarFallo(clave) {
  const f = fallos.get(clave);
  if (!f || Date.now() - f.desde > VENTANA) {
    fallos.set(clave, { cuenta: 1, desde: Date.now() });
  } else {
    f.cuenta++;
  }
}

async function asegurarSala(name) {
  const existentes = await salas.listRooms([name]);
  if (existentes.length === 0) {
    await salas.createRoom({ name, maxParticipants: MAX_USUARIOS, emptyTimeout: 300 });
  }
}

const ESPERA_TTL = 10 * 60 * 1000;
const ESPERA_ACTIVA = 15 * 1000;
const MAX_ESPERA_POR_SALA = 50;
const solicitudes = new Map();

const timerEspera = setInterval(() => {
  const ahora = Date.now();
  for (const [id, s] of solicitudes) {
    if (ahora - s.actividad > ESPERA_TTL) solicitudes.delete(id);
  }
}, 60 * 1000);
timerEspera.unref();

async function emitirToken(room, name, esHost) {
  const token = new AccessToken(API_KEY, API_SECRET, {
    identity: crypto.randomUUID(),
    name: String(name).trim().slice(0, 30) || 'Invitado',
    metadata: JSON.stringify({ host: esHost }),
    ttl: '2h'
  });
  token.addGrant({
    room,
    roomJoin: true,
    canPublish: true,
    canSubscribe: true,
    canPublishData: true
  });
  return token.toJwt();
}

app.post('/api/rooms', async (req, res) => {
  const { nombre = '', password = '', idAgencia, apiKeyAgencia, salaEspera = false } = req.body || {};
  let ag;
  try {
    ag = await resolverAgencia(idAgencia, apiKeyAgencia);
  } catch (err) {
    console.error('[rooms] validar agencia:', err);
    return res.status(500).json({ error: 'No se pudo validar la agencia' });
  }
  if (!ag.ok) return res.status(ag.status).json({ error: ag.error });

  const codigo = codigoSala();
  const hostKey = crypto.randomBytes(24).toString('hex');

  try {
    await asegurarSala(codigo);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'No se pudo crear la sala' });
  }

  const tokenHost = new AccessToken(API_KEY, API_SECRET, {
    identity: `anfitrion-${crypto.randomUUID()}`,
    name: 'Anfitrión',
    metadata: JSON.stringify({ host: true }),
    ttl: '2h'
  });
  tokenHost.addGrant({
    room: codigo,
    roomJoin: true,
    canPublish: true,
    canSubscribe: true,
    canPublishData: true
  });
  const token = await tokenHost.toJwt();

  try {
    const registrada = await registrarSalaActiva({
      codigo,
      idAgencia: ag.idAgencia,
      token,
      hostKey
    });
    if (!registrada) throw new Error('Código de sala duplicado');
  } catch (err) {
    console.error('[rooms] Error al registrar en BD:', err);
    await salas.deleteRoom(codigo).catch(() => {});
    return res.status(500).json({ error: 'No se pudo registrar la sala en base de datos' });
  }

  almacen.crear(codigo, {
    nombre: String(nombre).trim().slice(0, 60),
    passwordHash: password ? hashClave(password) : null,
    hostHash: hashClave(hostKey),
    salaEspera: salaEspera === true,
    creada: Date.now()
  });

  await registrarAuditoria({
    codigoSala: codigo,
    tipoEvento: 'SALA_CREADA',
    detalle: { nombreSala: String(nombre).trim().slice(0, 60), protegida: !!password, salaEspera: salaEspera === true },
    ipOrigen: req.ip
  });

  res.json({ room: codigo, hostKey });
});

app.get('/api/rooms/:codigo/info', (req, res) => {
  const sala = FORMATO_SALA.test(req.params.codigo) && almacen.obtener(req.params.codigo);
  if (!sala) return res.status(404).json({ error: 'Sala no encontrada' });
  res.json({ nombre: sala.nombre, protegida: !!sala.passwordHash, salaEspera: !!sala.salaEspera });
});

app.post('/token', async (req, res) => {
  const { room = '', name = 'Invitado', password = '', hostKey = '' } = req.body || {};
  const sala = FORMATO_SALA.test(room) && almacen.obtener(room);
  if (!sala) {
    return res.status(404).json({ error: 'Sala no encontrada' });
  }

  const esHost = !!hostKey && claveValida(hostKey, sala.hostHash);
  if (!esHost && sala.passwordHash) {
    const clave = req.ip + room;
    if (bloqueado(clave)) {
      return res.status(429).json({ error: 'Demasiados intentos, espera unos minutos' });
    }
    if (!claveValida(password, sala.passwordHash)) {
      registrarFallo(clave);
      await registrarAuditoria({
        codigoSala: room,
        tipoEvento: 'PASSWORD_SALA_FALLIDA',
        detalle: { nombreIntentado: String(name).slice(0, 30) },
        ipOrigen: req.ip
      });
      return res.status(401).json({ error: 'Contraseña incorrecta' });
    }
  }

  if (sala.salaEspera && !esHost) {
    const ahora = Date.now();
    const enEspera = [...solicitudes.values()].filter((s) => s.room === room && s.estado === 'pendiente' && ahora - s.actividad < ESPERA_ACTIVA).length;
    if (enEspera >= MAX_ESPERA_POR_SALA) {
      return res.status(429).json({ error: 'Hay demasiadas personas esperando, intenta más tarde' });
    }
    const solicitudId = crypto.randomUUID();
    solicitudes.set(solicitudId, {
      room,
      nombre: String(name).trim().slice(0, 30) || 'Invitado',
      estado: 'pendiente',
      creada: Date.now(),
      actividad: Date.now()
    });
    return res.json({ enEspera: true, solicitudId });
  }

  try {
    await asegurarSala(room);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'No se pudo preparar la sala' });
  }

  res.json({ token: await emitirToken(room, name, esHost), url: URL_CLIENTE });
});

app.get('/api/rooms/:codigo/espera/:solicitudId', async (req, res) => {
  const solicitud = FORMATO_SALA.test(req.params.codigo) && solicitudes.get(req.params.solicitudId);
  if (!solicitud || solicitud.room !== req.params.codigo) {
    return res.status(404).json({ error: 'La solicitud expiró, vuelve a intentarlo' });
  }
  solicitud.actividad = Date.now();

  if (solicitud.estado === 'rechazado') {
    solicitudes.delete(req.params.solicitudId);
    return res.json({ estado: 'rechazado' });
  }
  if (solicitud.estado !== 'admitido') {
    return res.json({ estado: 'pendiente' });
  }

  try {
    await asegurarSala(solicitud.room);
    const token = await emitirToken(solicitud.room, solicitud.nombre, false);
    solicitudes.delete(req.params.solicitudId);
    res.json({ estado: 'admitido', token, url: URL_CLIENTE });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo preparar la sala' });
  }
});

function exigirAnfitrion(req, res, next) {
  const sala = FORMATO_SALA.test(req.params.codigo) && almacen.obtener(req.params.codigo);
  const hostKey = req.body && req.body.hostKey;
  if (!sala || !hostKey || !claveValida(hostKey, sala.hostHash)) {
    registrarAuditoria({
      codigoSala: req.params.codigo,
      tipoEvento: 'ACCESO_HOST_DENEGADO',
      detalle: { ruta: req.path },
      ipOrigen: req.ip
    });
    return res.status(403).json({ error: 'No eres el anfitrión de esta sala' });
  }
  next();
}

app.post('/api/rooms/:codigo/espera/pendientes', exigirAnfitrion, (req, res) => {
  const ahora = Date.now();
  const pendientes = [];
  for (const [solicitudId, s] of solicitudes) {
    if (s.room === req.params.codigo && s.estado === 'pendiente' && ahora - s.actividad < ESPERA_ACTIVA) {
      pendientes.push({ solicitudId, nombre: s.nombre, desde: s.creada });
    }
  }
  res.json({ pendientes });
});

app.post('/api/rooms/:codigo/espera/resolver', exigirAnfitrion, async (req, res) => {
  const { solicitudId, accion } = req.body || {};
  const solicitud = solicitudes.get(String(solicitudId));
  if (!solicitud || solicitud.room !== req.params.codigo || solicitud.estado !== 'pendiente') {
    return res.status(404).json({ error: 'La solicitud ya no está disponible' });
  }
  if (accion !== 'admitir' && accion !== 'rechazar') {
    return res.status(400).json({ error: 'Acción inválida' });
  }
  solicitud.estado = accion === 'admitir' ? 'admitido' : 'rechazado';
  solicitud.actividad = Date.now();
  await registrarAuditoria({
    codigoSala: req.params.codigo,
    tipoEvento: accion === 'admitir' ? 'INVITADO_ADMITIDO' : 'INVITADO_RECHAZADO',
    detalle: { nombreInvitado: solicitud.nombre },
    ipOrigen: req.ip
  });
  res.json({ ok: true });
});

app.post('/api/rooms/:codigo/silenciar', exigirAnfitrion, async (req, res) => {
  const { identity, excepto } = req.body;
  try {
    const participantes = await salas.listParticipants(req.params.codigo);
    for (const p of participantes) {
      if (identity ? p.identity !== identity : p.identity === excepto) continue;
      for (const t of p.tracks) {
        if (t.type === TrackType.AUDIO && !t.muted) {
          await salas.mutePublishedTrack(req.params.codigo, p.identity, t.sid, true);
        }
      }
    }
    await registrarAuditoria({
      codigoSala: req.params.codigo,
      tipoEvento: 'PARTICIPANTE_SILENCIADO',
      detalle: { identity: identity || 'todos', excepto: excepto || null },
      ipOrigen: req.ip
    });
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo silenciar' });
  }
});

app.post('/api/rooms/:codigo/expulsar', exigirAnfitrion, async (req, res) => {
  try {
    const identidadExpulsada = String(req.body.identity || '');
    await salas.removeParticipant(req.params.codigo, identidadExpulsada);
    await registrarAuditoria({
      codigoSala: req.params.codigo,
      tipoEvento: 'PARTICIPANTE_EXPULSADO',
      detalle: { identidadExpulsada },
      ipOrigen: req.ip
    });
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo expulsar al participante' });
  }
});

app.post('/api/rooms/:codigo/finalizar', exigirAnfitrion, async (req, res) => {
  const codigo = req.params.codigo;
  try {
    const archivada = await archivarYBorrarSala(codigo, 'finalizada_por_host');
    await salas.deleteRoom(codigo).catch((e) => console.warn('[finalizar] deleteRoom:', e.message));
    almacen.eliminar(codigo);
    for (const [id, s] of solicitudes) {
      if (s.room === codigo) solicitudes.delete(id);
    }
    await registrarAuditoria({
      codigoSala: codigo,
      tipoEvento: 'SALA_FINALIZADA_MANUAL',
      detalle: { archivada },
      ipOrigen: req.ip
    });
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo finalizar la reunión' });
  }
});

app.post('/api/rooms/:codigo/grabacion-local', async (req, res) => {
  const codigo = req.params.codigo;
  const { hostKey, archivo, duracionSegundos } = req.body || {};
  try {
    if (!FORMATO_SALA.test(codigo) || !(await validarHostKeySala(codigo, hostKey))) {
      await registrarAuditoria({ codigoSala: codigo, tipoEvento: 'ACCESO_HOST_DENEGADO', detalle: { ruta: 'grabacion-local' }, ipOrigen: req.ip });
      return res.status(403).json({ error: 'No eres el anfitrión de esta sala' });
    }
    if (typeof archivo !== 'string' || !/^[\w.-]{1,150}$/.test(archivo)) {
      return res.status(400).json({ error: 'Nombre de archivo inválido' });
    }
    await registrarGrabacionLocal({ codigo, archivo, duracionSegundos });
    await registrarAuditoria({ codigoSala: codigo, tipoEvento: 'GRABACION_LOCAL_COMPLETADA', detalle: { archivo }, ipOrigen: req.ip });
    res.json({ ok: true });
  } catch (err) {
    console.error('[grabacion-local]', err);
    res.status(500).json({ error: 'No se pudo registrar la grabación' });
  }
});

app.get('/:codigo', (req, res, next) => {
  if (!FORMATO_SALA.test(req.params.codigo)) return next();
  res.sendFile(path.join(__dirname, 'public/sala.html'));
});

app.use(['/api', '/token'], (req, res) => res.status(404).json({ error: 'Ruta no encontrada' }));

app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status === 400 ? 'JSON inválido' : 'Error interno' });
});

async function mantenimiento() {
  try {
    const expiradas = await expirarSalasViejas(4);
    for (const codigo of expiradas) {
      await salas.deleteRoom(codigo).catch(() => {});
      almacen.eliminar(codigo);
      for (const [id, s] of solicitudes) {
        if (s.room === codigo) solicitudes.delete(id);
      }
      await registrarAuditoria({ codigoSala: codigo, tipoEvento: 'SALA_EXPIRADA_4H' });
    }
    almacen.limpiarExpiradas(4 * 60 * 60 * 1000);
    await limpiarSesionesAdminExpiradas();
  } catch (err) {
    console.error('[mantenimiento]', err.message);
  }
}

const timerMant = setInterval(mantenimiento, 5 * 60 * 1000);
mantenimiento();

const PORT = process.env.PORT || 3000;
const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});
server.keepAliveTimeout = 65 * 1000;
server.headersTimeout = 66 * 1000;

let cerrando = false;
async function apagar(senal) {
  if (cerrando) return;
  cerrando = true;
  console.log(`[shutdown] ${senal} recibido, cerrando ordenadamente...`);
  clearInterval(timerMant);
  clearInterval(timerEspera);

  const forzar = setTimeout(() => {
    console.error('[shutdown] Tiempo excedido, forzando salida');
    process.exit(1);
  }, 10000);
  forzar.unref();

  try {
    await new Promise((resolve) => {
      server.close(() => resolve());
      server.closeIdleConnections?.();
    });
    await pool.end();
    console.log('[shutdown] Cierre limpio');
    process.exit(0);
  } catch (err) {
    console.error('[shutdown] Error al cerrar:', err);
    process.exit(1);
  }
}

process.on('SIGTERM', () => apagar('SIGTERM'));
process.on('SIGINT', () => apagar('SIGINT'));
process.env.TZ = 'America/Mexico_City';

const path = require('path');
const envPath = path.join(__dirname, '.env');
try {
  if (typeof process.loadEnvFile === 'function') process.loadEnvFile(envPath);
  else require('dotenv').config({ path: envPath });
} catch (err) {
  if (err.code !== 'ENOENT' && err.code !== 'MODULE_NOT_FOUND') throw err;
}

const { router: adminRouter } = require('./routes/admin');
const express = require('express');
const crypto = require('crypto');
const http = require('http');
const {
  validarEntornoCloudflare,
  emitirPaseSala,
  emitirTokenSfu,
  silenciarEnSala,
  expulsarDeSala,
  finalizarSalaEnVivo,
  adjuntarWebSocket
} = require('./lib/cloudflareRealtime');
const {
  resolverAgencia,
  datosAgencia,
  historialDeAgencia,
  minutosDelMes,
  salasDeAgencia,
  cerrarSalaAgencia,
  historialAgenciaCSV
} = require('./lib/adminDb');
const almacen = require('./almacen');
const { router: roomsRouter, registrarSalaActiva } = require('./routes/rooms');
const {
  pool,
  registrarAuditoria,
  archivarYBorrarSala,
  expirarSalasViejas,
  validarHostKeySala,
  registrarGrabacionLocal,
  registrarGrabacionNube,
  limpiarSesionesAdminExpiradas
} = require('./lib/secureDb');

validarEntornoCloudflare();


const app = express();
app.set('trust proxy', 1);


const MAX_USUARIOS = 50;
const FORMATO_SALA = /^[a-z]{3}-[a-z]{4}-[a-z]{3}$/;

const asincrono = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

app.use('/api/admin', adminRouter);
app.use('/api/rooms', roomsRouter);


app.use(express.json());
app.use(express.static('public'));

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public/admin.html')));

function codigoSala() {
  const letras = 'abcdefghijkmnpqrstuvwxyz';
  const tramo = (n) => Array.from({ length: n }, () => letras[crypto.randomInt(letras.length)]).join('');
  return `${tramo(3)}-${tramo(4)}-${tramo(3)}`;
}
const { promisify } = require('util');
const scryptAsync = promisify(crypto.scrypt);
const cacheHostValido = new Map();
const nombresSala = new Map();

async function hashClave(clave) {
  const sal = crypto.randomBytes(16).toString('hex');
  const derivado = await scryptAsync(String(clave), sal, 32);
  return sal + ':' + derivado.toString('hex');
}

async function claveValida(clave, guardado) {
  if (!clave || !guardado) return false;
  const cached = cacheHostValido.get(clave);
  if (cached && cached.hash === guardado && cached.expira > Date.now()) return true;

  const [sal, hash] = guardado.split(':');
  const calculado = await scryptAsync(String(clave), sal, 32);
  const ok = crypto.timingSafeEqual(calculado, Buffer.from(hash, 'hex'));
  if (ok) cacheHostValido.set(clave, { hash: guardado, expira: Date.now() + 10 * 60_000 });
  return ok;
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

async function asegurarSala() {}

const ESPERA_TTL = 10 * 60 * 1000;
const ESPERA_ACTIVA = 15 * 1000;
const MAX_ESPERA_POR_SALA = 50;
const solicitudes = new Map();

const timerEspera = setInterval(() => {
  const ahora = Date.now();
  for (const [id, s] of solicitudes) {
    if (ahora - s.actividad > ESPERA_TTL) solicitudes.delete(id);
  }
  for (const [clave, d] of dispositivos) {
    if (ahora - d.creada > 4 * 60 * 60 * 1000) dispositivos.delete(clave);
  }
  for (const [clave, f] of fallos) {
    if (ahora - f.desde >= VENTANA) fallos.delete(clave);
  }
}, 60 * 1000);
timerEspera.unref();

const dispositivos = new Map();

async function emitirToken(room, name, esHost, clientId) {
  const identity = crypto.randomUUID();
  if (typeof clientId === 'string' && /^[a-z0-9-]{8,64}$/i.test(clientId)) {
    const clave = room + ':' + clientId;
    const anterior = dispositivos.get(clave);
    if (anterior) expulsarDeSala(room, anterior.identity);
    dispositivos.set(clave, { identity, creada: Date.now() });
  }
  return emitirPaseSala({
    room,
    identity,
    name: String(name).trim().slice(0, 30) || 'Invitado',
    host: !!esHost
  });
}

async function crearSala({ idAgencia, nombre = '', password = '', salaEspera = false, ip }) {
  const codigo = codigoSala();
  const nombreLimpio = String(nombre).trim().slice(0, 60);
  if (nombreLimpio) nombresSala.set(codigo, nombreLimpio);
  const hostKey = crypto.randomBytes(24).toString('hex');

  try {
    await asegurarSala(codigo);
  } catch (err) {
    console.error(err);
    throw new Error('No se pudo crear la sala');
  }

  const token = crypto.randomBytes(24).toString('base64url');

  try {
    const registrada = await registrarSalaActiva({
      codigo,
      idAgencia,
      token,
      hostKey
    });
    if (!registrada) throw new Error('Código de sala duplicado');
    await almacen.crear(codigo, {
      nombre: String(nombre).trim().slice(0, 60),
      passwordHash: password ? await hashClave(password) : null,
      hostHash: await hashClave(hostKey),
      salaEspera: salaEspera === true,
      creada: Date.now()
    });
  } catch (err) {
    console.error('[rooms] Error al registrar en BD:', err);
    await finalizarSalaEnVivo(codigo).catch(() => {});
    throw new Error('No se pudo registrar la sala en base de datos');
  }

  await registrarAuditoria({
    codigoSala: codigo,
    tipoEvento: 'SALA_CREADA',
    detalle: { nombreSala: String(nombre).trim().slice(0, 60), protegida: !!password, salaEspera: salaEspera === true },
    ipOrigen: ip
  });

  return { room: codigo, hostKey };
}

app.post('/api/rooms', async (req, res) => {
  const { nombre = '', password = '', idAgencia, apiKeyAgencia, salaEspera = false } = req.body || {};
  const claveCrear = 'crear:' + req.ip;
  if (bloqueado(claveCrear)) {
    return res.status(429).json({ error: 'Demasiados intentos, espera unos minutos' });
  }
  let ag;
  try {
    ag = await resolverAgencia(idAgencia, apiKeyAgencia);
  } catch (err) {
    console.error('[rooms] Error validando agencia:', err.message);
    return res.status(503).json({ error: 'No se pudo validar la agencia' });
  }
  if (!ag.ok) {
    if (ag.status === 401 || ag.status === 403) registrarFallo(claveCrear);
    return res.status(ag.status).json({ error: ag.error });
  }

  try {
    res.json(await crearSala({ idAgencia: ag.idAgencia, nombre, password, salaEspera, ip: req.ip }));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/rooms/:codigo/info', asincrono(async (req, res) => {
  const sala = FORMATO_SALA.test(req.params.codigo) && await almacen.obtener(req.params.codigo);
  if (!sala) return res.status(404).json({ error: 'Sala no encontrada' });
  res.json({ nombre: sala.nombre, protegida: !!sala.passwordHash, salaEspera: !!sala.salaEspera });
}));

app.post('/token', asincrono(async (req, res) => {
  const { room = '', name = 'Invitado', password = '', hostKey = '', clientId = '' } = req.body || {};
  const sala = FORMATO_SALA.test(room) && await almacen.obtener(room);
  if (!sala) {
    return res.status(404).json({ error: 'Sala no encontrada' });
  }

  const esHost = !!hostKey && (await claveValida(hostKey, sala.hostHash));
  if (!esHost && sala.passwordHash) {
    const clave = req.ip + room;
    if (bloqueado(clave)) {
      return res.status(429).json({ error: 'Demasiados intentos, espera unos minutos' });
    }
    if (!(await claveValida(password, sala.passwordHash))) {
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

  if (sala.salaEspera && !esHost && !dispositivos.has(room + ':' + clientId)) {
    const ahora = Date.now();
    const enEspera = [...solicitudes.values()].filter((s) => s.room === room && s.estado === 'pendiente' && ahora - s.actividad < ESPERA_ACTIVA).length;
    if (enEspera >= MAX_ESPERA_POR_SALA) {
      return res.status(429).json({ error: 'Hay demasiadas personas esperando, intenta más tarde' });
    }
    const solicitudId = crypto.randomUUID();
    solicitudes.set(solicitudId, {
      room,
      clientId,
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

  res.json({
    token: await emitirToken(room, name, esHost, clientId),
    sfuToken: emitirTokenSfu(room)
  });
}));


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
    const token = await emitirToken(solicitud.room, solicitud.nombre, false, solicitud.clientId);
    solicitudes.delete(req.params.solicitudId);
    res.json({ estado: 'admitido', token, sfuToken: emitirTokenSfu(solicitud.room) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo preparar la sala' });
  }
});

const exigirAnfitrion = asincrono(async (req, res, next) => {
  const sala = FORMATO_SALA.test(req.params.codigo) && await almacen.obtener(req.params.codigo);
  const hostKey = req.body && req.body.hostKey;
  if (!sala || !hostKey || !(await claveValida(hostKey, sala.hostHash))) {
    registrarAuditoria({
      codigoSala: req.params.codigo,
      tipoEvento: 'ACCESO_HOST_DENEGADO',
      detalle: { ruta: req.path },
      ipOrigen: req.ip
    });
    return res.status(403).json({ error: 'No eres el anfitrión de esta sala' });
  }
  next();
});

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
    silenciarEnSala(req.params.codigo, { identity, excepto });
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
    expulsarDeSala(req.params.codigo, identidadExpulsada);
    for (const [clave, d] of dispositivos) {
      if (d.identity === identidadExpulsada) dispositivos.delete(clave);
    }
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
    await finalizarSalaEnVivo(codigo);
    await almacen.eliminar(codigo);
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

const R2_ACTIVO = ['R2_ENDPOINT', 'R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'R2_BUCKET'].every((k) => process.env[k]);
const MAX_GRABACION_BYTES = (Number(process.env.R2_MAX_MB) || 100) * 1024 * 1024;
let clienteR2 = null;

async function subirObjetoR2(clave, cuerpo, tamano) {
  const { S3Client, PutObjectCommand } = require('@aws-sdk/client-s3');
  if (!clienteR2) {
    clienteR2 = new S3Client({
      region: 'auto',
      endpoint: process.env.R2_ENDPOINT,
      credentials: {
        accessKeyId: process.env.R2_ACCESS_KEY_ID,
        secretAccessKey: process.env.R2_SECRET_ACCESS_KEY
      },
      requestChecksumCalculation: 'WHEN_REQUIRED',
      responseChecksumValidation: 'WHEN_REQUIRED'
    });
  }
  await clienteR2.send(new PutObjectCommand({
    Bucket: process.env.R2_BUCKET,
    Key: clave,
    Body: cuerpo,
    ContentLength: tamano,
    ContentType: 'video/webm'
  }));
}

app.get('/api/grabaciones/config', (req, res) => {
  res.json({ nube: R2_ACTIVO, maxBytes: MAX_GRABACION_BYTES });
});

app.post('/api/rooms/:codigo/grabacion-subir', asincrono(async (req, res) => {
  const codigo = req.params.codigo;
  const rechazar = (status, error) => {
    res.set('Connection', 'close');
    return res.status(status).json({ error });
  };
  if (!R2_ACTIVO) return rechazar(501, 'El almacenamiento en la nube no está configurado');

  const hostKey = String(req.headers['x-host-key'] || '');
  const archivo = String(req.query.archivo || '');
  if (!FORMATO_SALA.test(codigo) || !(await validarHostKeySala(codigo, hostKey))) {
    await registrarAuditoria({ codigoSala: codigo, tipoEvento: 'ACCESO_HOST_DENEGADO', detalle: { ruta: 'grabacion-subir' }, ipOrigen: req.ip });
    return rechazar(403, 'No eres el anfitrión de esta sala');
  }
  if (!/^[\w.-]{1,150}$/.test(archivo)) return rechazar(400, 'Nombre de archivo inválido');

  const tamano = Number(req.headers['content-length']);
  if (!Number.isFinite(tamano) || tamano <= 0) return rechazar(411, 'Falta el tamaño de la grabación');
  if (tamano > MAX_GRABACION_BYTES) return rechazar(413, 'La grabación excede el tamaño permitido');

  const clave = `grabaciones/${codigo}/${archivo}`;
  await subirObjetoR2(clave, req, tamano);
  await registrarGrabacionNube({
    codigo,
    ubicacion: `r2://${process.env.R2_BUCKET}/${clave}`,
    duracionSegundos: req.query.duracionSegundos
  });
  await registrarAuditoria({ codigoSala: codigo, tipoEvento: 'GRABACION_NUBE_COMPLETADA', detalle: { archivo, bytes: tamano }, ipOrigen: req.ip });
  res.json({ ok: true });
}));

const SESION_AGENCIA_TTL = 8 * 60 * 60 * 1000;
const HISTORIAL_POR_PAGINA = 10;
const sesionesAgencia = new Map();

const exigirAgencia = asincrono(async (req, res, next) => {
  const token = String(req.headers.authorization || '').replace(/^Bearer /, '');
  const sesion = sesionesAgencia.get(token);
  if (!sesion || sesion.expira < Date.now()) {
    sesionesAgencia.delete(token);
    return res.status(401).json({ error: 'Tu sesión expiró, vuelve a entrar' });
  }
  const agencia = await datosAgencia(sesion.idAgencia);
  if (!agencia || !agencia.activa || agencia.huella !== sesion.huella) {
    sesionesAgencia.delete(token);
    return res.status(401).json({ error: 'Tu acceso cambió, vuelve a entrar' });
  }
  req.agencia = agencia;
  req.tokenAgencia = token;
  res.set('Cache-Control', 'no-store');
  next();
});

app.get('/agencia', (req, res) => res.sendFile(path.join(__dirname, 'public/agencia.html')));

app.post('/api/agencia/login', asincrono(async (req, res) => {
  const { idAgencia, password } = req.body || {};
  const clave = 'agencia:' + req.ip;
  if (bloqueado(clave)) {
    return res.status(429).json({ error: 'Demasiados intentos, espera unos minutos' });
  }
  if (typeof idAgencia !== 'string' || !idAgencia.trim() || typeof password !== 'string' || !password) {
    return res.status(400).json({ error: 'Escribe tu id de agencia y contraseña' });
  }
  const ag = await resolverAgencia(idAgencia.trim(), password, { omitirLimite: true });
  if (!ag.ok) {
    registrarFallo(clave);
    return res.status(ag.status).json({ error: ag.error });
  }
  const datos = await datosAgencia(ag.idAgencia);
  for (const [t, s] of sesionesAgencia) {
    if (s.expira < Date.now()) sesionesAgencia.delete(t);
  }
  const token = crypto.randomBytes(32).toString('base64url');
  sesionesAgencia.set(token, { idAgencia: datos.idAgencia, huella: datos.huella, expira: Date.now() + SESION_AGENCIA_TTL });
  res.json({ token });
}));

app.post('/api/agencia/logout', exigirAgencia, (req, res) => {
  sesionesAgencia.delete(req.tokenAgencia);
  res.json({ ok: true });
});

app.get('/api/agencia/panel', exigirAgencia, asincrono(async (req, res) => {
  const { idAgencia, nombre, limite } = req.agencia;
  const [usados, activas] = await Promise.all([minutosDelMes(idAgencia), salasDeAgencia(idAgencia)]);
  const salas = await Promise.all(activas.map(async (s) => {
    if (!nombresSala.has(s.codigo)) {
      const info = await almacen.obtener(s.codigo);
      nombresSala.set(s.codigo, info ? info.nombre : '');
    }
    return { ...s, nombre: nombresSala.get(s.codigo) };
  }));
  res.json({ nombre, limite, usados, salas });
}));

app.get('/api/agencia/historial', exigirAgencia, asincrono(async (req, res) => {
  const filas = await historialDeAgencia(req.agencia.idAgencia);
  const paginas = Math.max(1, Math.ceil(filas.length / HISTORIAL_POR_PAGINA));
  const pagina = Math.min(paginas, Math.max(1, parseInt(req.query.pagina, 10) || 1));
  const inicio = (pagina - 1) * HISTORIAL_POR_PAGINA;
  res.json({
    total: filas.length,
    pagina,
    paginas,
    filas: filas.slice(inicio, inicio + HISTORIAL_POR_PAGINA).map(({ codigo, nombreSala, fecha, segundos, motivo }) => ({ codigo, nombreSala, fecha, segundos, motivo }))
  });
}));

app.get('/api/agencia/historial.csv', exigirAgencia, asincrono(async (req, res) => {
  res.attachment('historial.csv');
  res.send(await historialAgenciaCSV(req.agencia.idAgencia));
}));

app.post('/api/agencia/salas', exigirAgencia, asincrono(async (req, res) => {
  const { idAgencia, limite } = req.agencia;
  const { nombre, password, salaEspera } = req.body || {};
  if (limite > 0 && (await minutosDelMes(idAgencia)) >= limite) {
    return res.status(403).json({ error: 'Límite mensual alcanzado' });
  }
  res.json(await crearSala({
    idAgencia,
    nombre: String(nombre || ''),
    password: String(password || '').slice(0, 100),
    salaEspera: salaEspera === true,
    ip: req.ip
  }));
}));

app.post('/api/agencia/salas/:codigo/cerrar', exigirAgencia, asincrono(async (req, res) => {
  const codigo = req.params.codigo;
  if (!FORMATO_SALA.test(codigo) || !(await cerrarSalaAgencia(req.agencia.idAgencia, codigo))) {
    return res.status(404).json({ error: 'Sala no encontrada' });
  }
  await almacen.eliminar(codigo);
  for (const [id, s] of solicitudes) {
    if (s.room === codigo) solicitudes.delete(id);
  }
  await registrarAuditoria({ codigoSala: codigo, tipoEvento: 'SALA_CERRADA_AGENCIA', ipOrigen: req.ip });
  res.json({ ok: true });
}));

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
      await finalizarSalaEnVivo(codigo).catch(() => {});
      await almacen.eliminar(codigo);
      for (const [id, s] of solicitudes) {
        if (s.room === codigo) solicitudes.delete(id);
      }
      await registrarAuditoria({ codigoSala: codigo, tipoEvento: 'SALA_EXPIRADA_4H' });
    }
    await almacen.limpiarExpiradas(4 * 60 * 60 * 1000);
    await limpiarSesionesAdminExpiradas();
  } catch (err) {
    console.error('[mantenimiento]', err.message);
  }
}

const timerMant = setInterval(mantenimiento, 5 * 60 * 1000);
mantenimiento();

const PORT = process.env.PORT || 3000;
const server = http.createServer(app);
adjuntarWebSocket(server);
server.keepAliveTimeout = 65 * 1000;
server.headersTimeout = 66 * 1000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});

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
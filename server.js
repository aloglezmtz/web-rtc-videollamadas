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
const almacen = require('./almacen');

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

// Montar rutas de TiDB/Webhook ANTES de express.json() global
const { router: roomsRouter, registrarSalaActiva } = require('./routes/rooms');
app.use('/api/rooms', roomsRouter);

app.use(express.json());
app.use(express.static('public'));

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

// Crear nueva reunión y registrarla cifrada en TiDB Cloud
app.post('/api/rooms', async (req, res) => {
  const { nombre = '', password = '', idAgencia } = req.body || {};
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
      idAgencia: String(idAgencia || process.env.DEFAULT_ID_AGENCIA || 'agencia-default'),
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
    creada: Date.now()
  });

  res.json({ room: codigo, hostKey });
});

app.get('/api/rooms/:codigo/info', (req, res) => {
  const sala = FORMATO_SALA.test(req.params.codigo) && almacen.obtener(req.params.codigo);
  if (!sala) return res.status(404).json({ error: 'Sala no encontrada' });
  res.json({ nombre: sala.nombre, protegida: !!sala.passwordHash });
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
      return res.status(401).json({ error: 'Contraseña incorrecta' });
    }
  }

  try {
    await asegurarSala(room);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'No se pudo preparar la sala' });
  }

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

  res.json({ token: await token.toJwt(), url: URL_CLIENTE });
});

function exigirAnfitrion(req, res, next) {
  const sala = FORMATO_SALA.test(req.params.codigo) && almacen.obtener(req.params.codigo);
  const hostKey = req.body && req.body.hostKey;
  if (!sala || !hostKey || !claveValida(hostKey, sala.hostHash)) {
    return res.status(403).json({ error: 'No eres el anfitrión de esta sala' });
  }
  next();
}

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
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo silenciar' });
  }
});

app.post('/api/rooms/:codigo/expulsar', exigirAnfitrion, async (req, res) => {
  try {
    await salas.removeParticipant(req.params.codigo, String(req.body.identity || ''));
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo expulsar al participante' });
  }
});

app.post('/api/rooms/:codigo/finalizar', exigirAnfitrion, async (req, res) => {
  try {
    await salas.deleteRoom(req.params.codigo);
    if (typeof almacen.eliminar === 'function') almacen.eliminar(req.params.codigo);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo finalizar la reunión' });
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

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});

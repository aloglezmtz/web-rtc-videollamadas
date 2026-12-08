'use strict';

const crypto = require('crypto');
const { promisify } = require('util');
const { pool, encrypt, decrypt } = require('./secureDb');

const scrypt = promisify(crypto.scrypt);

const A = {
  id: 'id', cif: 'id_agencia_cifrado', idx: 'id_agencia_hash', nombre: 'nombre_agencia',
  key: 'api_key_hash', activa: 'activa', limite: 'limite_minutos_mes', creada: 'creada_en',
};
const AUD = { evento: 'evento', actor: 'actor', detalle: 'detalle', ip: 'ip' };

/* ---------------- utilidades ---------------- */

const sha = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');

function igualHex(a, b) {
  const x = Buffer.from(String(a), 'hex');
  const y = Buffer.from(String(b), 'hex');
  return x.length > 0 && x.length === y.length && crypto.timingSafeEqual(x, y);
}

const igualSecreto = (a, b) => igualHex(sha(a), sha(b));

function indice(id) {
  const base = process.env.HMAC_KEY
    || crypto.createHmac('sha256', Buffer.from(process.env.ENCRYPTION_KEY, 'hex')).update('blind-index-v1').digest('hex');
  return crypto.createHmac('sha256', base).update(String(id).trim().toLowerCase()).digest('hex');
}

const DUMMY = 'a'.repeat(32) + ':' + '0'.repeat(64);

async function hashPassword(p) {
  const sal = crypto.randomBytes(16).toString('hex');
  return `${sal}:${(await scrypt(String(p), sal, 32)).toString('hex')}`;
}

async function passwordValida(p, guardado) {
  const [sal, hash] = String(guardado || '').split(':');
  const calc = await scrypt(String(p), sal || 'x', 32);
  const esperado = Buffer.from(hash || '', 'hex');
  return esperado.length === 32 && crypto.timingSafeEqual(calc, esperado);
}

const DUMMY_AG = '0'.repeat(16) + ':' + '0'.repeat(32);

async function hashAgencia(p) {
  const sal = crypto.randomBytes(8).toString('hex');
  return `${sal}:${(await scrypt(String(p), sal, 16)).toString('hex')}`;
}

async function passwordAgenciaValida(p, guardado) {
  const [sal, hash] = String(guardado || DUMMY_AG).split(':');
  const calc = await scrypt(String(p ?? ''), sal || 'x', 16);
  const esperado = Buffer.from(hash || '', 'hex');
  return !!guardado && esperado.length === 16 && crypto.timingSafeEqual(calc, esperado);
}

/* ---------------- auditoría ---------------- */

async function auditar(evento, actor, detalle, ip) {
  try {
    await pool.execute(
      `INSERT INTO auditoria_eventos (${AUD.evento}, ${AUD.actor}, ${AUD.detalle}, ${AUD.ip}) VALUES (?, ?, ?, ?)`,
      [evento, String(actor || 'desconocido').slice(0, 64), JSON.stringify(detalle || {}), ip || null]
    );
  } catch (err) {
    console.warn('[auditoria] no se pudo registrar:', err.message);
  }
}

/* ---------------- administradores y sesiones ---------------- */

async function login(usuario, password) {
  const [r] = await pool.execute(
    'SELECT id, password_hash, activo FROM admin_usuarios WHERE usuario = ?',
    [String(usuario).slice(0, 64)]
  );
  const u = r[0];
  const ok = await passwordValida(password, u ? u.password_hash : DUMMY);
  if (!u || !ok || !u.activo) return null;

  const token = crypto.randomBytes(32).toString('hex');
  await pool.execute('DELETE FROM admin_sesiones WHERE expira_en < NOW()');
  await pool.execute(
    'INSERT INTO admin_sesiones (token_hash, usuario_id, expira_en) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 8 HOUR))',
    [sha(token), u.id]
  );
  await pool.execute('UPDATE admin_usuarios SET ultimo_acceso = NOW() WHERE id = ?', [u.id]);
  return token;
}

async function sesion(token) {
  const [r] = await pool.execute(
    `SELECT u.usuario FROM admin_sesiones s JOIN admin_usuarios u ON u.id = s.usuario_id
      WHERE s.token_hash = ? AND s.expira_en > NOW() AND u.activo = 1`,
    [sha(token)]
  );
  return r[0] ? r[0].usuario : null;
}

const cerrarSesion = (token) => pool.execute('DELETE FROM admin_sesiones WHERE token_hash = ?', [sha(token)]);

async function crearUsuario(usuario, password) {
  if (!/^[A-Za-z0-9._-]{3,64}$/.test(usuario || '')) return { error: 'Usuario: 3 a 64 caracteres (letras, números, . _ -)' };
  if (typeof password !== 'string' || password.length < 10) return { error: 'La contraseña debe tener al menos 10 caracteres' };
  try {
    await pool.execute('INSERT INTO admin_usuarios (usuario, password_hash) VALUES (?, ?)', [usuario, await hashPassword(password)]);
    return { ok: true };
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return { error: 'Ese usuario ya existe', status: 409 };
    throw err;
  }
}

async function listarUsuarios() {
  const [r] = await pool.query('SELECT id, usuario, activo, creado_en, ultimo_acceso FROM admin_usuarios ORDER BY id DESC');
  return r;
}

/* ---------------- cálculo de minutos consumidos ---------------- */

async function minutosPorAgencia() {
  const mapa = new Map();
  try {
    const [rows] = await pool.query(
      `SELECT id_agencia_cifrado, duracion_segundos
         FROM historial_llamadas
        WHERE MONTH(creada_en) = MONTH(NOW()) AND YEAR(creada_en) = YEAR(NOW())`
    );
    for (const row of rows) {
      const idAg = seguro(row.id_agencia_cifrado);
      if (!idAg || idAg === '[ilegible]') continue;
      const seg = Number(row.duracion_segundos) || 0;
      mapa.set(idAg, (mapa.get(idAg) || 0) + Math.ceil(seg / 60));
    }
  } catch (err) {
    console.warn('[adminDb] No se pudieron calcular minutos:', err.message);
  }
  return mapa;
}

/* ---------------- agencias ---------------- */

async function registrarAgencia({ idAgencia, nombre, password, limiteMinutos = 1000 }) {
  const id = String(idAgencia).trim();
  const [dup] = await pool.execute(`SELECT 1 FROM agencias WHERE ${A.idx} = ?`, [indice(id)]);
  if (dup.length) return false;
  const limite = Math.max(0, parseInt(limiteMinutos, 10) || 1000);
  await pool.execute(
    `INSERT INTO agencias (${A.cif}, ${A.idx}, ${A.nombre}, ${A.key}, ${A.activa}, ${A.limite}) VALUES (?, ?, ?, ?, 1, ?)`,
    [encrypt(id), indice(id), String(nombre).trim().slice(0, 120), await hashAgencia(password), limite]
  );
  return true;
}

async function listarAgencias() {
  const [r] = await pool.query(
    `SELECT CAST(${A.id} AS CHAR) AS id, ${A.cif} AS cif, ${A.nombre} AS nombre,
            ${A.activa} AS activa, ${A.limite} AS limite_minutos_mes, ${A.creada} AS creada_en
       FROM agencias ORDER BY ${A.id} DESC`
  );
  const consumo = await minutosPorAgencia();
  return r.map(({ cif, activa, limite_minutos_mes, ...resto }) => {
    const idAgencia = seguro(cif);
    const usados = consumo.get(idAgencia) || 0;
    const limite = Number(limite_minutos_mes) || 0;
    return {
      ...resto,
      idAgencia,
      activa: Boolean(activa),
      minutos_usados: usados,
      limite_minutos_mes: limite,
      minutos_restantes: Math.max(0, limite - usados),
    };
  });
}

async function cambiarEstadoAgencia(id, activa) {
  const [r] = await pool.execute(`UPDATE agencias SET ${A.activa} = ? WHERE ${A.id} = ?`, [activa ? 1 : 0, String(id)]);
  return r.affectedRows === 1;
}

async function cambiarPasswordAgencia(id, password) {
  const [r] = await pool.execute(`UPDATE agencias SET ${A.key} = ? WHERE ${A.id} = ?`, [await hashAgencia(password), String(id)]);
  return r.affectedRows === 1;
}

async function resolverAgencia(idAgencia, apiKey) {
  if (!idAgencia) {
    if (process.env.REQUIRE_AGENCIA === 'true') return { ok: false, status: 401, error: 'Se requiere idAgencia y contraseña de agencia' };
    return { ok: true, idAgencia: process.env.DEFAULT_ID_AGENCIA || 'agencia-default' };
  }
  const [r] = await pool.execute(
    `SELECT ${A.key} AS k, ${A.activa} AS activa, ${A.limite} AS limite FROM agencias WHERE ${A.idx} = ?`,
    [indice(idAgencia)]
  );
  const ag = r[0];
  const passOk = await passwordAgenciaValida(typeof apiKey === 'string' ? apiKey : '', ag ? ag.k : null);
  if (!ag || !passOk) return { ok: false, status: 401, error: 'Agencia o contraseña inválida' };
  if (!ag.activa) return { ok: false, status: 403, error: 'La agencia está inactiva' };

  const idLimpio = String(idAgencia).trim();
  const limite = Number(ag.limite) || 0;
  if (limite > 0) {
    const consumo = await minutosPorAgencia();
    const usados = consumo.get(idLimpio) || 0;
    if (usados >= limite) {
      return { ok: false, status: 403, error: `Límite mensual alcanzado (${usados}/${limite} min)` };
    }
  }
  return { ok: true, idAgencia: idLimpio };
}

/* ---------------- consultas de lectura ---------------- */

function seguro(valor) {
  try { return valor ? decrypt(valor) : null; } catch { return '[ilegible]'; }
}

function limpiar(row) {
  const o = {};
  for (const [k, v] of Object.entries(row)) {
    if (/token|host_key|password|api_key|_hash$/.test(k)) continue;
    if (k.endsWith('_cifrado')) o[k.slice(0, -8)] = seguro(v);
    else if (k === 'participantes' && typeof v === 'string') { try { o[k] = JSON.parse(v); } catch { o[k] = []; } }
    else o[k] = v;
  }
  return o;
}

async function listar(tabla, filtro, limit, offset) {
  const w = [], p = [];
  for (const [col, val] of Object.entries(filtro)) if (val) { w.push(`${col} = ?`); p.push(String(val).slice(0, 120)); }
  const [rows] = await pool.query(
    `SELECT * FROM ${tabla}${w.length ? ' WHERE ' + w.join(' AND ') : ''} ORDER BY id DESC LIMIT ? OFFSET ?`,
    [...p, limit, offset]
  );
  return rows.map(limpiar);
}

async function salasActivas() {
  const [rows] = await pool.query(
    `SELECT codigo_sala, id_agencia_cifrado, participantes, creada_en,
            GREATEST(0, TIMESTAMPDIFF(SECOND, creada_en, NOW())) AS duracion_segundos
       FROM salas_activas ORDER BY creada_en DESC`
  );
  return rows.map(limpiar);
}

const historial = (f, l, o) => listar('historial_llamadas', { codigo_sala: f.codigo }, l, o);
const participantes = (f, l, o) => listar('participantes_sesion', { codigo_sala: f.codigo }, l, o);
const auditoria = (f, l, o) => listar('auditoria_eventos', { [AUD.evento]: f.evento }, l, o);

module.exports = {
  igualSecreto, auditar, login, sesion, cerrarSesion, crearUsuario, listarUsuarios,
  registrarAgencia, listarAgencias, cambiarEstadoAgencia, cambiarPasswordAgencia, resolverAgencia,
  salasActivas, historial, participantes, auditoria,
};

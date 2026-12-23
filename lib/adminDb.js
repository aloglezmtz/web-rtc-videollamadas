'use strict';

const crypto = require('crypto');
const { promisify } = require('util');
const { pool, encrypt, decrypt, archivarYBorrarSala, expirarSalasViejas } = require('./secureDb');
const { finalizarSalaEnVivo } = require('./cloudflareRealtime');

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
    `SELECT CAST(u.id AS CHAR) AS id, u.usuario
       FROM admin_sesiones s JOIN admin_usuarios u ON u.id = s.usuario_id
      WHERE s.token_hash = ? AND s.expira_en > NOW() AND u.activo = 1`,
    [sha(token)]
  );
  return r[0] || null;
}

const cerrarSesion = (token) => pool.execute('DELETE FROM admin_sesiones WHERE token_hash = ?', [sha(token)]);

async function crearUsuario(usuario, password) {
  if (!/^[A-Za-z0-9._-]{3,64}$/.test(usuario || '')) return { error: 'Usuario: 3 a 64 caracteres (letras, números, . _ -)' };
  if (typeof password !== 'string' || password.length < 10) return { error: 'La contraseña debe tener al menos 10 caracteres' };
  try {
    const [[{ sig }]] = await pool.query('SELECT COALESCE(MAX(id), 0) + 1 AS sig FROM admin_usuarios');
    await pool.execute(
      'INSERT INTO admin_usuarios (id, usuario, password_hash) VALUES (?, ?, ?)',
      [sig, usuario, await hashPassword(password)]
    );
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


async function editarUsuario(id, { usuario, password }) {
  const [r] = await pool.query('SELECT id, usuario FROM admin_usuarios WHERE id = ?', [String(id)]);
  const u = r[0];
  if (!u) return { error: 'Administrador no encontrado', status: 404 };

  const sets = [];
  const params = [];

  if (usuario && usuario.trim() && usuario.trim() !== u.usuario) {
    if (!/^[A-Za-z0-9._-]{3,64}$/.test(usuario.trim())) {
      return { error: 'Usuario: 3 a 64 caracteres (letras, números, . _ -)' };
    }
    sets.push('usuario = ?');
    params.push(usuario.trim());
  }

  if (password) {
    if (typeof password !== 'string' || password.length < 10) {
      return { error: 'La contraseña debe tener al menos 10 caracteres' };
    }
    sets.push('password_hash = ?');
    params.push(await hashPassword(password));
  }

  if (!sets.length) return { error: 'No hay cambios para guardar' };

  params.push(u.id);
  try {
    await pool.execute(`UPDATE admin_usuarios SET ${sets.join(', ')} WHERE id = ?`, params);
    return { ok: true, usuario: usuario ? usuario.trim() : u.usuario };
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return { error: 'Ese nombre de usuario ya existe', status: 409 };
    throw err;
  }
}

async function eliminarUsuario(id, actorActual) {
  const [r] = await pool.query('SELECT id, usuario FROM admin_usuarios WHERE id = ?', [String(id)]);
  const u = r[0];
  if (!u) return { error: 'Administrador no encontrado', status: 404 };
  if (String(u.id) === '1') return { error: 'No se puede eliminar al administrador principal', status: 403 };
  if (u.usuario === actorActual) return { error: 'No puedes eliminar tu propia cuenta activa', status: 403 };
  await pool.execute('DELETE FROM admin_sesiones WHERE usuario_id = ?', [u.id]);
  await pool.execute('DELETE FROM admin_usuarios WHERE id = ?', [u.id]);
  return { ok: true, usuario: u.usuario };
}


/* ---------------- cálculo de minutos consumidos ---------------- */

async function minutosPorAgencia() {
  const mapa = new Map();
  try {
    const [rows] = await pool.query('SELECT * FROM historial_llamadas');
    const ahora = new Date();
    const mesActual = ahora.getUTCMonth();
    const anioActual = ahora.getUTCFullYear();

    for (const row of rows) {
      const fVal = row.finalizada_en || row.terminada_en || row.cerrada_en || row.creada_en || row.creado_en || row.fecha;
      if (fVal) {
        const d = new Date(String(fVal).replace(' ', 'T') + (String(fVal).endsWith('Z') ? '' : 'Z'));
        if (!isNaN(d) && (d.getUTCMonth() !== mesActual || d.getUTCFullYear() !== anioActual)) continue;
      }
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
  const [[{ sig }]] = await pool.query(`SELECT COALESCE(MAX(${A.id}), 0) + 1 AS sig FROM agencias`);
  await pool.execute(
    `INSERT INTO agencias (${A.id}, ${A.cif}, ${A.idx}, ${A.nombre}, ${A.key}, ${A.activa}, ${A.limite}) VALUES (?, ?, ?, ?, ?, 1, ?)`,
    [sig, encrypt(id), indice(id), String(nombre).trim().slice(0, 120), await hashAgencia(password), limite]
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

async function editarAgencia(id, { idAgencia, nombre, limiteMinutos, password }) {
  const [r] = await pool.query(
    `SELECT ${A.id} AS id, ${A.cif} AS cif, ${A.nombre} AS nombre FROM agencias WHERE ${A.id} = ?`,
    [String(id)]
  );
  const ag = r[0];
  if (!ag) return { error: 'Agencia no encontrada', status: 404 };

  const sets = [];
  const params = [];

  if (idAgencia !== undefined && String(idAgencia).trim()) {
    const nuevoId = String(idAgencia).trim();
    if (!/^[A-Za-z0-9._-]{2,64}$/.test(nuevoId)) {
      return { error: 'idAgencia: 2 a 64 caracteres (letras, números, . _ -)' };
    }
    const [dup] = await pool.execute(
      `SELECT 1 FROM agencias WHERE ${A.idx} = ? AND ${A.id} <> ?`,
      [indice(nuevoId), ag.id]
    );
    if (dup.length) return { error: 'Ese Id de agencia ya está en uso', status: 409 };
    sets.push(`${A.cif} = ?`, `${A.idx} = ?`);
    params.push(encrypt(nuevoId), indice(nuevoId));
  }

  if (nombre !== undefined && String(nombre).trim()) {
    sets.push(`${A.nombre} = ?`);
    params.push(String(nombre).trim().slice(0, 120));
  }

  if (limiteMinutos !== undefined && limiteMinutos !== '') {
    const limite = Math.max(0, parseInt(limiteMinutos, 10) || 0);
    sets.push(`${A.limite} = ?`);
    params.push(limite);
  }

  if (password) {
    if (typeof password !== 'string' || password.length < 6 || password.length > 100) {
      return { error: 'La contraseña debe tener entre 6 y 100 caracteres' };
    }
    sets.push(`${A.key} = ?`);
    params.push(await hashAgencia(password));
  }

  if (!sets.length) return { error: 'No hay cambios para guardar' };

  params.push(ag.id);
  await pool.execute(`UPDATE agencias SET ${sets.join(', ')} WHERE ${A.id} = ?`, params);
  return { ok: true, idAgencia: idAgencia ? String(idAgencia).trim() : seguro(ag.cif) };
}

async function eliminarAgencia(id) {
  const [r] = await pool.query(
    `SELECT ${A.id} AS id, ${A.cif} AS cif, ${A.nombre} AS nombre FROM agencias WHERE ${A.id} = ?`,
    [String(id)]
  );
  const ag = r[0];
  if (!ag) return { error: 'Agencia no encontrada', status: 404 };
  await pool.execute(`DELETE FROM agencias WHERE ${A.id} = ?`, [ag.id]);
  return { ok: true, idAgencia: seguro(ag.cif), nombre: ag.nombre };
}


async function resolverAgencia(idAgencia, apiKey, { omitirLimite = false } = {}) {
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
  if (limite > 0 && !omitirLimite) {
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
  // Archiva y limpia salas despues de 4 horas
  try {
    await expirarSalasViejas(4);
  } catch {}

  const [rows] = await pool.query(
    `SELECT codigo_sala, id_agencia_cifrado, participantes, creada_en,
            GREATEST(0, TIMESTAMPDIFF(SECOND, creada_en, NOW())) AS duracion_segundos
       FROM salas_activas ORDER BY creada_en DESC`
  );
  return rows.map(limpiar);
}

async function cerrarSalaAdmin(codigo) {
  const c = String(codigo);
  await finalizarSalaEnVivo(c).catch(() => {});
  return archivarYBorrarSala(c, 'cerrada_por_admin');
}

const historial = (f, l, o) => listar('historial_llamadas', { codigo_sala: f.codigo }, l, o);
const participantes = (f, l, o) => listar('participantes_sesion', { codigo_sala: f.codigo }, l, o);
async function auditoria(f, l, o) {
  const w = [], p = [];
  if (f.evento) {
    w.push('(evento LIKE ? OR tipo_evento LIKE ?)');
    const pat = `%${String(f.evento).slice(0, 120)}%`;
    p.push(pat, pat);
  }
  const [rows] = await pool.query(
    `SELECT * FROM auditoria_eventos${w.length ? ' WHERE ' + w.join(' AND ') : ''} ORDER BY id DESC LIMIT ? OFFSET ?`,
    [...p, l, o]
  );
  return rows.map((r) => {
    const limpio = limpiar(r);
    let det = limpio.detalle;
    if (typeof det === 'string') { try { det = JSON.parse(det); } catch {} }
    return {
      fecha: limpio.registrado_en || limpio.creado_en || limpio.fecha || null,
      evento: limpio.evento || limpio.tipo_evento || '—',
      actor: limpio.actor || 'sistema',
      detalle: det && typeof det === 'object'
        ? Object.entries(det).map(([k, v]) => `${k}: ${v}`).join(' · ') || '—'
        : (det || '—'),
      ip: limpio.ip || limpio.ip_origen || '—',
    };
  });
}

/* ---------------- exportación CSV ---------------- */

function celdaCSV(v) {
  if (v == null) return '';
  let s = String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // Evita inyección de fórmulas en Excel
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function construirCSV(encabezados, filas) {
  const lineas = [encabezados, ...filas];
  return '\uFEFF' + lineas.map((l) => l.map(celdaCSV).join(',')).join('\r\n') + '\r\n';
}

async function exportarAgenciasCSV() {
  const agencias = await listarAgencias();
  const filas = agencias.map((a) => [
    a.id,
    a.idAgencia,
    a.nombre,
    a.activa ? 'Activa' : 'Inactiva',
    a.minutos_usados,
    a.limite_minutos_mes,
    a.minutos_restantes,
    a.creada_en || '',
  ]);
  return construirCSV(
    ['ID', 'Id Agencia', 'Nombre', 'Estado', 'Minutos usados (mes)', 'Límite mensual', 'Minutos restantes', 'Creada en'],
    filas
  );
}

async function exportarConsumoCSV({ anio = null } = {}) {
  const [rows] = await pool.query('SELECT * FROM historial_llamadas');
  const agencias = await listarAgencias();
  const nombres = new Map(agencias.map((a) => [a.idAgencia, a.nombre]));

  const acumulado = new Map();
  for (const row of rows) {
    const fVal = row.iniciada_en || row.finalizada_en || row.terminada_en || row.cerrada_en || row.creada_en || row.creado_en || row.fecha;
    let mes = 'sin fecha';
    if (fVal) {
      const iso = String(fVal).replace(' ', 'T');
      const d = new Date(/[Z+-]\d*:?\d*$/.test(iso) ? iso : iso + 'Z');
      if (!isNaN(d)) {
        if (anio && d.getUTCFullYear() !== anio) continue;
        mes = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
      }
    } else if (anio) {
      continue;
    }

    const idAgencia = seguro(row.id_agencia_cifrado) || '(sin agencia)';
    const clave = `${mes}|${idAgencia}`;
    const item = acumulado.get(clave) || { mes, idAgencia, llamadas: 0, segundos: 0 };
    item.llamadas++;
    item.segundos += Number(row.duracion_segundos) || 0;
    acumulado.set(clave, item);
  }

  const filas = [...acumulado.values()]
    .sort((x, y) => y.mes.localeCompare(x.mes) || x.idAgencia.localeCompare(y.idAgencia))
    .map((a) => [
      a.mes,
      a.idAgencia,
      nombres.get(a.idAgencia) || '',
      a.llamadas,
      Math.ceil(a.segundos / 60),
      (a.segundos / 60).toFixed(2),
    ]);

  return construirCSV(
    ['Mes', 'Id agencia', 'Agencia', 'Llamadas', 'Minutos facturables (redondeados)', 'Minutos exactos'],
    filas
  );
}

async function exportarHistorialCSV({ anio = null, mes = null, codigo = '' } = {}) {
  const w = [], p = [];
  if (codigo) {
    w.push('codigo_sala = ?');
    p.push(codigo);
  }
  const [rows] = await pool.query(
    `SELECT * FROM historial_llamadas${w.length ? ' WHERE ' + w.join(' AND ') : ''} ORDER BY id DESC`,
    p
  );

  const filtradas = rows.filter((row) => {
    if (!anio && !mes) return true;
    const fVal = row.iniciada_en || row.finalizada_en || row.terminada_en || row.cerrada_en || row.creada_en || row.creado_en || row.fecha;
    if (!fVal) return false;
    const iso = String(fVal).replace(' ', 'T');
    const d = new Date(/[Z+-]\d*:?\d*$/.test(iso) ? iso : iso + 'Z');
    if (isNaN(d)) return false;
    if (anio && d.getUTCFullYear() !== anio) return false;
    if (mes && (d.getUTCMonth() + 1) !== mes) return false;
    return true;
  });

  const filas = filtradas.map((r) => {
    const limpio = limpiar(r);
    const fecha = limpio.iniciada_en || limpio.finalizada_en || limpio.terminada_en || limpio.creada_en || limpio.fecha || '';
    const seg = Number(limpio.duracion_segundos) || 0;
    return [
      limpio.id || '',
      limpio.codigo_sala || '',
      limpio.id_agencia || '',
      fecha,
      seg,
      (seg / 60).toFixed(2),
      limpio.motivo_cierre || limpio.estado || '',
    ];
  });

  return construirCSV(
    ['ID', 'Código sala', 'Id agencia', 'Fecha', 'Duración (seg)', 'Duración (min)', 'Motivo / Estado'],
    filas
  );
}

/* ---------------- portal de agencias ---------------- */

const CACHE_HISTORIAL_MS = 60 * 1000;
let cacheHistorial = { expira: 0, datos: null };

const mismaAgencia = (a, b) => String(a || '').trim().toLowerCase() === String(b || '').trim().toLowerCase();

function aFecha(valor) {
  if (!valor) return null;
  if (valor instanceof Date) return isNaN(valor) ? null : valor;
  const iso = String(valor).replace(' ', 'T');
  const d = new Date(/(Z|[+-]\d{2}:?\d{2})$/.test(iso) ? iso : iso + 'Z');
  return isNaN(d) ? null : d;
}

function leerHistorial() {
  if (cacheHistorial.datos && cacheHistorial.expira > Date.now()) return cacheHistorial.datos;
  const datos = Promise.all([
    pool.query('SELECT * FROM historial_llamadas ORDER BY id DESC'),
    pool.query("SELECT * FROM auditoria_eventos WHERE tipo_evento = 'SALA_CREADA'").catch(() => [[]])
  ]).then(([[rows], [evRows]]) => {
    const nombres = new Map();
    for (const ev of evRows) {
      if (!ev.codigo_sala) continue;
      const crudo = ev.detalle_cifrado || ev.datos_cifrados || ev.detalle || ev.datos || '';
      if (!crudo) continue;
      try {
        const plano = seguro(crudo) || String(crudo);
        const det = typeof plano === 'object' ? plano : JSON.parse(plano);
        if (det?.nombreSala) nombres.set(ev.codigo_sala, String(det.nombreSala).trim());
      } catch {}
    }
    return rows.map((r) => {
      const codigo = r.codigo_sala || '';
      return {
        idAgencia: seguro(r.id_agencia_cifrado),
        codigo,
        nombreSala: nombres.get(codigo) || '',
        fecha: aFecha(r.iniciada_en || r.finalizada_en || r.terminada_en || r.cerrada_en || r.creada_en || r.creado_en || r.fecha),
        fechaCierre: aFecha(r.finalizada_en || r.terminada_en || r.cerrada_en || r.creada_en || r.creado_en || r.fecha),
        segundos: Number(r.duracion_segundos) || 0,
        motivo: String(r.motivo_cierre || r.estado || ''),
      };
    });
  });
  cacheHistorial = { expira: Date.now() + CACHE_HISTORIAL_MS, datos };
  datos.catch(() => { cacheHistorial = { expira: 0, datos: null }; });
  return datos;
}

async function datosAgencia(idAgencia) {
  const [r] = await pool.execute(
    `SELECT ${A.cif} AS cif, ${A.nombre} AS nombre, ${A.activa} AS activa, ${A.limite} AS limite, ${A.key} AS k
       FROM agencias WHERE ${A.idx} = ?`,
    [indice(idAgencia)]
  );
  const ag = r[0];
  if (!ag) return null;
  return {
    idAgencia: seguro(ag.cif),
    nombre: ag.nombre,
    activa: Boolean(ag.activa),
    limite: Number(ag.limite) || 0,
    huella: sha(ag.k),
  };
}

async function historialDeAgencia(idAgencia) {
  const filas = await leerHistorial();
  return filas.filter((f) => mismaAgencia(f.idAgencia, idAgencia));
}

async function minutosDelMes(idAgencia) {
  const ahora = new Date();
  return (await historialDeAgencia(idAgencia))
    .filter((f) => !f.fechaCierre || (f.fechaCierre.getUTCMonth() === ahora.getUTCMonth() && f.fechaCierre.getUTCFullYear() === ahora.getUTCFullYear()))
    .reduce((total, f) => total + Math.ceil(f.segundos / 60), 0);
}

async function salasDeAgencia(idAgencia) {
  const [rows] = await pool.query(
    `SELECT codigo_sala, id_agencia_cifrado, GREATEST(0, TIMESTAMPDIFF(SECOND, creada_en, NOW())) AS segundos
       FROM salas_activas ORDER BY creada_en DESC`
  );
  return rows
    .filter((r) => mismaAgencia(seguro(r.id_agencia_cifrado), idAgencia))
    .map((r) => ({ codigo: r.codigo_sala, segundos: Number(r.segundos) || 0 }));
}

async function cerrarSalaAgencia(idAgencia, codigo) {
  const [rows] = await pool.execute('SELECT id_agencia_cifrado FROM salas_activas WHERE codigo_sala = ?', [codigo]);
  if (!rows[0] || !mismaAgencia(seguro(rows[0].id_agencia_cifrado), idAgencia)) return false;
  await finalizarSalaEnVivo(codigo).catch(() => {});
  await archivarYBorrarSala(codigo, 'cerrada_por_agencia');
  cacheHistorial = { expira: 0, datos: null };
  return true;
}

async function historialAgenciaCSV(idAgencia) {
  const filas = (await historialDeAgencia(idAgencia)).map((f) => [
    f.nombreSala || 'Sin nombre',
    f.codigo,
    f.fecha ? f.fecha.toLocaleString('es-MX') : '',
    f.segundos,
    (f.segundos / 60).toFixed(2),
    f.motivo,
  ]);
  return construirCSV(['Nombre sala', 'Código sala', 'Fecha', 'Duración (seg)', 'Duración (min)', 'Motivo / Estado'], filas);
}

module.exports = {
  igualSecreto, auditar, login, sesion, cerrarSesion, crearUsuario, listarUsuarios, editarUsuario, eliminarUsuario,
  registrarAgencia, listarAgencias, cambiarEstadoAgencia, cambiarPasswordAgencia, editarAgencia, eliminarAgencia, resolverAgencia,
  salasActivas, cerrarSalaAdmin, historial, participantes, auditoria,
  exportarAgenciasCSV, exportarConsumoCSV, exportarHistorialCSV,
  datosAgencia, historialDeAgencia, minutosDelMes, salasDeAgencia, cerrarSalaAgencia, historialAgenciaCSV,
};


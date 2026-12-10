'use strict';

const express = require('express');
const db = require('../lib/adminDb');
const { pool, decrypt } = require('../lib/secureDb');

const router = express.Router();
router.use(express.json());

const ah = (fn) => (req, res, next) => fn(req, res).catch(next);

/* Límite de intentos fallidos por IP (10 por 10 minutos) */
const fallos = new Map();
const VENTANA = 10 * 60 * 1000;
const limitado = (ip) => { const f = fallos.get(ip); return !!f && f.n >= 10 && Date.now() - f.t < VENTANA; };
const fallo = (ip) => {
  const f = fallos.get(ip);
  if (!f || Date.now() - f.t > VENTANA) fallos.set(ip, { n: 1, t: Date.now() }); else f.n++;
};
const TOPE = (res) => res.status(429).json({ error: 'Demasiados intentos, espera unos minutos' });

const paginar = (q) => ({
  limit: Math.min(Math.max(parseInt(q.limit, 10) || 50, 1), 200),
  offset: Math.max(parseInt(q.offset, 10) || 0, 0),
});
const idValido = (v) => /^\d{1,25}$/.test(v);
const passwordValida = (p) => typeof p === 'string' && p.length >= 6 && p.length <= 100;

/* ---------- login (usuario y contraseña) ---------- */
router.post('/login', ah(async (req, res) => {
  if (limitado(req.ip)) return TOPE(res);
  const { usuario = '', password = '' } = req.body || {};
  const token = await db.login(String(usuario), String(password));
  if (!token) {
    fallo(req.ip);
    await db.auditar('admin_login_fallido', String(usuario).slice(0, 64), {}, req.ip);
    return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
  }
  await db.auditar('admin_login', usuario, {}, req.ip);
  res.json({ token });
}));

/* ---------- autenticación: clave maestra (X-Admin-Key) o sesión (Bearer) ---------- */
async function exigirAdmin(req, res, next) {
  try {
    if (limitado(req.ip)) return TOPE(res);
    const clave = req.get('x-admin-key');
    if (clave) {
      if (process.env.ADMIN_API_KEY && db.igualSecreto(clave, process.env.ADMIN_API_KEY)) {
        req.actor = 'clave-maestra';
        req.actorId = '1';
        return next();
      }
    } else {
      const m = /^Bearer (.+)$/.exec(req.get('authorization') || '');
      const u = m && await db.sesion(m[1]);
      if (u) { req.actor = u.usuario; req.actorId = String(u.id); req.token = m[1]; return next(); }
    }
    fallo(req.ip);
    return res.status(401).json({ error: 'No autorizado' });
  } catch (err) {
    return next(err);
  }
}

router.use(exigirAdmin);
router.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

router.get('/me', (req, res) => res.json({ actor: req.actor, esPrincipal: req.actorId === '1' }));

router.post('/logout', ah(async (req, res) => {
  if (req.token) await db.cerrarSesion(req.token);
  res.json({ ok: true });
}));

/* ---------- agencias ---------- */
router.get('/agencias', ah(async (req, res) => res.json({ filas: await db.listarAgencias() })));

router.post('/agencias', ah(async (req, res) => {
  const { idAgencia, nombre, password, limiteMinutos } = req.body || {};
  if (!/^[A-Za-z0-9._-]{2,64}$/.test(idAgencia || '') || typeof nombre !== 'string' || !nombre.trim()) {
    return res.status(400).json({ error: 'idAgencia (2 a 64 caracteres: letras, números, . _ -) y nombre son obligatorios' });
  }
  if (!passwordValida(password)) return res.status(400).json({ error: 'La contraseña debe tener entre 6 y 100 caracteres' });
  if (!await db.registrarAgencia({ idAgencia, nombre, password, limiteMinutos })) return res.status(409).json({ error: 'Esa agencia ya está registrada' });
  await db.auditar('agencia_creada', req.actor, { idAgencia }, req.ip);
  res.status(201).json({ ok: true });
}));

router.post('/agencias/:id/estado', ah(async (req, res) => {
  if (!idValido(req.params.id)) return res.status(400).json({ error: 'Id inválido' });
  const activa = !!(req.body && req.body.activa);
  if (!await db.cambiarEstadoAgencia(req.params.id, activa)) return res.status(404).json({ error: 'Agencia no encontrada' });
  await db.auditar(activa ? 'agencia_activada' : 'agencia_desactivada', req.actor, { id: req.params.id }, req.ip);
  res.json({ ok: true });
}));

router.post('/agencias/:id/password', ah(async (req, res) => {
  if (!idValido(req.params.id)) return res.status(400).json({ error: 'Id inválido' });
  const { password } = req.body || {};
  if (!passwordValida(password)) return res.status(400).json({ error: 'La contraseña debe tener entre 6 y 100 caracteres' });
  if (!await db.cambiarPasswordAgencia(req.params.id, password)) return res.status(404).json({ error: 'Agencia no encontrada' });
  await db.auditar('agencia_password_cambiada', req.actor, { id: req.params.id }, req.ip);
  res.json({ ok: true });
}));

router.put('/agencias/:id', ah(async (req, res) => {
  if (!idValido(req.params.id)) return res.status(400).json({ error: 'Id inválido' });
  const { idAgencia, nombre, limiteMinutos, password } = req.body || {};
  const r = await db.editarAgencia(req.params.id, { idAgencia, nombre, limiteMinutos, password });
  if (r.error) return res.status(r.status || 400).json({ error: r.error });
  await db.auditar('agencia_editada', req.actor, { id: req.params.id, idAgencia: r.idAgencia, cambioPassword: !!password }, req.ip);
  res.json({ ok: true });
}));

router.delete('/agencias/:id', ah(async (req, res) => {
  if (!idValido(req.params.id)) return res.status(400).json({ error: 'Id inválido' });
  const r = await db.eliminarAgencia(req.params.id);
  if (r.error) return res.status(r.status || 400).json({ error: r.error });
  await db.auditar('agencia_eliminada', req.actor, { id: req.params.id, idAgencia: r.idAgencia, nombre: r.nombre }, req.ip);
  res.json({ ok: true });
}));

/* ---------- lecturas ---------- */
router.get('/salas-activas', ah(async (req, res) => res.json({ filas: await db.salasActivas() })));

router.delete('/salas-activas/:codigo', ah(async (req, res) => {
  const codigo = String(req.params.codigo || '').trim();
  if (!/^[A-Za-z0-9_-]{3,64}$/.test(codigo)) return res.status(400).json({ error: 'Código inválido' });
  if (!await db.cerrarSalaAdmin(codigo)) return res.status(404).json({ error: 'Sala no encontrada' });
  await db.auditar('sala_cerrada_admin', req.actor, { codigo }, req.ip);
  res.json({ ok: true });
}));


router.get('/historial', ah(async (req, res) => {
  const { limit, offset } = paginar(req.query);
  res.json({ filas: await db.historial({ codigo: req.query.codigo }, limit, offset) });
}));

router.get('/participantes', ah(async (req, res) => {
  const { limit, offset } = paginar(req.query);
  res.json({ filas: await db.participantes({ codigo: req.query.codigo }, limit, offset) });
}));

router.get('/auditoria', ah(async (req, res) => {
  if (req.actorId !== '1') return res.status(403).json({ error: 'Solo el administrador principal puede ver la auditoría' });
  const { limit, offset } = paginar(req.query);
  res.json({ filas: await db.auditoria({ evento: req.query.evento }, limit, offset) });
}));

/* ---------- exportación CSV ---------- */
const FORMATO_SALA = /^[a-z]{3}-[a-z]{4}-[a-z]{3}$/;
const enteroEn = (v, min, max) => {
  if (v === undefined || v === '') return null;
  const n = Number(v);
  return typeof v === 'string' && Number.isInteger(n) && n >= min && n <= max ? n : NaN;
};

function enviarCSV(res, nombre, csv) {
  const cuerpo = typeof csv === 'string' && !csv.startsWith('\uFEFF') ? '\uFEFF' + csv : csv;
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${nombre}"`);
  res.send(cuerpo);
}

function celdaCSV(valor) {
  let texto = valor === null || valor === undefined ? '' : String(valor);
  if (/^[=+\-@\t\r]/.test(texto)) texto = "'" + texto;
  return /[",\r\n]/.test(texto) ? '"' + texto.replace(/"/g, '""') + '"' : texto;
}

router.get('/export/historial.csv', ah(async (req, res) => {
  const anio = enteroEn(req.query.anio, 2000, 2100);
  const mes = enteroEn(req.query.mes, 1, 12);
  const codigo = typeof req.query.codigo === 'string' ? req.query.codigo.trim() : '';
  if (Number.isNaN(anio) || Number.isNaN(mes)) return res.status(400).json({ error: 'Año o mes inválido' });
  if (codigo && !FORMATO_SALA.test(codigo)) return res.status(400).json({ error: 'Código de sala inválido' });

  const csv = await db.exportarHistorialCSV({ anio, mes, codigo });
  const sufijo = codigo || (anio || mes ? `${anio || new Date().getFullYear()}${mes ? '-' + String(mes).padStart(2, '0') : ''}` : 'completo');
  await db.auditar('export_historial_csv', req.actor, { anio, mes, codigo }, req.ip);
  enviarCSV(res, `historial-${sufijo}.csv`, csv);
}));

router.get('/export/agencias.csv', ah(async (req, res) => {
  const csv = await db.exportarAgenciasCSV();
  await db.auditar('export_agencias_csv', req.actor, {}, req.ip);
  enviarCSV(res, `agencias-${new Date().toISOString().slice(0, 10)}.csv`, csv);
}));

router.get('/export/consumo.csv', ah(async (req, res) => {
  const anio = enteroEn(req.query.anio, 2000, 2100);
  if (Number.isNaN(anio)) return res.status(400).json({ error: 'Año inválido' });

  const [filas] = await pool.execute(
    `SELECT id_agencia_cifrado, DATE_FORMAT(iniciada_en, '%Y-%m') AS mes, duracion_segundos
       FROM historial_llamadas
      WHERE (? IS NULL OR YEAR(iniciada_en) = ?)`,
    [anio, anio]
  );
  const agencias = await db.listarAgencias();
  const nombres = new Map(agencias.map((a) => [a.idAgencia, a.nombre]));

  const acumulado = new Map();
  for (const f of filas) {
    let idAgencia = '(sin agencia)';
    try { idAgencia = decrypt(f.id_agencia_cifrado); } catch {}
    const mes = f.mes || 'sin fecha';
    const clave = mes + '|' + idAgencia;
    const a = acumulado.get(clave) || { mes, idAgencia, llamadas: 0, segundos: 0 };
    a.llamadas++;
    a.segundos += Number(f.duracion_segundos) || 0;
    acumulado.set(clave, a);
  }

  const lineas = [['Mes', 'Id agencia', 'Agencia', 'Llamadas', 'Minutos']];
  [...acumulado.values()]
    .sort((x, y) => y.mes.localeCompare(x.mes) || x.idAgencia.localeCompare(y.idAgencia))
    .forEach((a) => lineas.push([a.mes, a.idAgencia, nombres.get(a.idAgencia) || '', a.llamadas, (a.segundos / 60).toFixed(2)]));

  const csv = lineas.map((l) => l.map(celdaCSV).join(',')).join('\r\n') + '\r\n';
  await db.auditar('export_consumo_csv', req.actor, { anio }, req.ip);
  enviarCSV(res, `consumo-mensual-${anio || 'completo'}.csv`, csv);
}));

/* ---------- administradores ---------- */
router.get('/usuarios', ah(async (req, res) => res.json({ filas: await db.listarUsuarios() })));

router.post('/usuarios', ah(async (req, res) => {
  const { usuario, password } = req.body || {};
  const r = await db.crearUsuario(usuario, password);
  if (r.error) return res.status(r.status || 400).json({ error: r.error });
  await db.auditar('admin_creado', req.actor, { usuario }, req.ip);
  res.status(201).json({ ok: true });
}));

router.put('/usuarios/:id', ah(async (req, res) => {
  if (!idValido(req.params.id)) return res.status(400).json({ error: 'Id inválido' });
  const { usuario, password } = req.body || {};
  const r = await db.editarUsuario(req.params.id, { usuario, password });
  if (r.error) return res.status(r.status || 400).json({ error: r.error });
  await db.auditar('admin_editado', req.actor, { id: req.params.id, usuario: r.usuario, cambioPassword: !!password }, req.ip);
  res.json({ ok: true });
}));

router.delete('/usuarios/:id', ah(async (req, res) => {
  if (!idValido(req.params.id)) return res.status(400).json({ error: 'Id inválido' });
  const r = await db.eliminarUsuario(req.params.id, req.actor);
  if (r.error) return res.status(r.status || 400).json({ error: r.error });
  await db.auditar('admin_eliminado', req.actor, { id: req.params.id, usuario: r.usuario }, req.ip);
  res.json({ ok: true });
}));

module.exports = { router };
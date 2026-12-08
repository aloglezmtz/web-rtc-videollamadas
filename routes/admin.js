'use strict';

const express = require('express');
const db = require('../lib/adminDb');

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
        return next();
      }
    } else {
      const m = /^Bearer (.+)$/.exec(req.get('authorization') || '');
      const usuario = m && await db.sesion(m[1]);
      if (usuario) { req.actor = usuario; req.token = m[1]; return next(); }
    }
    fallo(req.ip);
    return res.status(401).json({ error: 'No autorizado' });
  } catch (err) {
    return next(err);
  }
}
router.use(exigirAdmin);

router.get('/me', (req, res) => res.json({ actor: req.actor }));

router.post('/logout', ah(async (req, res) => {
  if (req.token) await db.cerrarSesion(req.token);
  res.json({ ok: true });
}));

/* ---------- agencias ---------- */
router.get('/agencias', ah(async (req, res) => res.json({ filas: await db.listarAgencias() })));

router.post('/agencias', ah(async (req, res) => {
  const { idAgencia, nombre, password } = req.body || {};
  if (!/^[A-Za-z0-9._-]{2,64}$/.test(idAgencia || '') || typeof nombre !== 'string' || !nombre.trim()) {
    return res.status(400).json({ error: 'idAgencia (2 a 64 caracteres: letras, números, . _ -) y nombre son obligatorios' });
  }
  if (!passwordValida(password)) return res.status(400).json({ error: 'La contraseña debe tener entre 6 y 100 caracteres' });
  if (!await db.registrarAgencia({ idAgencia, nombre, password })) return res.status(409).json({ error: 'Esa agencia ya está registrada' });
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

/* ---------- lecturas ---------- */
router.get('/salas-activas', ah(async (req, res) => res.json({ filas: await db.salasActivas() })));

router.get('/historial', ah(async (req, res) => {
  const { limit, offset } = paginar(req.query);
  res.json({ filas: await db.historial({ codigo: req.query.codigo }, limit, offset) });
}));

router.get('/participantes', ah(async (req, res) => {
  const { limit, offset } = paginar(req.query);
  res.json({ filas: await db.participantes({ codigo: req.query.codigo }, limit, offset) });
}));

router.get('/auditoria', ah(async (req, res) => {
  const { limit, offset } = paginar(req.query);
  res.json({ filas: await db.auditoria({ evento: req.query.evento }, limit, offset) });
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

module.exports = { router };
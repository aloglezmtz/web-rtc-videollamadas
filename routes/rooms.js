const express = require('express');
const {
  registrarAuditoria,
  registrarSalaActiva,
  obtenerHistorial
} = require('../lib/secureDb');
const {
  generarIceServers,
  crearSesionSfu,
  negociarTracksSfu,
  renegociarSesionSfu,
  cerrarTracksSfu,
  validarTokenSfu,
  registrarSesionSfu
} = require('../lib/cloudflareRealtime');

const router = express.Router();

const exigirSfuToken = (validarSesion = false) => (req, res, next) => {
  const token = String(req.headers['x-sfu-token'] || '');
  const sessionId = validarSesion ? req.params.sessionId : null;
  const acceso = validarTokenSfu(token, sessionId);
  if (!acceso) {
    return res.status(401).json({ error: 'Sesión SFU no autorizada o expirada' });
  }
  req.sfuRoom = acceso.room;
  next();
};

router.get('/sfu/ice-servers', exigirSfuToken(false), async (_req, res) => {
  try {
    const datos = await generarIceServers();
    res.json(datos);
  } catch (err) {
    console.error('[turn] Error:', err.message);
    res.status(err.status || 502).json({ error: 'No se pudieron obtener servidores ICE' });
  }
});

router.post('/sfu/sessions', exigirSfuToken(false), async (req, res) => {
  try {
    const datos = await crearSesionSfu();
    if (datos?.sessionId) registrarSesionSfu(datos.sessionId, req.sfuRoom);
    res.json(datos);
  } catch (err) {
    console.error('[sfu/sessions] Error:', err.message);
    res.status(err.status || 502).json({ error: 'No se pudo crear sesión multimedia' });
  }
});

router.post('/sfu/sessions/:sessionId/tracks', exigirSfuToken(true), express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const tracks = Array.isArray(req.body?.tracks) ? req.body.tracks : [];
    const tieneLocal = tracks.some((t) => t.location === 'local');
    const tieneRemote = tracks.some((t) => t.location === 'remote');
    if (tieneLocal && tieneRemote) {
      return res.status(400).json({ error: 'No mezcles pistas local y remote en la misma petición' });
    }
    const datos = await negociarTracksSfu(req.params.sessionId, req.body);
    res.json(datos);
  } catch (err) {
    console.error('[sfu/tracks] Error:', err.status, err.message, JSON.stringify(err.detalle));
    res.status(err.status === 410 ? 410 : (err.status || 502)).json({ error: 'Error negociando pistas multimedia' });
  }
});

router.put('/sfu/sessions/:sessionId/renegotiate', exigirSfuToken(true), express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const datos = await renegociarSesionSfu(req.params.sessionId, req.body);
    res.json(datos);
  } catch (err) {
    console.error('[sfu/renegotiate] Error:', err.message);
    res.status(err.status || 502).json({ error: 'Error renegociando sesión' });
  }
});

router.put('/sfu/sessions/:sessionId/tracks/close', exigirSfuToken(true), express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const datos = await cerrarTracksSfu(req.params.sessionId, req.body);
    res.json(datos);
  } catch (err) {
    console.error('[sfu/close] Error:', err.message);
    res.status(err.status || 502).json({ error: 'Error cerrando pistas' });
  }
});

router.post('/:codigo/historial', express.json(), async (req, res) => {
  try {
    const { hostKey } = req.body || {};
    if (!hostKey) return res.status(400).json({ error: 'Falta hostKey' });

    const historial = await obtenerHistorial(req.params.codigo, hostKey);
    if (historial === null) return res.status(404).json({ error: 'No hay historial para esta sala' });
    if (historial === false) {
      await registrarAuditoria({
        codigoSala: req.params.codigo,
        tipoEvento: 'HISTORIAL_AUTH_FALLIDA',
        ipOrigen: req.ip
      });
      return res.status(403).json({ error: 'No eres el anfitrión de esta sala' });
    }

    res.json({ historial });
  } catch (err) {
    console.error('[historial] Error:', err);
    res.status(500).json({ error: 'Error al consultar historial' });
  }
});

module.exports = { router, registrarSalaActiva };
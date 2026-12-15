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
  cerrarTracksSfu
} = require('../lib/cloudflareRealtime');

const router = express.Router();

router.get('/sfu/ice-servers', async (_req, res) => {
  try {
    const datos = await generarIceServers();
    res.json(datos);
  } catch (err) {
    console.error('[turn] Error:', err.message);
    res.status(err.status || 502).json({ error: err.message, detalle: err.detalle });
  }
});

router.post('/sfu/sessions', async (_req, res) => {
  try {
    const datos = await crearSesionSfu();
    res.json(datos);
  } catch (err) {
    console.error('[sfu/sessions] Error:', err.message);
    res.status(err.status || 502).json({ error: err.message, detalle: err.detalle });
  }
});

router.post('/sfu/sessions/:sessionId/tracks', express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const tracks = Array.isArray(req.body?.tracks) ? req.body.tracks : [];
    const tieneLocal = tracks.some((t) => t.location === 'local');
    const tieneRemote = tracks.some((t) => t.location === 'remote');
    if (tieneLocal && tieneRemote) {
      return res.status(400).json({ error: 'No mezcles pistas local y remote en la misma petición' });
    }
    console.log('[sfu/tracks] sesión', req.params.sessionId, JSON.stringify(tracks));
    const datos = await negociarTracksSfu(req.params.sessionId, req.body);
    res.json(datos);
  } catch (err) {
    console.error('[sfu/tracks] Error:', err.status, err.message, JSON.stringify(err.detalle));
    res.status(err.status || 502).json({ error: err.message, detalle: err.detalle });
  }
});

router.put('/sfu/sessions/:sessionId/renegotiate', express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const datos = await renegociarSesionSfu(req.params.sessionId, req.body);
    res.json(datos);
  } catch (err) {
    console.error('[sfu/renegotiate] Error:', err.message);
    res.status(err.status || 502).json({ error: err.message, detalle: err.detalle });
  }
});

router.put('/sfu/sessions/:sessionId/tracks/close', express.json({ limit: '1mb' }), async (req, res) => {
  try {
    const datos = await cerrarTracksSfu(req.params.sessionId, req.body);
    res.json(datos);
  } catch (err) {
    console.error('[sfu/close] Error:', err.message);
    res.status(err.status || 502).json({ error: err.message, detalle: err.detalle });
  }
});

router.post('/:codigo/historial', express.json(), async (req, res) => {
  try {
    if (!/^[a-z]{3}-[a-z]{4}-[a-z]{3}$/.test(req.params.codigo)) return res.status(400).json({ error: 'Código de sala inválido' });
    const { hostKey } = req.body || {};
    if (typeof hostKey !== 'string' || hostKey.length < 8 || hostKey.length > 256) return res.status(400).json({ error: 'hostKey inválido' });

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
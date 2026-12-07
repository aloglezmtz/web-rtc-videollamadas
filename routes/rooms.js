const express = require('express');
const { WebhookReceiver } = require('livekit-server-sdk');
const almacen = require('../almacen');
const {
  registrarSalaActiva,
  registrarParticipante,
  archivarYBorrarSala,
  obtenerHistorial
} = require('../lib/secureDb');

const router = express.Router();
const receiver = new WebhookReceiver(
  process.env.LIVEKIT_API_KEY,
  process.env.LIVEKIT_API_SECRET
);

// Webhook de LiveKit (usa express.raw para validar la firma criptográfica)
router.post('/webhook', express.raw({ type: 'application/webhook+json' }), async (req, res) => {
  try {
    const bodyStr = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : JSON.stringify(req.body);
    const event = await receiver.receive(bodyStr, req.get('Authorization'));
    const codigo = event.room && event.room.name;

    if (codigo) {
      if (event.event === 'participant_joined' && event.participant) {
        await registrarParticipante(codigo, {
          identity: event.participant.identity,
          name: event.participant.name
        });
      } else if (event.event === 'room_finished') {
        await archivarYBorrarSala(codigo, 'room_finished');
        if (typeof almacen.eliminar === 'function') almacen.eliminar(codigo);
      }
    }

    res.status(200).json({ ok: true });
  } catch (err) {
    console.error('[webhook] Error:', err.message);
    res.status(401).json({ error: 'Webhook inválido' });
  }
});

// Consultar historial de una sala validando hostKey
router.post('/:codigo/historial', express.json(), async (req, res) => {
  try {
    const { hostKey } = req.body || {};
    if (!hostKey) return res.status(400).json({ error: 'Falta hostKey' });

    const historial = await obtenerHistorial(req.params.codigo, hostKey);
    if (historial === null) return res.status(404).json({ error: 'No hay historial para esta sala' });
    if (historial === false) return res.status(403).json({ error: 'No eres el anfitrión de esta sala' });

    res.json({ historial });
  } catch (err) {
    console.error('[historial] Error:', err);
    res.status(500).json({ error: 'Error al consultar historial' });
  }
});

module.exports = { router, registrarSalaActiva };

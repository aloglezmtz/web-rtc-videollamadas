const express = require('express');
const { WebhookReceiver } = require('livekit-server-sdk');
const almacen = require('../almacen');
const {
  registrarAuditoria,
  registrarSalaActiva,
  registrarParticipante,
  registrarSalidaParticipante,
  archivarYBorrarSala,
  obtenerHistorial
} = require('../lib/secureDb');

const router = express.Router();
const receiver = new WebhookReceiver(
  process.env.LIVEKIT_API_KEY,
  process.env.LIVEKIT_API_SECRET
);

// Webhook de LiveKit
async function webhookHandler(req, res) {

  let event;
  try {
    const bodyStr = Buffer.isBuffer(req.body)
      ? req.body.toString('utf8')
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body));
    event = await receiver.receive(bodyStr, req.get('Authorization'));
  } catch (err) {
    console.error('[webhook] Firma inválida:', err.message);
    return res.status(401).json({ error: 'Webhook inválido' });
  }


  try {
    const codigo = event.room && event.room.name;
    console.log(`[webhook] ${event.event} sala=${codigo || '-'}`);

    if (codigo) {
      if (event.event === 'participant_joined' && event.participant) {
        let esHost = false;
        try { esHost = JSON.parse(event.participant.metadata || '{}').host === true; } catch {}
        await registrarParticipante(codigo, {
          identity: event.participant.identity,
          name: event.participant.name,
          rol: esHost ? 'host' : 'invitado'
        });
      } else if (event.event === 'participant_left' && event.participant) {
        await registrarSalidaParticipante(codigo, event.participant.identity);
      } else if (event.event === 'room_finished') {

        const archivada = await archivarYBorrarSala(codigo, 'todos_salieron');
        if (archivada) {
          await registrarAuditoria({
            codigoSala: codigo,
            tipoEvento: 'SALA_FINALIZADA_WEBHOOK',
            detalle: { motivo: 'todos_salieron' }
          });
        }
        almacen.eliminar(codigo);
      }
    }
    res.status(200).json({ ok: true });
  } catch (err) {
    console.error('[webhook] Error procesando evento:', err);
    res.status(500).json({ error: 'Error procesando webhook' });
  }
}


router.post('/webhook', express.raw({ type: '*/*' }), webhookHandler);

// Consultar historial de una sala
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

module.exports = { router, registrarSalaActiva, webhookHandler };
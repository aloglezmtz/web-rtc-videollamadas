const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { AccessToken } = require('livekit-server-sdk');

const app = express();

const isProd = process.env.NODE_ENV === 'production' || !!process.env.RENDER;

const LIVEKIT_URL = process.env.LIVEKIT_URL || (isProd ? '' : 'ws://localhost:7880');
const API_KEY = process.env.LIVEKIT_API_KEY || (isProd ? '' : 'devkey');
const API_SECRET = process.env.LIVEKIT_API_SECRET || (isProd ? '' : 'secret');

if (!LIVEKIT_URL || !API_KEY || !API_SECRET) {
  console.error('FALTAN variables: LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET (configúralas en Render > Environment)');
  process.exit(1);
}
if (isProd && !/^wss:\/\//.test(LIVEKIT_URL)) {
  console.error('LIVEKIT_URL debe empezar con wss:// en producción (ej. wss://tu-proyecto.livekit.cloud). Valor actual: ' + LIVEKIT_URL);
  process.exit(1);
}

app.get('/health', (req, res) => res.send('ok'));
app.use(express.static('public'));

// Cliente de LiveKit servido desde node_modules
app.get('/livekit-client.js', (req, res) => {
  res.sendFile(path.join(__dirname, 'node_modules/livekit-client/dist/livekit-client.umd.js'));
});

// Genera el token de acceso para entrar a una sala
app.get('/token', async (req, res) => {
  const room = String(req.query.room || '').trim();
  const name = String(req.query.name || 'Invitado').trim().slice(0, 30) || 'Invitado';
  if (!room) {
    return res.status(400).json({ error: 'Falta el nombre de la sala' });
  }

  const token = new AccessToken(API_KEY, API_SECRET, {
    identity: crypto.randomUUID(),
    name,
    ttl: '2h'
  });
  token.addGrant({
    room,
    roomJoin: true,
    canPublish: true,
    canSubscribe: true,
    canPublishData: true
  });

  res.json({ token: await token.toJwt(), url: LIVEKIT_URL });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});

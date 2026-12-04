const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { AccessToken } = require('livekit-server-sdk');

const app = express();

// Aquí defines la URL de tu túnel de LiveKit (puerto 7880):
const LIVEKIT_URL = "wss://192.168.20.163/livekit";

const API_KEY = process.env.LIVEKIT_API_KEY || 'devkey';
const API_SECRET = process.env.LIVEKIT_API_SECRET || 'secret';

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
app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});

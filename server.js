const express = require('express');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const MAX_USUARIOS = 6;

// Servir los archivos de la carpeta 'public'
app.use(express.static('public'));

io.on('connection', (socket) => {
  console.log('Usuario conectado:', socket.id);

  // Cuando un usuario entra a una sala
  socket.on('join-room', ({ roomId, name }) => {
    const sala = io.sockets.adapter.rooms.get(roomId);
    if (sala && sala.size >= MAX_USUARIOS) {
      socket.emit('room-full');
      return;
    }

    socket.data.roomId = roomId;
    socket.data.name = String(name || 'Invitado').slice(0, 30);
    socket.data.mic = true;
    socket.data.cam = true;

    // Lista de quienes ya estaban, para que el nuevo conozca sus nombres y estados
    const existentes = [];
    if (sala) {
      for (const id of sala) {
        const otro = io.sockets.sockets.get(id);
        existentes.push({ id, name: otro.data.name, mic: otro.data.mic, cam: otro.data.cam });
      }
    }
    socket.emit('room-users', existentes);

    socket.join(roomId);
    // Avisar a los que ya estaban en la sala que llegó alguien nuevo
    socket.to(roomId).emit('user-joined', { id: socket.id, name: socket.data.name });
  });

  // Reenviar mensajes de señalización (Offer, Answer, ICE Candidates) al destinatario específico
  socket.on('signal', ({ to, signal }) => {
    io.to(to).emit('signal', { from: socket.id, signal });
  });

  // Estado de micrófono y cámara de cada participante
  socket.on('user-state', ({ mic, cam }) => {
    const roomId = socket.data.roomId;
    if (!roomId) return;
    socket.data.mic = !!mic;
    socket.data.cam = !!cam;
    socket.to(roomId).emit('user-state', { id: socket.id, mic: socket.data.mic, cam: socket.data.cam });
  });

  // Chat de la sala
  socket.on('chat', (text) => {
    const roomId = socket.data.roomId;
    if (!roomId) return;
    io.to(roomId).emit('chat', {
      id: socket.id,
      name: socket.data.name,
      text: String(text).slice(0, 500)
    });
  });

  // Avisar cuando alguien se desconecta
  socket.on('disconnecting', () => {
    for (const room of socket.rooms) {
      if (room !== socket.id) {
        socket.to(room).emit('user-left', socket.id);
      }
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});
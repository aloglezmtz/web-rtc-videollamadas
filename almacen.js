const fs = require('fs');
const path = require('path');

const DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const ARCHIVO = path.join(DIR, 'salas.json');

let salas = {};
try {
  salas = JSON.parse(fs.readFileSync(ARCHIVO, 'utf8'));
} catch (err) {
  salas = {};
}

function guardar() {
  fs.mkdirSync(DIR, { recursive: true });
  const temporal = ARCHIVO + '.tmp';
  fs.writeFileSync(temporal, JSON.stringify(salas, null, 2));
  fs.renameSync(temporal, ARCHIVO);
}

function obtener(codigo) {
  return salas[codigo] || null;
}

function crear(codigo, datos) {
  salas[codigo] = datos;
  guardar();
}

function eliminar(codigo) {
  if (!salas[codigo]) return false;
  delete salas[codigo];
  guardar();
  return true;
}

function limpiarExpiradas(maxMs) {
  const limite = Date.now() - maxMs;
  const quitadas = Object.keys(salas).filter((c) => (salas[c].creada || 0) < limite);
  if (quitadas.length) {
    quitadas.forEach((c) => delete salas[c]);
    guardar();
  }
  return quitadas;
}

module.exports = { obtener, crear, eliminar, 
                  limpiarExpiradas };

module.exports = { obtener, crear };

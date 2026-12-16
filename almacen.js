const { pool } = require('./lib/secureDb');

async function obtener(codigo) {
  const [rows] = await pool.execute(
    `SELECT nombre, password_hash, host_hash, sala_espera, creada
       FROM salas_metadatos WHERE codigo_sala = ?`,
    [codigo]
  );
  if (!rows.length) return null;
  const r = rows[0];
  return {
    nombre: r.nombre,
    passwordHash: r.password_hash,
    hostHash: r.host_hash,
    salaEspera: !!r.sala_espera,
    creada: Number(r.creada)
  };
}

async function crear(codigo, datos) {
  await pool.execute(
    `INSERT INTO salas_metadatos
       (codigo_sala, nombre, password_hash, host_hash, sala_espera, creada)
     VALUES (?, ?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       nombre = VALUES(nombre),
       password_hash = VALUES(password_hash),
       host_hash = VALUES(host_hash),
       sala_espera = VALUES(sala_espera),
       creada = VALUES(creada)`,
    [
      codigo,
      datos.nombre || '',
      datos.passwordHash || null,
      datos.hostHash,
      datos.salaEspera ? 1 : 0,
      datos.creada || Date.now()
    ]
  );
}

async function eliminar(codigo) {
  const [r] = await pool.execute(
    'DELETE FROM salas_metadatos WHERE codigo_sala = ?',
    [codigo]
  );
  return r.affectedRows > 0;
}

async function limpiarExpiradas(maxMs) {
  const limite = Date.now() - maxMs;
  const [rows] = await pool.execute(
    'SELECT codigo_sala FROM salas_metadatos WHERE creada < ?',
    [limite]
  );
  if (!rows.length) return [];
  await pool.execute('DELETE FROM salas_metadatos WHERE creada < ?', [limite]);
  return rows.map((r) => r.codigo_sala);
}

module.exports = { obtener, crear, eliminar, limpiarExpiradas };
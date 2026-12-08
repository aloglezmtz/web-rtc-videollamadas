const mysql = require('mysql2/promise');
const crypto = require('crypto');

const { DATABASE_URL, ENCRYPTION_KEY } = process.env;

if (!DATABASE_URL) {
  console.error('Falta la variable de entorno DATABASE_URL');
  process.exit(1);
}

if (!ENCRYPTION_KEY || !/^[0-9a-fA-F]{64}$/.test(ENCRYPTION_KEY)) {
  console.error('ENCRYPTION_KEY debe ser una cadena hexadecimal de exactamente 64 caracteres (32 bytes)');
  process.exit(1);
}

const KEY_BUFFER = Buffer.from(ENCRYPTION_KEY, 'hex');
const cleanDbUrl = DATABASE_URL.replace(/([?&])ssl=[^&]*(&|$)/, '$1').replace(/[?&]$/, '');

const pool = mysql.createPool({
  uri: cleanDbUrl,
  ssl: { rejectUnauthorized: true },
  waitForConnections: true,
  connectionLimit: 10,
  dateStrings: true,
  queueLimit: 0
});


function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY_BUFFER, iv);
  const encrypted = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decrypt(payload) {
  const [ivHex, tagHex, encHex] = String(payload).split(':');
  if (!ivHex || !tagHex || !encHex) throw new Error('Formato de dato cifrado inválido');
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY_BUFFER, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encHex, 'hex')),
    decipher.final()
  ]);
  return decrypted.toString('utf8');
}

function hashHostKey(hostKey) {
  return crypto.createHash('sha256').update(String(hostKey)).digest('hex');
}

function validarHostKey(hostKeyPlana, hashGuardado) {
  if (!hostKeyPlana || !hashGuardado || hashGuardado.length !== 64) return false;
  const calculado = Buffer.from(hashHostKey(hostKeyPlana), 'hex');
  const guardado = Buffer.from(hashGuardado, 'hex');
  return calculado.length === guardado.length && crypto.timingSafeEqual(calculado, guardado);
}

// Bitácora de auditoría de eventos (no bloquea el flujo principal si falla)
async function registrarAuditoria({ codigoSala = null, tipoEvento, detalle = null, ipOrigen = null }) {
  try {
    await pool.execute(
      `INSERT INTO auditoria_eventos (codigo_sala, tipo_evento, detalle, ip_origen) 
       VALUES (?, ?, ?, ?)`,
      [codigoSala, tipoEvento, detalle ? JSON.stringify(detalle) : null, ipOrigen]
    );
  } catch (err) {
    console.error('[auditoria] Error al registrar evento:', err.message);
  }
}

// 1. Registrar llamada en curso en salas_activas
async function registrarSalaActiva({ codigo, idAgencia, token, hostKey }) {
  const idAgenciaCifrado = encrypt(idAgencia);
  const tokenCifrado = encrypt(token);
  const hostHash = hashHostKey(hostKey);

  const [result] = await pool.execute(
    `INSERT IGNORE INTO salas_activas 
     (codigo_sala, id_agencia_cifrado, token_cifrado, host_key, participantes) 
     VALUES (?, ?, ?, ?, ?)`,
    [codigo, idAgenciaCifrado, tokenCifrado, hostHash, JSON.stringify([])]
  );
  return result.affectedRows > 0;
}

// 2. Registrar entrada de participante en salas_activas (JSON) y participantes_sesion (detalle)
async function registrarParticipante(codigo, participante) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute(
      'SELECT participantes FROM salas_activas WHERE codigo_sala = ? FOR UPDATE',
      [codigo]
    );

    if (rows.length > 0) {
      let lista = rows[0].participantes;
      if (typeof lista === 'string') lista = JSON.parse(lista);
      if (!Array.isArray(lista)) lista = [];

      const yaExiste = lista.some((p) => p.identity === participante.identity);
      if (!yaExiste) {
        lista.push({
          identity: participante.identity,
          name: participante.name || 'Invitado',
          rol: participante.rol || 'invitado',
          unidoEn: new Date().toISOString()
        });
        await conn.execute(
          'UPDATE salas_activas SET participantes = ? WHERE codigo_sala = ?',
          [JSON.stringify(lista), codigo]
        );
      }
    }

    // Guardar registro individual en participantes_sesion
    await conn.execute(
      `INSERT INTO participantes_sesion (codigo_sala, identidad_usuario, nombre_mostrado, rol) 
       VALUES (?, ?, ?, ?)`,
      [
        codigo,
        participante.identity,
        String(participante.name || 'Invitado').slice(0, 120),
        participante.rol === 'host' ? 'host' : 'invitado'
      ]
    );

    await conn.commit();
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

// 3. Registrar hora exacta de salida en participantes_sesion (participant_left)
async function registrarSalidaParticipante(codigo, identity) {
  await pool.execute(
    `UPDATE participantes_sesion 
     SET salio_en = CURRENT_TIMESTAMP 
     WHERE codigo_sala = ? AND identidad_usuario = ? AND salio_en IS NULL`,
    [codigo, identity]
  );
}

// 4. Mover sala al historial y borrar de salas_activas (room_finished)
async function archivarYBorrarSala(codigo, motivoCierre = 'room_finished') {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute(
      'SELECT * FROM salas_activas WHERE codigo_sala = ? FOR UPDATE',
      [codigo]
    );
    if (rows.length === 0) {
      await conn.commit();
      return false;
    }

    const sala = rows[0];
    const iniciadaEn = new Date(sala.creada_en);
    const finalizadaEn = new Date();
    const duracionSegundos = Math.max(0, Math.round((finalizadaEn - iniciadaEn) / 1000));
    const participantesJson = typeof sala.participantes === 'string'
      ? sala.participantes
      : JSON.stringify(sala.participantes || []);

    await conn.execute(
      `INSERT INTO historial_llamadas 
       (codigo_sala, id_agencia_cifrado, host_key, participantes, duracion_segundos, motivo_cierre, iniciada_en, finalizada_en) 
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        sala.codigo_sala,
        sala.id_agencia_cifrado,
        sala.host_key,
        participantesJson,
        duracionSegundos,
        motivoCierre,
        iniciadaEn,
        finalizadaEn
      ]
    );

    await conn.execute('DELETE FROM salas_activas WHERE id = ?', [sala.id]);

    // Cerrar cualquier participante que haya quedado sin hora de salida
    await conn.execute(
      `UPDATE participantes_sesion 
       SET salio_en = CURRENT_TIMESTAMP 
       WHERE codigo_sala = ? AND salio_en IS NULL`,
      [codigo]
    );

    await conn.commit();
    return true;
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

// 5. Consultar historial validando hostKey y descifrando id_agencia
async function obtenerHistorial(codigo, hostKey) {
  const [rows] = await pool.execute(
    'SELECT * FROM historial_llamadas WHERE codigo_sala = ? ORDER BY finalizada_en DESC',
    [codigo]
  );
  if (rows.length === 0) return null;

  const autorizados = rows.filter((r) => validarHostKey(hostKey, r.host_key));
  if (autorizados.length === 0) return false;

  return autorizados.map((r) => ({
    id: r.id,
    codigoSala: r.codigo_sala,
    idAgencia: decrypt(r.id_agencia_cifrado),
    participantes: typeof r.participantes === 'string' ? JSON.parse(r.participantes) : r.participantes,
    duracionSegundos: r.duracion_segundos,
    motivoCierre: r.motivo_cierre,
    iniciadaEn: r.iniciada_en,
    finalizadaEn: r.finalizada_en
  }));
}

module.exports = {
  pool,
  encrypt,
  decrypt,
  registrarAuditoria,
  registrarSalaActiva,
  registrarParticipante,
  registrarSalidaParticipante,
  archivarYBorrarSala,
  obtenerHistorial
};  
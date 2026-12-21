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
  queueLimit: 0,
  enableKeepAlive: true,
  keepAliveInitialDelay: 10000,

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

// Bitácora de auditoría de eventos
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

// 1. Registrar llamada en curso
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

// 2. Registrar entrada de participante
async function registrarParticipante(codigo, participante) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute(
      'SELECT participantes FROM salas_activas WHERE codigo_sala = ? FOR UPDATE',
      [codigo]
    );
    if (rows.length === 0) {
      await conn.commit();
      return false;
    }



    const [abiertas] = await conn.execute(
      `SELECT id FROM participantes_sesion
        WHERE codigo_sala = ? AND identidad_usuario = ? AND salio_en IS NULL LIMIT 1`,
      [codigo, participante.identity]
    );
    if (abiertas.length > 0) {
      await conn.commit();
      return;
    }

    if (rows.length > 0) {
      let lista = rows[0].participantes;
      if (typeof lista === 'string') { try { lista = JSON.parse(lista); } catch { lista = []; } }
      if (!Array.isArray(lista)) lista = [];

      if (!lista.some((p) => p.identity === participante.identity)) {
        lista.push({
          identity: participante.identity,
          name: participante.name || 'Invitado',
          rol: participante.rol === 'host' ? 'host' : 'invitado',
          unidoEn: new Date().toISOString()
        });
        await conn.execute(
          'UPDATE salas_activas SET participantes = ? WHERE codigo_sala = ?',
          [JSON.stringify(lista), codigo]
        );
      }
    }

    await conn.execute(
      `INSERT INTO participantes_sesion
         (codigo_sala, identidad_usuario, nombre_mostrado, rol, unido_en)
       VALUES (?, ?, ?, ?, NOW())`,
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

// 3. Registrar salida de participante
async function registrarSalidaParticipante(codigo, identity) {
  await pool.execute(
    `UPDATE participantes_sesion
        SET salio_en = CURRENT_TIMESTAMP
      WHERE codigo_sala = ? AND identidad_usuario = ? AND salio_en IS NULL`,
    [codigo, identity]
  );
}

// 4. mandar la sala al historial permanente
async function archivarYBorrarSala(codigo, motivoCierre = 'todos_salieron') {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    const [rows] = await conn.execute(
      'SELECT id FROM salas_activas WHERE codigo_sala = ? FOR UPDATE',
      [codigo]
    );
    if (rows.length === 0) {
      await conn.commit();
      return false; 
    }
    const idSala = rows[0].id;


    await conn.execute(
      `UPDATE participantes_sesion SET salio_en = NOW()
        WHERE codigo_sala = ? AND salio_en IS NULL`,
      [codigo]
    );

    // Participantes con hora de entrada/salida
    const [ps] = await conn.execute(
      `SELECT identidad_usuario, nombre_mostrado, rol, unido_en, salio_en
         FROM participantes_sesion WHERE codigo_sala = ? ORDER BY unido_en ASC`,
      [codigo]
    );
    const participantesJson = JSON.stringify(ps.map((p) => ({
      identity: p.identidad_usuario,
      name: p.nombre_mostrado,
      rol: p.rol,
      unidoEn: p.unido_en,
      salioEn: p.salio_en
    })));

    // finalizacion de llamada
    let fin = null;
    if (motivoCierre === 'todos_salieron') {
      const [[r]] = await conn.execute(
        'SELECT MAX(salio_en) AS fin FROM participantes_sesion WHERE codigo_sala = ?',
        [codigo]
      );
      fin = r && r.fin ? r.fin : null;
    }

    await conn.execute(
      `INSERT INTO historial_llamadas
         (codigo_sala, id_agencia_cifrado, host_key, participantes,
          duracion_segundos, motivo_cierre, iniciada_en, finalizada_en)
       SELECT codigo_sala, id_agencia_cifrado, host_key, ?,
              GREATEST(0, TIMESTAMPDIFF(SECOND, creada_en, COALESCE(?, NOW()))),
              ?, creada_en, COALESCE(?, NOW())
         FROM salas_activas WHERE id = ?`,
      [participantesJson, fin, motivoCierre, fin, idSala]
    );

    await conn.execute('DELETE FROM salas_activas WHERE id = ?', [idSala]);

    await conn.commit();
    return true;
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

// 5. Consultar historial reciente
async function obtenerHistorial(codigo = null, hostKey = null) {
  if (codigo) {
    const [rows] = await pool.execute(
      `SELECT id, codigo_sala, host_key, participantes, duracion_segundos, motivo_cierre, iniciada_en, finalizada_en
         FROM historial_llamadas WHERE codigo_sala = ? ORDER BY finalizada_en DESC LIMIT 20`,
      [codigo]
    );
    if (!rows.length) return null;
    if (!hostKey || typeof hostKey !== 'string') return false;
    const autorizadas = rows.filter((r) => validarHostKey(hostKey, r.host_key));
    if (!autorizadas.length) return false;
    return autorizadas.map(({ host_key, ...resto }) => resto);
  }
  const [rows] = await pool.query(
    `SELECT id, codigo_sala, participantes, duracion_segundos, motivo_cierre, iniciada_en, finalizada_en
       FROM historial_llamadas ORDER BY finalizada_en DESC LIMIT 50`
  );
  return rows;
}


// 6. Archivar las salas 
async function expirarSalasViejas(horas = 4) {
  const h = Math.max(1, parseInt(horas, 10) || 4);
  const [rows] = await pool.query(
    `SELECT codigo_sala FROM salas_activas WHERE creada_en < DATE_SUB(NOW(), INTERVAL ${h} HOUR)`
  );
  const archivadas = [];
  for (const { codigo_sala } of rows) {
    try {
      if (await archivarYBorrarSala(codigo_sala, 'expirada_4h')) archivadas.push(codigo_sala);
    } catch (err) {
      console.error('[expiracion] No se pudo archivar', codigo_sala, err.message);
    }
  }
  return archivadas;
}

// 7. Validar hostKey contra sala activa 
async function validarHostKeySala(codigo, hostKey) {
  if (!hostKey) return false;
  const [rows] = await pool.execute(
    `SELECT host_key FROM salas_activas WHERE codigo_sala = ?
     UNION
     SELECT host_key FROM historial_llamadas WHERE codigo_sala = ?`,
    [codigo, codigo]
  );
  return rows.some((r) => validarHostKey(hostKey, r.host_key));
}

// 8. Registrar grabación local 
async function registrarGrabacionLocal({ codigo, archivo, duracionSegundos }) {
  const dur = Math.min(86400, Math.max(0, Math.round(Number(duracionSegundos) || 0)));
  await pool.execute(
    `INSERT INTO grabaciones_llamadas (codigo_sala, duracion_segundos, estado, url_archivo_cifrada)
     VALUES (?, ?, ?, ?)`,
    [codigo, dur, 'completada', encrypt(`descarga_local:${archivo}`)]
  );
}

// 8b. Registrar grabación subida a la nube
async function registrarGrabacionNube({ codigo, ubicacion, duracionSegundos }) {
  const dur = Math.min(86400, Math.max(0, Math.round(Number(duracionSegundos) || 0)));
  await pool.execute(
    `INSERT INTO grabaciones_llamadas (codigo_sala, duracion_segundos, estado, url_archivo_cifrada)
     VALUES (?, ?, ?, ?)`,
    [codigo, dur, 'completada', encrypt(ubicacion)]
  );
}

// 9. Limpieza de sesiones de admin vencidas
async function limpiarSesionesAdminExpiradas() {
  const [r] = await pool.execute('DELETE FROM admin_sesiones WHERE expira_en < NOW()');
  return r.affectedRows;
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
  expirarSalasViejas,
  validarHostKeySala,
  registrarGrabacionLocal,
  registrarGrabacionNube,
  limpiarSesionesAdminExpiradas,
  obtenerHistorial
};
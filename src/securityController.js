// src/securityController.js
import { pool } from './db.js';
import { aesGcmEncryptBuffer, aesGcmDecryptBuffer } from './cryptoUtils.js';

// Usamos META_AES_KEY para cifrar las respuestas de seguridad (server-side)
const META_AES_KEY = Buffer.from(process.env.META_AES_KEY || '12345678901234567890123456789012');

// ---------------------------
// Guardar las 3 respuestas (encriptadas)
// ---------------------------
export async function setSecurityAnswers(req, res) {
  try {
    const { userId, answers } = req.body;
    // answers expected: [{question_id:1, answer:"..."}, ...] (3 items)
    if (!userId || !Array.isArray(answers) || answers.length < 3) {
      return res.status(400).json({ error: 'Faltan datos o menos de 3 respuestas' });
    }

    // eliminar respuestas previas del usuario (opcional)
    await pool.query('DELETE FROM user_security_answers WHERE user_id = $1', [userId]);

    for (const a of answers) {
      const enc = aesGcmEncryptBuffer(META_AES_KEY, Buffer.from(a.answer, 'utf8'));
      const stored = JSON.stringify({
        data: enc.encrypted.toString('base64'),
        iv: enc.iv.toString('base64'),
        tag: enc.tag.toString('base64')
      });

      await pool.query(
        `INSERT INTO user_security_answers (user_id, question_id, answer_encrypted, answer_iv, created_at)
         VALUES ($1, $2, $3, $4, NOW())`,
        [userId, a.question_id, stored, enc.iv.toString('base64')]
      );
    }

    return res.json({ message: 'Respuestas guardadas' });
  } catch (err) {
    console.error('Error en setSecurityAnswers', err);
    return res.status(500).json({ error: 'Error interno' });
  }
}

// ---------------------------
// Verificar 3 respuestas (devuelve true si todas correctas)
// ---------------------------
export async function verifySecurityAnswers(req, res) {
  try {
    const { userId, answers } = req.body; // same structure as above

    if (!userId || !Array.isArray(answers) || answers.length < 3) {
      return res.status(400).json({ error: 'Faltan datos' });
    }

    // obtener respuestas guardadas
    const r = await pool.query('SELECT question_id, answer_encrypted FROM user_security_answers WHERE user_id = $1', [userId]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'No hay respuestas guardadas' });

    // build map
    const map = {};
    for (const row of r.rows) {
      map[row.question_id] = row.answer_encrypted;
    }

    let allOk = true;
    for (const provided of answers) {
      const stored = map[provided.question_id];
      if (!stored) { allOk = false; break; }
      const parsed = JSON.parse(stored);
      const encObj = {
        encrypted: Buffer.from(parsed.data, 'base64'),
        iv: Buffer.from(parsed.iv, 'base64'),
        tag: Buffer.from(parsed.tag, 'base64')
      };
      const dec = aesGcmDecryptBuffer(META_AES_KEY, encObj);
      const original = dec.toString('utf8').trim().toLowerCase();
      if (original !== provided.answer.trim().toLowerCase()) {
        allOk = false;
        break;
      }
    }

    if (!allOk) return res.status(401).json({ error: 'Respuestas incorrectas' });

    return res.json({ message: 'Respuestas correctas' });
  } catch (err) {
    console.error('Error en verifySecurityAnswers', err);
    return res.status(500).json({ error: 'Error interno' });
  }
}

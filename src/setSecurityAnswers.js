export async function setSecurityAnswers(req, res) {
  try {
    const { userId, answers } = req.body;

    if (!userId || !Array.isArray(answers) || answers.length < 3) {
      return res.status(400).json({ error: 'Faltan datos o menos de 3 respuestas' });
    }

    await pool.query('DELETE FROM user_security_answers WHERE user_id = $1', [userId]);

    for (const a of answers) {
      const enc = aesGcmEncryptBuffer(META_AES_KEY, Buffer.from(a.answer, 'utf8'));

      // Guardamos TODO en answer_encrypted (incluye iv y tag)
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

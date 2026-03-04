export async function verifySecurityAnswers(req, res) {
  try {
    const { userId, answers } = req.body;

    if (!userId || !Array.isArray(answers) || answers.length < 3) {
      return res.status(400).json({ error: 'Faltan datos' });
    }

    const r = await pool.query(`
      SELECT question_id, answer_encrypted 
      FROM user_security_answers 
      WHERE user_id = $1
    `, [userId]);

    if (r.rowCount === 0) {
      return res.status(404).json({ error: 'No hay respuestas guardadas' });
    }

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
        encrypted: Buffer.from(parsed.data, "base64"),
        iv: Buffer.from(parsed.iv, "base64"),
        tag: Buffer.from(parsed.tag, "base64")
      };

      const dec = aesGcmDecryptBuffer(META_AES_KEY, encObj);
      const original = dec.toString("utf8").trim().toLowerCase();

      if (original !== provided.answer.trim().toLowerCase()) {
        allOk = false;
        break;
      }
    }

    if (!allOk) {
      return res.status(401).json({ error: "Respuestas incorrectas" });
    }

    return res.json({ message: "Respuestas correctas" });

  } catch (err) {
    console.error("Error en verifySecurityAnswers", err);
    return res.status(500).json({ error: "Error interno" });
  }
}

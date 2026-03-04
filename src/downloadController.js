import { pool } from './db.js';
import { loadServerKeyPair, rsaDecryptPrivate } from './cryptoUtils.js';

export async function requestDownload(req, res) {
  try {
    const { videoId } = req.body;

    if (!videoId) {
      return res.status(400).json({ error: "Falta videoId" });
    }

    // 1. Buscar el archivo en BD
    const result = await pool.query(
      `SELECT id, filename, aes_key_ciphertext, iv, tag, data
       FROM video_files
       WHERE id = $1`,
      [videoId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: "Video no encontrado" });
    }

    const file = result.rows[0];

    // 2. Cargar clave privada del servidor
    const { privateKey } = loadServerKeyPair();

    // 3. Descifrar la clave AES (YA es Buffer)
    const aesKey = rsaDecryptPrivate(
      privateKey,
      file.aes_key_ciphertext
    );

    // 4. Enviar respuesta (simula canal seguro)
    return res.json({
      message: "Descarga autorizada",
      filename: file.filename,
      aes_key: aesKey.toString("base64"),
      iv: file.iv.toString("base64"),
      tag: file.tag.toString("base64"),
      encrypted_data: file.data.toString("base64")
    });

  } catch (err) {
    console.error("❌ Error en requestDownload:", err);
    return res.status(500).json({ error: "Error interno en request-download" });
  }
}

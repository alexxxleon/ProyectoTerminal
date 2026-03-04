// src/uploadController.js
import multer from 'multer';
import { pool } from './db.js';
import {
  generateAesKey,
  aesGcmEncryptBuffer,
  rsaEncryptPublic,
  loadServerKeyPair
} from './cryptoUtils.js';

// ----------------------------
// 1. Middleware de subida con Multer
// ----------------------------
export const uploadMiddleware = multer({
  storage: multer.memoryStorage(),
});

// ----------------------------
// 2. Controlador para subir video cifrado
// ----------------------------
export async function handleUpload(req, res) {
  try {
    if (!req.file) {
      return res.status(400).json({ error: "No enviaste archivo" });
    }

    const userId = req.body.userId || 1;
    const filename = req.file.originalname;
    const buffer = req.file.buffer;

    // 1. Generar clave AES
    const aesKey = generateAesKey();

    // 2. Cifrar el archivo con AES-GCM
    const { encrypted, iv, tag } = aesGcmEncryptBuffer(aesKey, buffer);

    // 3. Cifrar la clave AES con RSA pública
    const { publicKey } = loadServerKeyPair();
    const encryptedAesKey = rsaEncryptPublic(publicKey, aesKey);

    // 4. Insertar en PostgreSQL Y RETORNAR EL ID
    const result = await pool.query(
      `INSERT INTO video_files (user_id, filename, aes_key_ciphertext, iv, tag, data)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id`,
      [
        userId,
        filename,
        encryptedAesKey,  // bytea
        iv,               // bytea
        tag,              // bytea
        encrypted         // bytea
      ]
    );

    const videoId = result.rows[0].id;

    return res.json({
      message: "Video cifrado y almacenado correctamente",
      videoId: videoId
    });

  } catch (err) {
    console.error('🔥 Error en subida:', err);
    return res.status(500).json({ error: "Error interno en subida de archivo" });
  }
}

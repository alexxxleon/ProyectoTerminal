// src/authController.js
import { pool } from "./db.js";
import {
  hashPassword,
  verifyPassword,
  aesGcmEncryptBuffer
} from "./cryptoUtils.js";
import crypto from "crypto";

const META_AES_KEY = Buffer.from(
  process.env.META_AES_KEY || crypto.randomBytes(32)
);

// ======================================================
// 🟦 REGISTRO
// ======================================================
export async function register(req, res) {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ error: "Faltan campos" });
    }

    // 1. Hash de contraseña
    const passwordHash = await hashPassword(password);

    // 2. Cifrar email
    const enc = aesGcmEncryptBuffer(
      META_AES_KEY,
      Buffer.from(email, "utf8")
    );

    const emailEncrypted = {
      data: enc.encrypted.toString("base64"),
      iv: enc.iv.toString("base64"),
      tag: enc.tag.toString("base64")
    };

    // 3. Guardar usuario
    await pool.query(
      `INSERT INTO users (username, email_encrypted, email_iv, password_hash, created_at)
       VALUES ($1, $2, $3, $4, NOW())`,
      [
        username,
        JSON.stringify(emailEncrypted),
        enc.iv.toString("base64"),
        passwordHash
      ]
    );

    return res.status(201).json({
      message: "Usuario registrado correctamente"
    });

  } catch (err) {
    console.error("❌ Error en register:", err);
    return res.status(500).json({ error: "Error interno en registro" });
  }
}

// ======================================================
// 🟩 LOGIN (Diagrama: Autenticación)
// ======================================================
export async function login(req, res) {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: "Faltan datos" });
    }

    // 1. Buscar usuario
    const r = await pool.query(
      `SELECT id, password_hash, totp_secret
       FROM users
       WHERE username = $1`,
      [username]
    );

    if (r.rowCount === 0) {
      return res.status(401).json({ error: "Credenciales incorrectas" });
    }

    const { id, password_hash, totp_secret } = r.rows[0];

    // 2. Verificar contraseña
    const ok = await verifyPassword(password_hash, password);
    if (!ok) {
      return res.status(401).json({ error: "Credenciales incorrectas" });
    }

    // ======================================================
    // 🟧 Antesala 2FA
    // ======================================================
    if (totp_secret) {
      return res.status(206).json({
        message: "2FA requerido",
        userId: id
      });
    }

    // ======================================================
    // 🟨 Sin 2FA → sigue flujo
    // ======================================================
    return res.json({
      message: "Login exitoso",
      userId: id
    });

  } catch (err) {
    console.error("❌ Error en login:", err);
    return res.status(500).json({ error: "Error interno en login" });
  }
}



// src/twoFactorController.js
import { pool } from "./db.js";
import speakeasy from "speakeasy";
import QRCode from "qrcode";

// -----------------------------------------------
// POST /api/2fa/setup  → genera el secreto y el QR
// -----------------------------------------------
export async function setup2FA(req, res) {
  try {
    const { userId } = req.body;

    if (!userId) {
      return res.status(400).json({ error: "Falta userId" });
    }

    // 1. Generar secreto TOTP
    const secret = speakeasy.generateSecret({
      name: "SecureVideoSystem",
      length: 20
    });

    // 2. Guardarlo en usuario
    await pool.query(
      `UPDATE users SET totp_secret = $1 WHERE id = $2`,
      [secret.base32, userId]
    );

    // 3. Generar QR
    const qr = await QRCode.toDataURL(secret.otpauth_url);

    return res.json({
      message: "2FA generado correctamente",
      secret: secret.base32,
      qrImage: qr
    });

  } catch (err) {
    console.error("❌ Error en setup2FA:", err);
    res.status(500).json({ error: "Error interno en setup 2FA" });
  }
}

// ---------------------------------------------------
// POST /api/2fa/verify  → verifica el código TOTP
// ---------------------------------------------------
export async function verify2FA(req, res) {
  try {
    const { userId, token } = req.body;

    if (!userId || !token) {
      return res.status(400).json({ error: "Faltan datos" });
    }

    // Leer secreto desde BD
    const result = await pool.query(
      `SELECT totp_secret FROM users WHERE id = $1`,
      [userId]
    );

    if (result.rowCount === 0 || !result.rows[0].totp_secret) {
      return res.status(400).json({ error: "El usuario no tiene 2FA activado" });
    }

    const secret = result.rows[0].totp_secret;

    const isValid = speakeasy.totp.verify({
      secret,
      encoding: "base32",
      token,
      window: 1
    });

    if (!isValid) {
      return res.status(401).json({ error: "Código inválido" });
    }

    res.json({ message: "2FA verificado correctamente" });

  } catch (err) {
    console.error("❌ Error en verify2FA:", err);
    res.status(500).json({ error: "Error interno en verify 2FA" });
  }
}



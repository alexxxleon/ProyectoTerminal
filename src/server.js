// src/server.js
import express from "express";
import dotenv from "dotenv";
dotenv.config();

// ------------------------
// Importar controladores
// ------------------------
import { register, login } from "./authController.js";
import { uploadMiddleware, handleUpload } from "./uploadController.js";
import { requestDownload } from "./downloadController.js";
import { setup2FA, verify2FA } from "./twoFactorController.js";
import {
  setSecurityAnswers,
  verifySecurityAnswers
} from "./securityController.js";

// ------------------------
// Crear servidor
// ------------------------
const app = express();
app.use(express.json());

// ------------------------
// RUTAS DE AUTENTICACIÓN
// ------------------------
app.post("/register", register);
app.post("/login", login);

// ------------------------
// SUBIDA DE ARCHIVOS
// ------------------------
app.post("/upload", uploadMiddleware.single("file"), handleUpload);

// ------------------------
// DESCARGA SEGURA
// ------------------------
app.post("/request-download", requestDownload);

// ------------------------
// 2FA TOTP (Google Authenticator)
// ------------------------
app.post("/api/2fa/setup", setup2FA);
app.post("/api/2fa/verify", verify2FA);

// ------------------------
// PREGUNTAS DE SEGURIDAD
// ------------------------
app.post("/security/set", setSecurityAnswers);
app.post("/security/verify", verifySecurityAnswers);

// ------------------------
// HEALTH CHECK
// ------------------------
app.get("/health", (req, res) => res.json({ ok: true }));

// ------------------------
// INICIAR SERVIDOR
// ------------------------
const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`Servidor iniciado en puerto ${PORT}`);
});

// src/cryptoUtils.js
import argon2 from 'argon2';
import crypto from 'crypto';
import fs from 'fs';
import dotenv from 'dotenv';


dotenv.config();

const PEPPER = process.env.PEPPER || 'SuperSecretPepper2025';

// ------------------------------------
// 1. HASH DE CONTRASEÑAS (ARGON2id)
// ------------------------------------
export async function hashPassword(password) {
  const peppered = password + PEPPER;
  return await argon2.hash(peppered, { type: argon2.argon2id });
}

export async function verifyPassword(hash, password) {
  const peppered = password + PEPPER;
  return await argon2.verify(hash, peppered);
}

// ------------------------------------
// 2. AES-GCM (CIFRADO SIMÉTRICO)
// ------------------------------------
export function aesGcmEncryptBuffer(keyBuffer, plaintextBuffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);
  const tag = cipher.getAuthTag();

  return { encrypted, iv, tag };
}

export function aesGcmDecryptBuffer(keyBuffer, encryptedObj) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuffer, encryptedObj.iv);
  decipher.setAuthTag(encryptedObj.tag);

  const decrypted = Buffer.concat([
    decipher.update(encryptedObj.encrypted),
    decipher.final()
  ]);

  return decrypted;
}

export function generateAesKey() {
  return crypto.randomBytes(32); // 256 bits
}

// ------------------------------------
// 3. RSA (LLAVES DEL SERVIDOR)
// ------------------------------------
const SERVER_PRIVATE_KEY_PATH =
  process.env.SERVER_PRIVATE_KEY_PATH || "./keys/server_private.pem";

const SERVER_PUBLIC_KEY_PATH =
  process.env.SERVER_PUBLIC_KEY_PATH || "./keys/server_public.pem";

export function loadServerKeyPair() {
  const privateKey = fs.readFileSync(SERVER_PRIVATE_KEY_PATH, "utf8");
  const publicKey = fs.readFileSync(SERVER_PUBLIC_KEY_PATH, "utf8");
  return { privateKey, publicKey };
}

export function rsaEncryptPublic(publicKeyPem, buffer) {
  return crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    buffer
  );
}

export function rsaDecryptPrivate(privateKeyPem, buffer) {
  return crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    buffer
  );
}

// ------------------------------------
// 4. RSA EFÍMERA (CLAVES TEMPORALES)
// ------------------------------------
export function generateRsaKeyPairSync() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "pkcs1", format: "pem" },
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
  });
}


//------------------------------
//Generar llaves RSA por usuario(registro)
//--------------------------------
export function generateRSAKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
}


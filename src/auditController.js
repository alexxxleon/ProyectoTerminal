// src/auditController.js
import { pool } from "./db.js";

export async function logSecurityEvent(userId, event) {
  await pool.query(
    `INSERT INTO security_audit (user_id, event, created_at)
     VALUES ($1, $2, NOW())`,
    [userId, event]
  );
}

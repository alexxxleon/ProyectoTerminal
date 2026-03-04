// Conexión a PostgreSQL
import pg from 'pg';
import dotenv from 'dotenv';
dotenv.config();

const { Pool } = pg;

export const pool = new Pool({
  user: process.env.DB_USER,
  host: process.env.DB_HOST,
  database: process.env.DB_NAME,
  password: process.env.DB_PASSWORD,
  port: process.env.DB_PORT
});

// --- Test de conexión ---
async function testConnection() {
  try {
    const res = await pool.query('SELECT NOW()');
    console.log('Conexión a PostgreSQL exitosa:', res.rows[0].now);
  } catch (err) {
    console.error('❌ Error de conexión a PostgreSQL:', err.message);
  }
}

testConnection();

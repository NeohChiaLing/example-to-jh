const mysql = require('mysql2/promise');

const {
  DB_HOST = '127.0.0.1',
  DB_PORT = '3306',
  DB_USER,
  DB_PASSWORD,
  DB_NAME,
  DB_CONNECTION_LIMIT = '10'
} = process.env;

const pool = mysql.createPool({
  host: DB_HOST,
  port: Number(DB_PORT),
  user: DB_USER || '',
  password: DB_PASSWORD || '',
  database: DB_NAME || '',
  waitForConnections: true,
  connectionLimit: Number(DB_CONNECTION_LIMIT)
});

function getDbConfigStatus() {
  return {
    host: DB_HOST,
    port: Number(DB_PORT),
    hasUser: Boolean(DB_USER),
    hasPassword: Boolean(DB_PASSWORD),
    hasDatabase: Boolean(DB_NAME),
    database: DB_NAME || null
  };
}

function mysqlBitToBool(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value === 1;
  if (Buffer.isBuffer(value)) return value.length > 0 && value[0] === 1;
  return Boolean(value);
}

function sanitizeUser(row) {
  if (!row) return row;
  const { password, verification_code, ...rest } = row;
  return rest;
}

module.exports = {
  pool,
  getDbConfigStatus,
  mysqlBitToBool,
  sanitizeUser
};

-- Tabelas do Gestão Pet (Cloudflare D1)
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL,
  salt TEXT NOT NULL, iter INTEGER NOT NULL, created_at INTEGER NOT NULL
);
-- Ficha do pet shop. "plan" e "plan_expires_at" já ficam prontos para a futura assinatura.
CREATE TABLE IF NOT EXISTS shops (
  user_id TEXT PRIMARY KEY REFERENCES users(id), name TEXT NOT NULL, whatsapp TEXT NOT NULL,
  address TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'trial', plan_expires_at INTEGER, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
-- Dados do sistema (clientes, agendamentos...) em JSON, guardados em pedaços
CREATE TABLE IF NOT EXISTS user_data (
  user_id TEXT PRIMARY KEY REFERENCES users(id), version INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS data_chunks (
  user_id TEXT NOT NULL, version INTEGER NOT NULL, idx INTEGER NOT NULL, part TEXT NOT NULL,
  PRIMARY KEY (user_id, version, idx)
);

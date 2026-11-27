// worker/index.ts
// API de contas e dados do Gestão Pet: Cloudflare Workers + D1.
// O site (pasta www) é servido pelo próprio Worker via Workers Static Assets.

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
}

type Json = Record<string, any>;
interface AuthUser { id: string; email: string }

const SESSION_DAYS = 30;
const PBKDF2_ITERATIONS = 100_000; // máximo aceito pelo Workers
const CHUNK = 500_000;             // D1 limita o tamanho de cada linha: o JSON é guardado em pedaços
const MAX_BODY = 25_000_000;
const enc = new TextEncoder();

const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*', // autenticação por token (Authorization), sem cookies
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
  'Access-Control-Max-Age': '86400',
};

const json = (body: unknown, status = 200): Response =>
  Response.json(body, { status, headers: { ...CORS, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
const fail = (error: string, status = 400, extra: Json = {}): Response => json({ error, ...extra }, status);

// ---------- utilidades de criptografia ----------
const hex = (b: ArrayBuffer | Uint8Array): string =>
  [...new Uint8Array(b instanceof Uint8Array ? b : b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const randomHex = (n: number): string => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s: string): Promise<string> => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));

async function hashPassword(pw: string, saltHex: string, iterations: number): Promise<string> {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const salt = Uint8Array.from((saltHex.match(/../g) ?? []).map((h) => parseInt(h, 16)));
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
}
// Comparação em tempo constante
function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// ---------- sessões ----------
async function newSession(env: Env, userId: string): Promise<string> {
  const token = randomHex(32);
  await env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(await sha256(token), userId, Date.now() + SESSION_DAYS * 864e5).run();
  return token;
}
const bearer = (req: Request): string => req.headers.get('Authorization')?.replace(/^Bearer\s+/i, '') ?? '';

async function authUser(req: Request, env: Env): Promise<AuthUser | null> {
  const token = bearer(req);
  if (!token) return null;
  const row = await env.DB.prepare(
    'SELECT u.id, u.email, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?',
  ).bind(await sha256(token)).first<{ id: string; email: string; expires_at: number }>();
  return row && row.expires_at > Date.now() ? { id: row.id, email: row.email } : null;
}

async function profile(env: Env, u: AuthUser) {
  const s = await env.DB.prepare('SELECT name, whatsapp, address, plan FROM shops WHERE user_id = ?')
    .bind(u.id).first<{ name: string; whatsapp: string; address: string; plan: string }>();
  return { email: u.email, shop: s ? { name: s.name, whatsapp: s.whatsapp, address: s.address } : null, plan: s?.plan ?? 'trial' };
}

async function readJson(req: Request): Promise<Json> {
  if (Number(req.headers.get('Content-Length') ?? 0) > MAX_BODY) return {};
  try { return (await req.json()) as Json; } catch { return {}; }
}

// ---------- rotas ----------
async function route(req: Request, env: Env, path: string): Promise<Response> {
  const method = req.method;

  if (path === '/api/signup' && method === 'POST') {
    const b = await readJson(req);
    const email = String(b.email ?? '').trim().toLowerCase();
    const password = String(b.password ?? '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return fail('E-mail inválido.');
    if (password.length < 8 || password.length > 128) return fail('A senha precisa ter de 8 a 128 caracteres.');
    if (await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first()) {
      return fail('Este e-mail já tem cadastro. Faça login.', 409);
    }
    const id = crypto.randomUUID();
    const salt = randomHex(16);
    await env.DB.prepare('INSERT INTO users (id, email, pass_hash, salt, iter, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(id, email, await hashPassword(password, salt, PBKDF2_ITERATIONS), salt, PBKDF2_ITERATIONS, Date.now()).run();
    return json({ token: await newSession(env, id), user: { email, shop: null, plan: 'trial' } }, 201);
  }

  if (path === '/api/login' && method === 'POST') {
    const b = await readJson(req);
    const email = String(b.email ?? '').trim().toLowerCase();
    const password = String(b.password ?? '').slice(0, 128);
    const row = await env.DB.prepare('SELECT id, email, pass_hash, salt, iter FROM users WHERE email = ?')
      .bind(email).first<{ id: string; email: string; pass_hash: string; salt: string; iter: number }>();
    // Calcula o hash mesmo se o e-mail não existe, para não revelar cadastros pelo tempo de resposta
    const h = await hashPassword(password, row?.salt ?? '00'.repeat(16), row?.iter ?? PBKDF2_ITERATIONS);
    if (!row || !safeEqual(h, row.pass_hash)) return fail('E-mail ou senha incorretos.', 401);
    await env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(Date.now()).run();
    return json({ token: await newSession(env, row.id), user: await profile(env, { id: row.id, email: row.email }) });
  }

  // Daqui para baixo, só com login
  const user = await authUser(req, env);
  if (!user) return fail('Sessão inválida ou expirada.', 401);

  if (path === '/api/logout' && method === 'POST') {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(bearer(req))).run();
    return json({ ok: true });
  }

  if (path === '/api/me' && method === 'GET') return json(await profile(env, user));

  if (path === '/api/shop' && method === 'PUT') {
    const b = await readJson(req);
    const name = String(b.name ?? '').trim();
    const whatsapp = String(b.whatsapp ?? '').trim();
    const address = String(b.address ?? '').trim();
    const digits = whatsapp.replace(/\D/g, '').length;
    if (!name || name.length > 80) return fail('Informe o nome do pet shop (até 80 caracteres).');
    if (digits < 10 || digits > 15 || whatsapp.length > 30) return fail('WhatsApp inválido. Use DDD + número.');
    if (!address || address.length > 200) return fail('Informe o endereço (até 200 caracteres).');
    await env.DB.prepare(
      `INSERT INTO shops (user_id, name, whatsapp, address, created_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET name = excluded.name, whatsapp = excluded.whatsapp, address = excluded.address`,
    ).bind(user.id, name, whatsapp, address, Date.now()).run();
    return json({ ok: true });
  }

  if (path === '/api/data' && method === 'GET') {
    const meta = await env.DB.prepare('SELECT version FROM user_data WHERE user_id = ?').bind(user.id).first<{ version: number }>();
    if (!meta) return json({ version: 0, data: null });
    const { results } = await env.DB.prepare('SELECT part FROM data_chunks WHERE user_id = ? AND version = ? ORDER BY idx')
      .bind(user.id, meta.version).all<{ part: string }>();
    return json({ version: meta.version, data: JSON.parse(results.map((r) => r.part).join('')) });
  }

  if (path === '/api/data' && method === 'PUT') {
    const b = await readJson(req);
    const d = b.data;
    if (!d || typeof d !== 'object' || !Array.isArray(d.clients) || !Array.isArray(d.appointments)) return fail('Dados inválidos.');
    const body = JSON.stringify(d);
    if (body.length > MAX_BODY) return fail('Dados grandes demais.', 413);

    const meta = await env.DB.prepare('SELECT version FROM user_data WHERE user_id = ?').bind(user.id).first<{ version: number }>();
    const current = meta?.version ?? 0;
    // Controle de versão: evita que um aparelho desatualizado apague o trabalho de outro
    if (!b.force && Number(b.version) !== current) return fail('Os dados da nuvem mudaram.', 409, { version: current });

    const next = current + 1;
    const stmts: D1PreparedStatement[] = [];
    for (let i = 0; i * CHUNK < body.length; i++) {
      stmts.push(env.DB.prepare('INSERT INTO data_chunks (user_id, version, idx, part) VALUES (?, ?, ?, ?)')
        .bind(user.id, next, i, body.slice(i * CHUNK, (i + 1) * CHUNK)));
    }
    stmts.push(env.DB.prepare(
      `INSERT INTO user_data (user_id, version, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at`,
    ).bind(user.id, next, Date.now()));
    stmts.push(env.DB.prepare('DELETE FROM data_chunks WHERE user_id = ? AND version < ?').bind(user.id, next));
    try {
      await env.DB.batch(stmts); // atômico: ou grava tudo, ou nada
    } catch (e) {
      console.error('Falha ao salvar dados', e);
      return fail('Conflito ao salvar. Tente novamente.', 409, { version: current });
    }
    return json({ version: next });
  }

  return fail('Rota não encontrada.', 404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request); // site
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    try {
      return await route(request, env, url.pathname);
    } catch (e) {
      console.error('Erro não tratado', e);
      return fail('Erro interno. Tente novamente.', 500);
    }
  },
} satisfies ExportedHandler<Env>;

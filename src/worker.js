/**
 * ============================================================
 * CLOUDFLARE WORKER API - HSE HEALTH (SUNRISE STEEL)
 * - 100% bebas API_KEY di client (HttpOnly Session Cookie)
 * - Privasi ketat: role 'user' hanya bisa melihat data miliknya sendiri
 * - Proxy aman ke Google Apps Script (Google Drive)
 * ============================================================
 */

const COOKIE_NAME = 'hse_session';
const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 hari

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin') || '';

    // Tangani Preflight CORS
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(origin) });
    }

    // Sajikan aset statis frontend jika bukan endpoint /api/*
    if (!url.pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    try {
      // 1. Health Check
      if (url.pathname === '/api/health' && request.method === 'GET') {
        return json({ ok: true, service: 'hse-health-api', time: new Date().toISOString() }, 200, origin);
      }

      // 2. Auth: Login
      if (url.pathname === '/api/auth/login' && request.method === 'POST') {
        const body = await request.json();
        const username = String(body.username || '').trim();
        const password = String(body.password || '');
        if (!username || !password) {
          return json({ ok: false, error: 'Username dan password wajib diisi' }, 400, origin);
        }

        const passHash = await sha256Hex(password);
        const rows = await queryTiDB(env,
          `SELECT id, nik, nama_lengkap, username, role, departemen, jenis_kelamin, password_hash, is_active
           FROM users WHERE username = ? LIMIT 1`,
          [username]
        );

        const user = rows[0];
        if (!user || !user.is_active || user.password_hash !== passHash) {
          return json({ ok: false, error: 'Username atau password salah' }, 401, origin);
        }

        const sessionPayload = {
          id: user.id,
          nik: user.nik,
          nama_lengkap: user.nama_lengkap,
          username: user.username,
          role: user.role,
          departemen: user.departemen,
          jenis_kelamin: user.jenis_kelamin,
          exp: Math.floor(Date.now() / 1000) + SESSION_MAX_AGE
        };

        const token = await signSession(sessionPayload, env.SESSION_SECRET || 'dev-secret-change-me');
        const headers = new Headers(corsHeaders(origin));
        headers.set('Content-Type', 'application/json');
        headers.set(
          'Set-Cookie',
          `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_MAX_AGE}`
        );

        return new Response(JSON.stringify({ ok: true, user: sessionPayload }), { status: 200, headers });
      }

      // 3. Auth: Logout
      if (url.pathname === '/api/auth/logout' && request.method === 'POST') {
        const headers = new Headers(corsHeaders(origin));
        headers.set('Content-Type', 'application/json');
        headers.set('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`);
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
      }

      // --- MIDDLEWARE WAJIB LOGIN UNTUK SEMUA ENDPOINT DI BAWAH ---
      const sessionUser = await verifySessionFromRequest(request, env.SESSION_SECRET || 'dev-secret-change-me');
      if (!sessionUser) {
        return json({ ok: false, error: 'Sesi berakhir. Silakan login kembali.' }, 401, origin);
      }

      // 4. Auth: Me
      if (url.pathname === '/api/auth/me' && request.method === 'GET') {
        return json({ ok: true, user: sessionUser }, 200, origin);
      }

      // 5. GET Daftar User (hanya operator & admin)
      if (url.pathname === '/api/users' && request.method === 'GET') {
        if (!['operator', 'admin'].includes(sessionUser.role)) {
          return json({ ok: false, error: 'Akses ditolak' }, 403, origin);
        }
        const users = await queryTiDB(env,
          `SELECT id, nik, nama_lengkap, username, role, departemen, jenis_kelamin, is_active, created_at
           FROM users ORDER BY nama_lengkap ASC`
        );
        return json({ ok: true, data: users }, 200, origin);
      }

      // 5b. POST Tambah User Baru (hanya admin)
      if (url.pathname === '/api/users' && request.method === 'POST') {
        if (sessionUser.role !== 'admin') {
          return json({ ok: false, error: 'Hanya Admin yang dapat menambah user' }, 403, origin);
        }
        const b = await request.json();
        const nik = String(b.nik || '').trim();
        const nama = String(b.nama_lengkap || '').trim();
        const username = String(b.username || '').trim();
        const password = String(b.password || '');
        const role = ['user', 'operator', 'admin'].includes(b.role) ? b.role : 'user';
        const departemen = String(b.departemen || 'Umum').trim();
        const jk = b.jenis_kelamin === 'Perempuan' ? 'Perempuan' : 'Laki-laki';

        if (!nik || !nama || !username || !password) {
          return json({ ok: false, error: 'NIK, Nama, Username, dan Password wajib diisi' }, 400, origin);
        }

        const passHash = await sha256Hex(password);
        await queryTiDB(env,
          `INSERT INTO users (nik, nama_lengkap, username, password_hash, role, departemen, jenis_kelamin, is_active)
           VALUES (?, ?, ?, ?, ?, ?, ?, 1)`,
          [nik, nama, username, passHash, role, departemen, jk]
        );
        return json({ ok: true, message: 'User baru berhasil ditambahkan' }, 201, origin);
      }

      // 5c. PUT Edit User (hanya admin)
      const userIdMatch = url.pathname.match(/^\/api\/users\/(\d+)$/);
      if (userIdMatch && request.method === 'PUT') {
        if (sessionUser.role !== 'admin') {
          return json({ ok: false, error: 'Hanya Admin yang dapat mengedit user' }, 403, origin);
        }
        const targetId = Number(userIdMatch[1]);
        const b = await request.json();
        const nik = String(b.nik || '').trim();
        const nama = String(b.nama_lengkap || '').trim();
        const username = String(b.username || '').trim();
        const role = ['user', 'operator', 'admin'].includes(b.role) ? b.role : 'user';
        const departemen = String(b.departemen || 'Umum').trim();
        const jk = b.jenis_kelamin === 'Perempuan' ? 'Perempuan' : 'Laki-laki';
        const isActive = b.is_active === false || b.is_active === 0 ? 0 : 1;

        if (!nik || !nama || !username) {
          return json({ ok: false, error: 'NIK, Nama, dan Username wajib diisi' }, 400, origin);
        }

        if (b.password && String(b.password).trim() !== '') {
          const passHash = await sha256Hex(String(b.password));
          await queryTiDB(env,
            `UPDATE users
             SET nik = ?, nama_lengkap = ?, username = ?, password_hash = ?, role = ?, departemen = ?, jenis_kelamin = ?, is_active = ?
             WHERE id = ?`,
            [nik, nama, username, passHash, role, departemen, jk, isActive, targetId]
          );
        } else {
          await queryTiDB(env,
            `UPDATE users
             SET nik = ?, nama_lengkap = ?, username = ?, role = ?, departemen = ?, jenis_kelamin = ?, is_active = ?
             WHERE id = ?`,
            [nik, nama, username, role, departemen, jk, isActive, targetId]
          );
        }
        return json({ ok: true, message: 'Data user berhasil diperbarui' }, 200, origin);
      }

      // 5d. DELETE Hapus User (hanya admin)
      if (userIdMatch && request.method === 'DELETE') {
        if (sessionUser.role !== 'admin') {
          return json({ ok: false, error: 'Hanya Admin yang dapat menghapus user' }, 403, origin);
        }
        const targetId = Number(userIdMatch[1]);
        if (targetId === Number(sessionUser.id)) {
          return json({ ok: false, error: 'Tidak dapat menghapus akun yang sedang login' }, 400, origin);
        }
        await queryTiDB(env, `DELETE FROM users WHERE id = ?`, [targetId]);
        return json({ ok: true, message: 'User berhasil dihapus' }, 200, origin);
      }

      // 6. GET Data Pemeriksaan Kesehatan (Privasi Ketat!)
      if (url.pathname === '/api/checks' && request.method === 'GET') {
        const requestedUserId = url.searchParams.get('user_id');
        let targetUserId = null;

        if (sessionUser.role === 'user') {
          // Paksa filter ke id user yang sedang login (dari HttpOnly Cookie)
          targetUserId = sessionUser.id;
        } else if (requestedUserId) {
          targetUserId = Number(requestedUserId);
        }

        let sql = `
          SELECT hc.*, u.nik, u.nama_lengkap
          FROM health_checks hc
          JOIN users u ON u.id = hc.user_id
        `;
        const params = [];
        if (targetUserId) {
          sql += ` WHERE hc.user_id = ?`;
          params.push(targetUserId);
        }
        sql += ` ORDER BY hc.tanggal_periksa DESC LIMIT 500`;

        const rows = await queryTiDB(env, sql, params);
        return json({ ok: true, data: rows }, 200, origin);
      }

      // 7. POST Tambah Pemeriksaan Kesehatan (operator & admin)
      if (url.pathname === '/api/checks' && request.method === 'POST') {
        if (!['operator', 'admin'].includes(sessionUser.role)) {
          return json({ ok: false, error: 'Hanya Operator dan Admin yang dapat menginput data' }, 403, origin);
        }
        const b = await request.json();
        await queryTiDB(env,
          `INSERT INTO health_checks
           (user_id, tanggal_periksa, bulan_pelaksanaan, departemen, jenis_kelamin,
            tinggi_badan, berat_badan, bmi, asam_urat, gula_darah, kolesterol,
            protein, usia_tubuh, lemak_tubuh, air_tubuh, otot, skor_badan,
            keterangan_indikasi, lampiran_file_id, lampiran_file_url, created_by)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            Number(b.user_id),
            b.tanggal_periksa || new Date().toISOString().slice(0, 19).replace('T', ' '),
            b.bulan_pelaksanaan || '',
            b.departemen || '',
            b.jenis_kelamin || 'Laki-laki',
            b.tinggi_badan ?? null,
            b.berat_badan ?? null,
            b.bmi ?? null,
            b.asam_urat ?? null,
            b.gula_darah ?? null,
            b.kolesterol ?? null,
            b.protein ?? null,
            b.usia_tubuh ?? null,
            b.lemak_tubuh ?? null,
            b.air_tubuh ?? null,
            b.otot ?? null,
            b.skor_badan ?? null,
            b.keterangan_indikasi || '',
            b.lampiran_file_id || null,
            b.lampiran_file_url || null,
            sessionUser.id
          ]
        );
        return json({ ok: true, message: 'Data pemeriksaan berhasil disimpan' }, 201, origin);
      }

      // 8. Proxy Upload File ke Google Apps Script (Google Drive)
      if (url.pathname === '/api/upload' && request.method === 'POST') {
        if (!['operator', 'admin'].includes(sessionUser.role)) {
          return json({ ok: false, error: 'Akses upload ditolak' }, 403, origin);
        }
        const payload = await request.json();
        const gasRes = await fetch(env.GAS_DRIVE_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'upload',
            secret: env.GAS_SECRET,
            base64: payload.base64,
            filename: payload.filename,
            mimeType: payload.mimeType,
            folderName: payload.folderName || new Date().toISOString().slice(0, 7)
          })
        });
        const gasData = await gasRes.json();
        return json(gasData, gasData.ok ? 200 : 500, origin);
      }

      return json({ ok: false, error: 'Endpoint tidak ditemukan' }, 404, origin);
    } catch (err) {
      return json({ ok: false, error: err.message || 'Internal Server Error' }, 500, origin);
    }
  }
};

// ---------------- HELPER: TiDB Cloud SQL over HTTPS ----------------
function escapeSqlValue(val) {
  if (val === null || val === undefined) return 'NULL';
  if (typeof val === 'number') return Number.isFinite(val) ? String(val) : 'NULL';
  if (typeof val === 'boolean') return val ? '1' : '0';
  const str = String(val)
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r');
  return `'${str}'`;
}

function interpolateSql(sql, params = []) {
  let i = 0;
  return sql.replace(/\?/g, () => escapeSqlValue(params[i++]));
}

async function queryTiDB(env, sql, params = []) {
  if (!env.TIDB_HOST || !env.TIDB_USER) {
    throw new Error('Konfigurasi TiDB Cloud belum diatur di Worker secrets.');
  }
  const cleanHost = env.TIDB_HOST.replace(/^https?:\/\//, '').replace(/\/+$/, '');
  const httpHost = cleanHost.startsWith('http-') ? cleanHost : `http-${cleanHost}`;
  const dbName = env.TIDB_DATABASE || 'hse-health';
  const finalSql = params.length ? interpolateSql(sql, params) : sql;

  const res = await fetch(`https://${httpHost}/v1beta/sql`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Basic ' + btoa(`${env.TIDB_USER}:${env.TIDB_PASSWORD}`),
      'TiDB-Database': dbName
    },
    body: JSON.stringify({ query: finalSql })
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`TiDB Error (${res.status}): ${errText.slice(0, 120)}`);
  }
  const data = await res.json();
  const rows = data.rows || [];
  const types = data.types || [];
  // Map array-of-arrays TiDB /v1beta/sql menjadi array-of-objects
  if (rows.length > 0 && Array.isArray(rows[0]) && types.length > 0) {
    return rows.map((r) => {
      const obj = {};
      types.forEach((col, idx) => {
        obj[col.name] = r[idx];
      });
      return obj;
    });
  }
  return rows;
}

// ---------------- HELPER: CORS, Cookie & Crypto ----------------
function corsHeaders(origin) {
  const allowed =
    !origin ||
    origin.includes('localhost') ||
    origin.endsWith('.workers.dev') ||
    origin.endsWith('.pages.dev');
  return {
  'Access-Control-Allow-Origin': allowed ? (origin || 'https://health.sunrise-steel-bjlas.workers.dev') : '',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Allow-Credentials': 'true',
  // Bonus: header keamanan tambahan (opsional tapi sangat disarankan)
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY'
};
}

function json(data, status = 200, origin = '') {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(origin) }
  });
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function signSession(payload, secret) {
  const encoded = btoa(JSON.stringify(payload));
  const sig = await hmacSha256(encoded, secret);
  return `${encoded}.${sig}`;
}

async function verifySessionFromRequest(request, secret) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
  if (!match) return null;
  const [encoded, sig] = match[1].split('.');
  if (!encoded || !sig) return null;
  const expected = await hmacSha256(encoded, secret);
  if (sig !== expected) return null;
  const payload = JSON.parse(atob(encoded));
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

async function hmacSha256(message, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
}

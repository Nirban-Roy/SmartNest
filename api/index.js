// SmartNest back end (one Vercel function). Talks to the Turso database over HTTPS.
// Secrets live only in Vercel settings: TURSO_URL, TURSO_TOKEN, SEED_KEY. Nothing secret is in this file.
const crypto = require('crypto');

// ───────── database ─────────
let local = null;
function val(v) {
  if (v === null || v === undefined) return { type: 'null' };
  if (typeof v === 'number') return Number.isInteger(v) ? { type: 'integer', value: String(v) } : { type: 'float', value: v };
  return { type: 'text', value: String(v) };
}
async function run(stmts) {
  if (process.env.LOCAL_DB) { // only for testing on the developer's laptop
    if (!local) { const { DatabaseSync } = require('node:sqlite'); local = new DatabaseSync(process.env.LOCAL_DB); }
    return stmts.map(([sql, args]) => {
      const a = (args || []).map(x => (x === undefined ? null : x)), st = local.prepare(sql);
      if (/^\s*(select|with|pragma)/i.test(sql)) return { rows: st.all(...a).map(r => ({ ...r })), lid: 0 };
      const r = st.run(...a); return { rows: [], lid: Number(r.lastInsertRowid) };
    });
  }
  const body = { requests: [...stmts.map(([sql, args]) => ({ type: 'execute', stmt: { sql, args: (args || []).map(val) } })), { type: 'close' }] };
  const r = await fetch((process.env.TURSO_URL || '').replace('libsql://', 'https://') + '/v2/pipeline', {
    method: 'POST', headers: { Authorization: 'Bearer ' + process.env.TURSO_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok) throw new Error('Database problem');
  return j.results.slice(0, -1).map(x => {
    if (x.type === 'error') throw new Error(x.error.message);
    const res = x.response.result;
    const conv = v => (v.type === 'null' ? null : v.type === 'integer' || v.type === 'float' ? Number(v.value) : v.value);
    return { rows: res.rows.map(row => Object.fromEntries(res.cols.map((c, i) => [c.name, conv(row[i])]))), lid: Number(res.last_insert_rowid || 0) };
  });
}
const q = async (sql, args) => (await run([[sql, args]]))[0].rows;
const one = async (sql, args) => (await q(sql, args))[0];
const ins = async (sql, args) => (await run([[sql, args]]))[0].lid;
const now = () => new Date().toISOString();

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, username TEXT, salt TEXT, pw TEXT, name TEXT, phone TEXT, email TEXT, designation TEXT, is_super INTEGER DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY, name TEXT)`,
  `CREATE TABLE IF NOT EXISTS props(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, address TEXT, type TEXT, created TEXT)`,
  `CREATE TABLE IF NOT EXISTS members(id INTEGER PRIMARY KEY, account_id INTEGER, property_id INTEGER, role TEXT, unit TEXT, post TEXT, sees_all INTEGER DEFAULT 0, UNIQUE(account_id, property_id))`,
  `CREATE TABLE IF NOT EXISTS joins(id INTEGER PRIMARY KEY, account_id INTEGER, property_id INTEGER, role TEXT, unit TEXT, post TEXT, created TEXT, UNIQUE(account_id, property_id))`,
  `CREATE TABLE IF NOT EXISTS units(id INTEGER PRIMARY KEY, property_id INTEGER, name TEXT, kind TEXT, dept TEXT, heads TEXT)`,
  `CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY, property_id INTEGER, name TEXT, phone TEXT, purpose TEXT, whom TEXT, unit TEXT, place TEXT, status TEXT, decided_by TEXT, decided_via TEXT, t_in TEXT, t_out TEXT)`,
  `CREATE TABLE IF NOT EXISTS visit_recips(visit_id INTEGER, account_id INTEGER, kind TEXT)`,
  `CREATE TABLE IF NOT EXISTS parcels(id INTEGER PRIMARY KEY, property_id INTEGER, courier TEXT, item TEXT, for_name TEXT, for_account INTEGER, unit TEXT, received TEXT, collected TEXT, collected_by TEXT)`,
  `CREATE TABLE IF NOT EXISTS helps(id INTEGER PRIMARY KEY, property_id INTEGER, account_id INTEGER, name TEXT, unit TEXT, category TEXT, details TEXT, status TEXT, worker TEXT, scheduled TEXT, created TEXT)`,
  `CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, property_id INTEGER, book TEXT, dir TEXT, purpose TEXT, amount REAL, date TEXT, made_by TEXT)`,
];
let ready = false;
async function ensure() { if (ready) return; await run(SCHEMA.map(s => [s, []])); ready = true; }

// ───────── passwords and sessions ─────────
const hash = (pw, salt) => crypto.scryptSync(String(pw), salt, 32).toString('hex');
function mkPw(pw) { const salt = crypto.randomBytes(12).toString('hex'); return { salt, pw: hash(pw, salt) }; }
const chkPw = (a, pw) => { try { return crypto.timingSafeEqual(Buffer.from(hash(pw || '', a.salt)), Buffer.from(a.pw)); } catch { return false; } };
const SEC = () => process.env.SECRET || process.env.TURSO_TOKEN || 'local-test-secret';
const mac = p => crypto.createHmac('sha256', SEC()).update(p).digest('base64url');
const sign = o => { const p = Buffer.from(JSON.stringify(o)).toString('base64url'); return p + '.' + mac(p); };
function verify(t) {
  if (!t || typeof t !== 'string' || !t.includes('.')) return null;
  const [p, s] = t.split('.'), e = mac(p);
  if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
  const o = JSON.parse(Buffer.from(p, 'base64url').toString());
  return o.exp > Date.now() ? o : null;
}

const E = (m, code = 400) => Object.assign(new Error(m), { code });
const S = x => String(x ?? '').trim();
const NOUNIT = ['admin', 'principal', 'director'];
const ROLES = { educational: ['principal', 'director', 'head', 'faculty', 'student', 'staff'], residential: ['owner', 'tenant'] };
const pub = a => ({ id: a.id, username: a.username, name: a.name, phone: a.phone, email: a.email, designation: a.designation, is_super: a.is_super });

async function ctx(b, needM = true) {
  const t = verify(b.t);
  if (!t) throw E('Please log in again', 401);
  const a = await one('SELECT * FROM accounts WHERE id=?', [t.aid]);
  if (!a) throw E('Please log in again', 401);
  let m = null;
  if (b.mid) {
    m = await one('SELECT m.*, p.name pname, p.type, p.org_id FROM members m JOIN props p ON p.id=m.property_id WHERE m.id=? AND m.account_id=?', [b.mid, a.id]);
    if (!m) throw E('Not allowed', 403);
  }
  if (needM && !m) throw E('Choose a building first', 403);
  return { a, m, pid: m && m.property_id, guard: !!m && m.role === 'admin' };
}
const needGuard = c => { if (!c.guard) throw E('Only the guard can do this', 403); };
const needSuper = c => { if (!c.a.is_super) throw E('Only the SmartNest admin can do this', 403); };

async function session(a) {
  const ms = await q(`SELECT m.id, m.role, m.unit, m.post, m.sees_all, p.id pid, p.name pname, p.type, o.name org FROM members m
    JOIN props p ON p.id=m.property_id LEFT JOIN orgs o ON o.id=p.org_id WHERE m.account_id=? ORDER BY p.name`, [a.id]);
  const pend = await q('SELECT j.id, p.name pname FROM joins j JOIN props p ON p.id=j.property_id WHERE j.account_id=?', [a.id]);
  return { token: sign({ aid: a.id, exp: Date.now() + 7 * 864e5 }), me: pub(a), ms, pend };
}

async function checkUnit(pid, role, unit) {
  const p = await one('SELECT * FROM props WHERE id=?', [pid]);
  if (!p) throw E('Please pick your building');
  if (role !== 'admin' && !(ROLES[p.type] || []).includes(role)) throw E('Please choose who you are');
  if (NOUNIT.includes(role)) return '';
  const us = await q("SELECT name FROM units WHERE property_id=? AND kind='unit'", [pid]);
  if (!us.length) return S(unit);
  const hit = us.find(u => u.name.toLowerCase() === S(unit).toLowerCase());
  if (!hit) throw E('Please pick your ' + (p.type === 'residential' ? 'flat' : 'department') + ' from the list');
  return hit.name;
}
async function addJoin(aid, b) {
  const unit = await checkUnit(b.pid, b.role, b.unit);
  if (await one('SELECT 1 x FROM members WHERE account_id=? AND property_id=?', [aid, b.pid])) throw E('You are already part of that building');
  if (await one('SELECT 1 x FROM joins WHERE account_id=? AND property_id=?', [aid, b.pid])) throw E('Your request for that building is already waiting for approval');
  await ins('INSERT INTO joins(account_id,property_id,role,unit,post,created) VALUES(?,?,?,?,?,?)', [aid, b.pid, b.role, unit, S(b.post), now()]);
}
const isTop = role => role === 'principal' || role === 'director';

// who must answer / who is just informed
async function recipients(pid, whomMid, place) {
  const ask = new Set(), p = await one('SELECT type FROM props WHERE id=?', [pid]);
  const whom = whomMid ? await one('SELECT * FROM members WHERE id=? AND property_id=?', [whomMid, pid]) : null;
  if (whom) {
    ask.add(whom.account_id);
    const mates = p.type === 'residential'
      ? await q('SELECT account_id FROM members WHERE property_id=? AND unit=? AND unit<>?', [pid, whom.unit, ''])
      : await q("SELECT account_id FROM members WHERE property_id=? AND role='head' AND unit=?", [pid, whom.unit]);
    mates.forEach(x => ask.add(x.account_id));
  }
  if (place) {
    const lab = await one("SELECT * FROM units WHERE property_id=? AND kind='lab' AND lower(name)=lower(?)", [pid, place]);
    if (lab) {
      JSON.parse(lab.heads || '[]').forEach(x => ask.add(x));
      (await q("SELECT account_id FROM members WHERE property_id=? AND role='head' AND unit=?", [pid, lab.dept || ''])).forEach(x => ask.add(x.account_id));
    }
  }
  const info = (await q("SELECT account_id FROM members WHERE property_id=? AND (sees_all=1 OR role IN ('principal','director'))", [pid])).map(x => x.account_id).filter(x => !ask.has(x));
  return { ask: [...ask], info };
}

// ───────── actions ─────────
const H = {
  async publicBuildings() {
    const ps = await q('SELECT p.id, p.name, p.address, p.type, o.name org FROM props p LEFT JOIN orgs o ON o.id=p.org_id ORDER BY o.name, p.name');
    const us = await q("SELECT property_id pid, name FROM units WHERE kind='unit' ORDER BY name");
    return ps.map(p => ({ ...p, units: us.filter(u => u.pid === p.id).map(u => u.name) }));
  },
  async login(b) {
    const a = await one('SELECT * FROM accounts WHERE lower(username)=lower(?)', [S(b.username)]);
    if (!a || !chkPw(a, b.password)) throw E('Wrong username or password');
    const s = await session(a);
    if (!a.is_super && !s.ms.length) throw E(s.pend.length ? 'Waiting for approval: the guard of ' + s.pend[0].pname + ' has to approve you first.' : 'Your request was not approved. Please contact the security desk of the building.');
    return s;
  },
  async me(b) { const c = await ctx(b, false); return session(c.a); },
  async signup(b) {
    const user = S(b.username), name = S(b.name), phone = S(b.phone).replace(/\s/g, '');
    if (!/^[A-Za-z0-9._-]{3,30}$/.test(user)) throw E('Username: 3 to 30 letters or numbers, no spaces');
    if (S(b.password).length < 6) throw E('Password must have at least 6 characters');
    if (!name) throw E('Please enter your name');
    if (!/^\+?\d{10,13}$/.test(phone)) throw E('Please enter a valid mobile number');
    if (!/^\S+@\S+\.\S+$/.test(S(b.email))) throw E('Please enter a valid email');
    if (await one('SELECT 1 x FROM accounts WHERE lower(username)=lower(?)', [user])) throw E('That username is already taken. Please choose another one.');
    if (!b.role || b.role === 'admin') throw E('Please choose who you are');
    await checkUnit(b.pid, b.role, b.unit);
    const { salt, pw } = mkPw(b.password);
    const aid = await ins('INSERT INTO accounts(username,salt,pw,name,phone,email,designation) VALUES(?,?,?,?,?,?,?)', [user, salt, pw, name, phone, S(b.email), S(b.post)]);
    await addJoin(aid, b);
    return { ok: true };
  },
  async requestJoin(b) {
    const c = await ctx(b, false);
    if (b.role === 'admin') throw E('Please choose who you are');
    await addJoin(c.a.id, b);
    return { ok: true };
  },
  async profileSave(b) {
    const c = await ctx(b, false);
    if (!S(b.name)) throw E('Please enter your name');
    await q('UPDATE accounts SET name=?, phone=?, email=?, designation=? WHERE id=?', [S(b.name), S(b.phone), S(b.email), S(b.designation), c.a.id]);
    if (S(b.password)) {
      if (S(b.password).length < 6) throw E('Password must have at least 6 characters');
      const { salt, pw } = mkPw(b.password);
      await q('UPDATE accounts SET salt=?, pw=? WHERE id=?', [salt, pw, c.a.id]);
    }
    return { ok: true };
  },

  async home(b) {
    const c = await ctx(b), pid = c.pid, r = {};
    if (c.guard) {
      r.inside = (await one('SELECT COUNT(*) n FROM visits WHERE property_id=? AND t_out IS NULL', [pid])).n;
      r.myPending = (await one("SELECT COUNT(*) n FROM visits WHERE property_id=? AND status='pending'", [pid])).n;
      r.parcels = (await one('SELECT COUNT(*) n FROM parcels WHERE property_id=? AND collected IS NULL', [pid])).n;
      r.joins = await q('SELECT j.id, j.role, j.unit, j.post, a.name, a.phone FROM joins j JOIN accounts a ON a.id=j.account_id WHERE j.property_id=? ORDER BY j.created', [pid]);
    } else {
      r.myPending = (await one("SELECT COUNT(*) n FROM visits v JOIN visit_recips x ON x.visit_id=v.id WHERE v.property_id=? AND v.status='pending' AND x.account_id=? AND x.kind='ask'", [pid, c.a.id])).n;
      r.parcels = (await one("SELECT COUNT(*) n FROM parcels WHERE property_id=? AND collected IS NULL AND (for_account=? OR (unit<>'' AND unit=?))", [pid, c.a.id, c.m.unit || '#'])).n;
    }
    return r;
  },
  async joinDecide(b) {
    const c = await ctx(b); needGuard(c);
    const j = await one('SELECT * FROM joins WHERE id=? AND property_id=?', [b.id, c.pid]);
    if (!j) return { ok: true };
    await q('DELETE FROM joins WHERE id=?', [j.id]);
    if (b.ok) await ins('INSERT INTO members(account_id,property_id,role,unit,post,sees_all) VALUES(?,?,?,?,?,?)', [j.account_id, j.property_id, j.role, j.unit, j.post, isTop(j.role) ? 1 : 0]);
    else await q('DELETE FROM accounts WHERE id=? AND is_super=0 AND id NOT IN (SELECT account_id FROM members) AND id NOT IN (SELECT account_id FROM joins)', [j.account_id]);
    return { ok: true };
  },

  // people search inside one building (for "whom to meet", parcels, lab in-charge)
  async searchMembers(b) {
    const c = await ctx(b), s = '%' + S(b.q) + '%';
    return q(`SELECT m.id, a.id aid, a.name, m.role, m.unit FROM members m JOIN accounts a ON a.id=m.account_id
      WHERE m.property_id=? AND m.role<>'admin' AND (a.name LIKE ? OR m.unit LIKE ?) ORDER BY a.name LIMIT 8`, [c.pid, s, s]);
  },

  // visitors
  async visits(b) {
    const c = await ctx(b), see = c.guard || c.m.sees_all || isTop(c.m.role);
    const w = ['v.property_id=?'], a = [c.a.id, c.pid];
    if (!see) w.push('EXISTS(SELECT 1 FROM visit_recips r WHERE r.visit_id=v.id AND r.account_id=' + Number(c.a.id) + ')');
    if (b.scope === 'inside') w.push('v.t_out IS NULL');
    if (S(b.q)) { w.push('(v.name LIKE ? OR v.phone LIKE ? OR v.whom LIKE ? OR v.unit LIKE ? OR v.purpose LIKE ?)'); a.push(...Array(5).fill('%' + S(b.q) + '%')); }
    return q(`SELECT v.*, (SELECT kind FROM visit_recips r WHERE r.visit_id=v.id AND r.account_id=?) my FROM visits v WHERE ${w.join(' AND ')} ORDER BY v.t_in DESC LIMIT 300`, a);
  },
  async visitNew(b) {
    const c = await ctx(b); needGuard(c);
    if (!S(b.name) || !S(b.purpose)) throw E('Visitor name and purpose are required');
    let whom = '', unit = '';
    if (b.whomMid) {
      const w = await one('SELECT m.unit, a.name FROM members m JOIN accounts a ON a.id=m.account_id WHERE m.id=? AND m.property_id=?', [b.whomMid, c.pid]);
      if (w) { whom = w.name; unit = w.unit || ''; }
    }
    const id = await ins('INSERT INTO visits(property_id,name,phone,purpose,whom,unit,place,status,t_in) VALUES(?,?,?,?,?,?,?,?,?)', [c.pid, S(b.name), S(b.phone), S(b.purpose), whom, unit, S(b.place), 'pending', now()]);
    const r = await recipients(c.pid, b.whomMid, S(b.place));
    const st = [...r.ask.map(x => ['INSERT INTO visit_recips VALUES(?,?,?)', [id, x, 'ask']]), ...r.info.map(x => ['INSERT INTO visit_recips VALUES(?,?,?)', [id, x, 'info']])];
    if (st.length) await run(st);
    return { id, asked: r.ask.length };
  },
  async visitDecide(b) {
    const c = await ctx(b), v = await one('SELECT * FROM visits WHERE id=? AND property_id=?', [b.id, c.pid]);
    if (!v) throw E('Not found');
    if (!c.guard && !(await one("SELECT 1 x FROM visit_recips WHERE visit_id=? AND account_id=? AND kind='ask'", [v.id, c.a.id]))) throw E('Not allowed', 403);
    if (v.status !== 'pending') throw E('Already answered by ' + (v.decided_by || 'someone'));
    await q('UPDATE visits SET status=?, decided_by=?, decided_via=? WHERE id=?', [b.ok ? 'approved' : 'declined', c.a.name, c.guard ? 'guard_call' : 'resident', v.id]);
    return { ok: true };
  },
  async visitExit(b) {
    const c = await ctx(b); needGuard(c);
    await q('UPDATE visits SET t_out=? WHERE id=? AND property_id=? AND t_out IS NULL', [now(), b.id, c.pid]);
    return { ok: true };
  },

  // parcels
  async parcels(b) {
    const c = await ctx(b);
    if (c.guard) return q('SELECT * FROM parcels WHERE property_id=? ORDER BY received DESC LIMIT 300', [c.pid]);
    return q("SELECT * FROM parcels WHERE property_id=? AND (for_account=? OR (unit<>'' AND unit=?)) ORDER BY received DESC LIMIT 300", [c.pid, c.a.id, c.m.unit || '#']);
  },
  async parcelAdd(b) {
    const c = await ctx(b); needGuard(c);
    if (!S(b.courier) || !S(b.item)) throw E('Courier and item are required');
    let fa = null, fn = S(b.forName), unit = S(b.unit);
    if (b.whomMid) {
      const w = await one('SELECT m.unit, a.id aid, a.name FROM members m JOIN accounts a ON a.id=m.account_id WHERE m.id=? AND m.property_id=?', [b.whomMid, c.pid]);
      if (w) { fa = w.aid; fn = w.name; unit = unit || w.unit || ''; }
    }
    await ins('INSERT INTO parcels(property_id,courier,item,for_name,for_account,unit,received) VALUES(?,?,?,?,?,?,?)', [c.pid, S(b.courier), S(b.item), fn, fa, unit, now()]);
    return { ok: true };
  },
  async parcelCollect(b) {
    const c = await ctx(b); needGuard(c);
    await q('UPDATE parcels SET collected=?, collected_by=? WHERE id=? AND property_id=?', [now(), S(b.by) || 'Receiver', b.id, c.pid]);
    return { ok: true };
  },

  // utility service
  async helps(b) {
    const c = await ctx(b);
    return c.guard ? q('SELECT * FROM helps WHERE property_id=? ORDER BY created DESC LIMIT 300', [c.pid])
      : q('SELECT * FROM helps WHERE property_id=? AND account_id=? ORDER BY created DESC LIMIT 300', [c.pid, c.a.id]);
  },
  async helpAdd(b) {
    const c = await ctx(b);
    if (!S(b.category)) throw E('Choose what you need');
    await ins('INSERT INTO helps(property_id,account_id,name,unit,category,details,status,created) VALUES(?,?,?,?,?,?,?,?)', [c.pid, c.a.id, c.a.name, c.m.unit || '', S(b.category), S(b.details), 'open', now()]);
    return { ok: true };
  },
  async helpUpdate(b) {
    const c = await ctx(b); needGuard(c);
    await q('UPDATE helps SET status=?, worker=?, scheduled=? WHERE id=? AND property_id=?', [S(b.status) || 'open', S(b.worker), S(b.scheduled), b.id, c.pid]);
    return { ok: true };
  },

  // accounts / electricity / renewable books
  async ledger(b) {
    const c = await ctx(b);
    return q('SELECT * FROM ledger WHERE property_id=? AND book=? ORDER BY date DESC, id DESC LIMIT 500', [c.pid, S(b.book)]);
  },
  async ledgerAdd(b) {
    const c = await ctx(b); needGuard(c);
    const amt = Number(b.amount);
    if (!['money', 'electricity', 'renewable'].includes(b.book) || !['in', 'out'].includes(b.dir) || !(amt > 0) || !S(b.purpose)) throw E('Please fill purpose and a positive amount');
    await ins('INSERT INTO ledger(property_id,book,dir,purpose,amount,date,made_by) VALUES(?,?,?,?,?,?,?)', [c.pid, b.book, b.dir, S(b.purpose), amt, S(b.date) || now().slice(0, 10), c.a.name]);
    return { ok: true };
  },
  async ledgerDel(b) { const c = await ctx(b); needGuard(c); await q('DELETE FROM ledger WHERE id=? AND property_id=?', [b.id, c.pid]); return { ok: true }; },

  // departments / flats and labs
  async units(b) {
    const c = await ctx(b);
    const us = await q('SELECT * FROM units WHERE property_id=? ORDER BY name', [c.pid]);
    const ppl = await q('SELECT a.id, a.name, m.role, m.unit FROM members m JOIN accounts a ON a.id=m.account_id WHERE m.property_id=?', [c.pid]);
    const nm = Object.fromEntries(ppl.map(p => [p.id, p.name]));
    return us.map(u => {
      const heads = JSON.parse(u.heads || '[]');
      return { ...u, heads, head_names: heads.map(h => nm[h] || '?'), hods: u.kind === 'lab' ? ppl.filter(p => p.role === 'head' && p.unit === u.dept).map(p => p.name) : [],
        people: u.kind === 'unit' ? ppl.filter(p => p.unit === u.name).length : 0 };
    });
  },
  async unitAdd(b) {
    const c = await ctx(b); needGuard(c);
    const names = S(b.names).split(/[,\n]/).map(S).filter(Boolean);
    const have = (await q("SELECT lower(name) n FROM units WHERE property_id=? AND kind='unit'", [c.pid])).map(x => x.n);
    const st = names.filter((n, i) => !have.includes(n.toLowerCase()) && names.findIndex(y => y.toLowerCase() === n.toLowerCase()) === i).map(n => ["INSERT INTO units(property_id,name,kind,dept,heads) VALUES(?,?,'unit','','[]')", [c.pid, n]]);
    if (st.length) await run(st);
    return { added: st.length };
  },
  async unitRename(b) {
    const c = await ctx(b); needGuard(c);
    const u = await one("SELECT * FROM units WHERE id=? AND property_id=? AND kind='unit'", [b.id, c.pid]), n = S(b.name);
    if (!u || !n) throw E('Not found');
    await run([['UPDATE units SET name=? WHERE id=?', [n, u.id]], ['UPDATE units SET dept=? WHERE property_id=? AND kind=? AND dept=?', [n, c.pid, 'lab', u.name]], ['UPDATE members SET unit=? WHERE property_id=? AND unit=?', [n, c.pid, u.name]]]);
    return { ok: true };
  },
  async unitDel(b) {
    const c = await ctx(b); needGuard(c);
    const u = await one('SELECT * FROM units WHERE id=? AND property_id=?', [b.id, c.pid]);
    if (!u) return { ok: true };
    const st = [['DELETE FROM units WHERE id=?', [u.id]]];
    if (u.kind === 'unit') st.push(["DELETE FROM units WHERE property_id=? AND kind='lab' AND dept=?", [c.pid, u.name]]);
    await run(st);
    return { ok: true };
  },
  async labSave(b) {
    const c = await ctx(b); needGuard(c);
    if (!S(b.name)) throw E('Please enter a name');
    const heads = JSON.stringify((b.heads || []).map(Number).filter(Boolean));
    if (b.id) await q("UPDATE units SET name=?, dept=?, heads=? WHERE id=? AND property_id=? AND kind='lab'", [S(b.name), S(b.dept), heads, b.id, c.pid]);
    else await ins("INSERT INTO units(property_id,name,kind,dept,heads) VALUES(?,?,'lab',?,?)", [c.pid, S(b.name), S(b.dept), heads]);
    return { ok: true };
  },

  // ───── SmartNest admin ─────
  async orgs(b) {
    const c = await ctx(b, false); needSuper(c);
    const os = await q('SELECT * FROM orgs ORDER BY name');
    const ps = await q(`SELECT p.*, (SELECT group_concat(a.name, ', ') FROM members m JOIN accounts a ON a.id=m.account_id WHERE m.property_id=p.id AND m.role='admin') guards FROM props p ORDER BY p.name`);
    return os.map(o => ({ ...o, props: ps.filter(p => p.org_id === o.id) }));
  },
  async orgSave(b) {
    const c = await ctx(b, false); needSuper(c);
    if (!S(b.name)) throw E('Please enter a name');
    if (b.id) await q('UPDATE orgs SET name=? WHERE id=?', [S(b.name), b.id]); else await ins('INSERT INTO orgs(name) VALUES(?)', [S(b.name)]);
    return { ok: true };
  },
  async orgDel(b) {
    const c = await ctx(b, false); needSuper(c);
    for (const p of await q('SELECT id FROM props WHERE org_id=?', [b.id])) await H.propDel({ ...b, id: p.id });
    await q('DELETE FROM orgs WHERE id=?', [b.id]);
    return { ok: true };
  },
  async propSave(b) {
    const c = await ctx(b, false); needSuper(c);
    if (!S(b.name)) throw E('Please enter the building name');
    if (b.id) await q('UPDATE props SET name=?, address=? WHERE id=?', [S(b.name), S(b.address), b.id]);
    else {
      if (!['educational', 'residential'].includes(b.type)) throw E('Choose the kind of building');
      await ins('INSERT INTO props(org_id,name,address,type,created) VALUES(?,?,?,?,?)', [b.org_id, S(b.name), S(b.address), b.type, now()]);
    }
    return { ok: true };
  },
  async propDel(b) {
    const c = await ctx(b, false); needSuper(c);
    const id = b.id;
    await run([
      ['DELETE FROM visit_recips WHERE visit_id IN (SELECT id FROM visits WHERE property_id=?)', [id]],
      ...['visits', 'parcels', 'helps', 'ledger', 'units', 'joins', 'members'].map(t => [`DELETE FROM ${t} WHERE property_id=?`, [id]]),
      ['DELETE FROM props WHERE id=?', [id]],
      ['DELETE FROM accounts WHERE is_super=0 AND id NOT IN (SELECT account_id FROM members) AND id NOT IN (SELECT account_id FROM joins)', []],
    ]);
    return { ok: true };
  },
  async guards(b) {
    const c = await ctx(b, false); needSuper(c);
    return q("SELECT a.id, a.username, a.name, a.phone FROM members m JOIN accounts a ON a.id=m.account_id WHERE m.property_id=? AND m.role='admin'", [b.pid]);
  },
  async guardSave(b) {
    const c = await ctx(b, false); needSuper(c);
    const user = S(b.username), name = S(b.name);
    if (!/^[A-Za-z0-9._-]{3,30}$/.test(user) || !name) throw E('Please enter a name and a username (letters and numbers)');
    if (b.id) {
      if (await one('SELECT 1 x FROM accounts WHERE lower(username)=lower(?) AND id<>?', [user, b.id])) throw E('That username is already used');
      await q('UPDATE accounts SET username=?, name=?, phone=? WHERE id=?', [user, name, S(b.phone), b.id]);
      if (S(b.password)) { if (S(b.password).length < 6) throw E('Password must have at least 6 characters'); const { salt, pw } = mkPw(b.password); await q('UPDATE accounts SET salt=?, pw=? WHERE id=?', [salt, pw, b.id]); }
    } else {
      if (S(b.password).length < 6) throw E('Password must have at least 6 characters');
      if (await one('SELECT 1 x FROM accounts WHERE lower(username)=lower(?)', [user])) throw E('That username is already used');
      const { salt, pw } = mkPw(b.password);
      const aid = await ins('INSERT INTO accounts(username,salt,pw,name,phone,email,designation) VALUES(?,?,?,?,?,?,?)', [user, salt, pw, name, S(b.phone), '', 'Security guard']);
      await ins("INSERT INTO members(account_id,property_id,role,unit,post) VALUES(?,?,'admin','','Security guard')", [aid, b.pid]);
    }
    return { ok: true };
  },
  async profileMonths(b) {
    const c = await ctx(b, false); needSuper(c);
    const lg = await q("SELECT substr(date,1,7) ym, book, dir, SUM(amount) s FROM ledger WHERE property_id=? GROUP BY 1,2,3", [b.pid]);
    const hp = await q("SELECT substr(created,1,7) ym, category, details, status FROM helps WHERE property_id=? ORDER BY created DESC", [b.pid]);
    const months = {};
    const m = ym => (months[ym] = months[ym] || { ym, money: [0, 0], electricity: [0, 0], renewable: [0, 0], helps: [] });
    lg.forEach(x => { m(x.ym)[x.book][x.dir === 'in' ? 0 : 1] = x.s; });
    hp.forEach(x => m(x.ym).helps.push(x));
    return Object.values(months).sort((a, b2) => b2.ym.localeCompare(a.ym));
  },

  // one-time start-up data (IEM Kolkata). Needs the SEED_KEY from Vercel settings. Returns the new passwords once.
  async seed(b) {
    if (!process.env.SEED_KEY || b.key !== process.env.SEED_KEY) throw E('Not allowed', 403);
    if (await one('SELECT 1 x FROM accounts LIMIT 1')) throw E('Already set up');
    const out = [], pws = {};
    const rnd = () => crypto.randomBytes(5).toString('base64url').replace(/[-_]/g, 'x');
    const mkAcc = async (user, name, desig, sup) => {
      const p = rnd(); pws[user] = p; out.push({ username: user, name, password: p });
      const { salt, pw } = mkPw(p);
      let h = 0; for (const ch of user) h = (h * 31 + ch.charCodeAt(0)) % 90000000;
      return ins('INSERT INTO accounts(username,salt,pw,name,phone,email,designation,is_super) VALUES(?,?,?,?,?,?,?,?)', [user, salt, pw, name, '9' + String(10000000 + h).padStart(9, '0'), user + '@example.com', desig, sup ? 1 : 0]);
    };
    await mkAcc('admin', 'SmartNest Admin', 'Administrator', true);
    const org = await ins('INSERT INTO orgs(name) VALUES(?)', ['IEM Kolkata']);
    const bld = {};
    for (const [k, n, addr] of [['mh', 'Management House (D1)', 'Salt Lake, Kolkata'], ['hm', 'Hotel Management Building', 'Salt Lake, Kolkata'], ['d2', 'D2 Building', 'Salt Lake, Kolkata']])
      bld[k] = await ins('INSERT INTO props(org_id,name,address,type,created) VALUES(?,?,?,?,?)', [org, n, addr, 'educational', now()]);
    const EEE = 'Electrical Engineering (EEE)', ME = 'Mechanical Engineering', BSH = 'Basic Science & Humanities', MBA = 'MBA', COM = 'Common';
    const depts = { mh: [EEE, ME, BSH, MBA, COM], hm: [EEE, ME, BSH], d2: [EEE, ME, BSH] };
    for (const k in depts) for (const d of depts[k]) await ins("INSERT INTO units(property_id,name,kind,dept,heads) VALUES(?,?,'unit','','[]')", [bld[k], d]);
    for (const [k, n, d] of [['mh', 'Library', COM], ['mh', 'Office of Sustainability', COM], ['mh', 'Sports Room', COM], ['mh', 'Design Lab', ME], ['mh', 'CFD Lab', ME], ['mh', 'COE Additive Manufacturing', ME],
      ['mh', 'COE Climate Change', ME], ['mh', 'Control Systems Lab', EEE], ['mh', 'Power Systems Lab', EEE], ['hm', '3D Printing Lab', ME], ['d2', 'Physics Lab', BSH]])
      await ins("INSERT INTO units(property_id,name,kind,dept,heads) VALUES(?,?,'lab',?,'[]')", [bld[k], n, d]);
    for (const [user, name, k] of [['mhguard', 'Management House Guard', 'mh'], ['hmguard', 'Hotel Management Guard', 'hm'], ['d2guard', 'D2 Guard', 'd2']]) {
      const aid = await mkAcc(user, name, 'Security guard');
      await ins("INSERT INTO members(account_id,property_id,role,unit,post) VALUES(?,?,'admin','','Security guard')", [aid, bld[k]]);
    }
    const ALL = ['mh', 'hm', 'd2'], MD = ['mh', 'd2'];
    const people = [
      ['Arun Kumar Bar', 'HoD, EEE (Principal)', 'head', EEE, ALL, 1], ['Dwaipayan De', 'HoD, Mechanical Engineering', 'head', ME, ALL, 0], ['Rahul Baidya', 'Assistant HoD, Mechanical Engineering', 'head', ME, ALL, 0],
      ['Prabir Kumar Das', 'HoD, Basic Science & Humanities', 'head', BSH, MD, 0], ['Gunjan Kumar', 'Assistant Professor', 'faculty', ME, MD, 0], ['Rimjhim Majumdar', 'Faculty', 'faculty', ME, ALL, 0],
      ['Tamonash Jana', 'Associate Professor', 'faculty', ME, MD, 0], ['Biswadeep Basu Malik', 'Faculty', 'faculty', ME, MD, 0], ['Arnab Basu', 'Faculty (Physics)', 'faculty', BSH, MD, 0],
      ['Ranabir Banik', 'Faculty (Physics)', 'faculty', BSH, MD, 0], ['Madhumita Pal', 'Faculty', 'faculty', EEE, MD, 0], ['Sujay Banerjee', 'Professor', 'faculty', EEE, MD, 0],
      ['Arghya Majumdar', 'Student', 'student', ME, ['mh', 'hm'], 0], ['Arnab Namata', 'Student', 'student', ME, ['mh', 'hm'], 0],
    ];
    const ids = {};
    for (const [name, desig, role, dept, bs, all] of people) {
      const aid = await mkAcc(name.replace(/ /g, '').toLowerCase(), name, desig); ids[name] = aid;
      for (const k of bs) await ins('INSERT INTO members(account_id,property_id,role,unit,post,sees_all) VALUES(?,?,?,?,?,?)', [aid, bld[k], role, dept, desig, all]);
    }
    const lab = async (k, n, heads) => q('UPDATE units SET heads=? WHERE property_id=? AND kind=? AND name=?', [JSON.stringify(heads.map(x => ids[x])), bld[k], 'lab', n]);
    await lab('mh', 'COE Additive Manufacturing', ['Rimjhim Majumdar', 'Tamonash Jana']); await lab('mh', 'COE Climate Change', ['Gunjan Kumar']);
    await lab('mh', 'CFD Lab', ['Tamonash Jana']); await lab('mh', 'Design Lab', ['Rimjhim Majumdar']); await lab('hm', '3D Printing Lab', ['Rimjhim Majumdar']);
    await lab('mh', 'Control Systems Lab', ['Madhumita Pal']); await lab('mh', 'Power Systems Lab', ['Sujay Banerjee']);
    return { passwords: out };
  },
};
const PUBLIC = ['publicBuildings', 'login', 'signup', 'seed'];

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'POST') return res.status(405).json({ error: 'Use POST' });
  try {
    let b = req.body;
    if (typeof b === 'string') b = JSON.parse(b || '{}');
    b = b || {};
    const f = H[b.action];
    if (!f || !Object.prototype.hasOwnProperty.call(H, b.action)) throw E('Unknown action');
    await ensure();
    if (!PUBLIC.includes(b.action) && !verify(b.t)) throw E('Please log in again', 401);
    res.status(200).json(await f(b));
  } catch (e) {
    const code = e.code || 500;
    res.status(code).json({ error: code === 500 ? 'Something went wrong. Please try again.' : e.message });
    if (code === 500) console.error(e);
  }
};

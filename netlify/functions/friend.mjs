import { getStore } from '@netlify/blobs';
import { randomBytes, randomInt, scryptSync, timingSafeEqual } from 'node:crypto';

export const config = { path: '/api/friend' };
const db = () => getStore({ name: 'friend-draw', consistency: 'strong' });
const norm = s => String(s ?? '').trim().replace(/\s+/g, ' ').toLowerCase();
const hash = (pin, salt = randomBytes(16).toString('hex')) => ({ salt, h: scryptSync(String(pin), salt, 32).toString('hex') });
const same = (pin, rec) => timingSafeEqual(Buffer.from(hash(pin, rec.salt).h, 'hex'), Buffer.from(rec.h, 'hex'));
const reply = (body, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });
class Fail extends Error {}
const need = (ok, msg) => { if (!ok) throw new Fail(msg); };

// wrong PIN five times locks that login for ten minutes
async function checkPin(store, key, rec, pin) {
  const tries = (await store.get(key, { type: 'json' })) ?? { n: 0, until: 0 };
  need(Date.now() > tries.until, 'Too many wrong tries. Wait 10 minutes.');
  if (same(pin, rec)) { if (tries.n) await store.delete(key); return; }
  const n = tries.n + 1;
  await store.setJSON(key, n >= 5 ? { n: 0, until: Date.now() + 600000 } : { n, until: 0 });
  throw new Fail('Wrong PIN.');
}

async function students(store, id) {
  const { blobs } = await store.list({ prefix: `${id}/reg/` });
  const all = await Promise.all(blobs.map(b => store.get(b.key, { type: 'json' })));
  return all.filter(Boolean).sort((a, b) => a.name.localeCompare(b.name));
}

// made once, after registration closes; onlyIfNew keeps two requests from making two draws
async function getDraw(store, id) {
  const key = `${id}/draw`;
  let draw = await store.get(key, { type: 'json' });
  if (draw) return draw;
  const list = (await students(store, id)).map(s => s.name);
  need(list.length >= 3, 'Fewer than 3 students registered, so there is no draw.');
  const to = [...list.keys()];
  for (let i = to.length - 1; i > 0; i--) { const j = randomInt(i); [to[i], to[j]] = [to[j], to[i]]; }
  await store.setJSON(key, Object.fromEntries(list.map((n, i) => [norm(n), list[to[i]]])), { onlyIfNew: true });
  return store.get(key, { type: 'json' });
}

export default async req => {
  try {
    need(req.method === 'POST', 'POST only.');
    const q = await req.json(), store = db();

    if (q.action === 'create') {
      const minutes = Number(q.minutes);
      need(String(q.pin ?? '').length >= 6, 'Teacher PIN needs at least 6 characters.');
      need(minutes >= 1 && minutes <= 10080, 'Choose between 1 minute and 7 days.');
      const id = randomBytes(6).toString('hex');
      await store.setJSON(`${id}/meta`, { closes: Date.now() + minutes * 60000, teacher: hash(q.pin) });
      return reply({ id });
    }

    need(/^[0-9a-f]{12}$/.test(q.id), 'This class link is not valid.');
    const id = q.id, meta = await store.get(`${id}/meta`, { type: 'json' });
    need(meta, 'This class link is not valid.');
    const open = Date.now() < meta.closes;
    const name = String(q.name ?? '').trim().replace(/\s+/g, ' '), who = norm(name);
    const regKey = `${id}/reg/${encodeURIComponent(who)}`;

    if (q.action === 'status') return reply({ open, closes: meta.closes, count: (await store.list({ prefix: `${id}/reg/` })).blobs.length });

    if (q.action === 'register') {
      need(open, 'Registration is closed.');
      need(name.length >= 2 && name.length <= 30, 'Type your full name (2 to 30 letters).');
      need(/^\d{4,8}$/.test(q.pin), 'Choose a PIN of 4 to 8 digits.');
      need((await store.list({ prefix: `${id}/reg/` })).blobs.length < 100, 'This class is full.');
      const r = await store.setJSON(regKey, { name, ...hash(q.pin) }, { onlyIfNew: true });
      need(r.modified, 'That name is already registered. If it was not you, tell your teacher.');
      return reply({ ok: true });
    }

    if (q.action === 'reveal') {
      need(!open, 'Registration is still open. Come back after it closes.');
      const rec = await store.get(regKey, { type: 'json' });
      need(rec, 'That name did not register.');
      await checkPin(store, `${id}/tries/${encodeURIComponent(who)}`, rec, q.pin);
      const friend = (await getDraw(store, id))[who];
      need(friend, 'You are not in this draw. Tell your teacher.');
      return reply({ friend });
    }

    // everything below is for the teacher, and never returns who got whom
    await checkPin(store, `${id}/tries/teacher`, meta.teacher, q.pin);
    if (q.action === 'remove') { need(open, 'You can only remove names while registration is open.'); await store.delete(regKey); }
    else if (q.action === 'close') { if (open) await store.setJSON(`${id}/meta`, { ...meta, closes: Date.now() }); }
    else if (q.action === 'resetpin') {
      need(/^\d{4,8}$/.test(q.newPin), 'New PIN needs 4 to 8 digits.');
      const rec = await store.get(regKey, { type: 'json' });
      need(rec, 'That name did not register.');
      await store.setJSON(regKey, { name: rec.name, ...hash(q.newPin) });
      await store.delete(`${id}/tries/${encodeURIComponent(who)}`);
    } else need(q.action === 'list', 'Unknown action.');
    const now = q.action === 'close' ? false : open;
    return reply({ open: now, names: (await students(store, id)).map(s => s.name) });
  } catch (e) {
    if (e instanceof Fail) return reply({ error: e.message }, 400);
    console.error(e);
    return reply({ error: 'Something went wrong. Try again.' }, 500);
  }
};

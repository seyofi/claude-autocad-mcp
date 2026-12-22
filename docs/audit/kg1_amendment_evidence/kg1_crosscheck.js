// KG-1 amendment: independent second implementation (Node.js / OpenSSL) of the proposed transcript and proofs. SCRATCH, design evidence only.
const crypto = require('crypto');
const b64u = (b) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const range = (a, b) => Buffer.from(Array.from({ length: b - a }, (_, i) => a + i));
const K = range(0, 32), NC = range(0x40, 0x60), NS = range(0x60, 0x80), SID = range(0x10, 0x20);
const HELLO = { client: { name: 'claude-cad-bridge-server', pid: 4242, version: '0.1.0' }, id: '00000000-0000-4000-8000-000000000001', nonce_c: b64u(NC), type: 'hello', v: [2], want_class: 'READ' };
const ACK = { build: '0.0.0-g1a+fake', caps: ['cancel', 'cursor'], id: HELLO.id, limits: { max_frame: 1048576, max_inflight: 1, ping_ms: 5000, read_scanned: 50000, read_returned: 5000 }, max_class: 'READ', nonce_s: b64u(NS), pid: 1717, session_id: b64u(SID), type: 'hello_ack', v: 2 };
function canon(x) {
  if (x === null) return 'null';
  if (typeof x === 'boolean') return x ? 'true' : 'false';
  if (typeof x === 'number') { if (!Number.isInteger(x)) throw new Error('float'); return String(x); }
  if (typeof x === 'string') return JSON.stringify(x); // standard JSON string escaping; '+' and non-control ASCII stay literal
  if (Array.isArray(x)) return '[' + x.map(canon).join(',') + ']';
  return '{' + Object.keys(x).sort().map((k) => JSON.stringify(k) + ':' + canon(x[k])).join(',') + '}';
}
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const h = Buffer.from(canon(HELLO), 'utf8');
const ackNoProof = Object.fromEntries(Object.entries(ACK).filter(([k]) => k !== 'proof_s'));
const a = Buffer.from(canon(ackNoProof), 'utf8');
const T = crypto.createHash('sha256').update(Buffer.concat([Buffer.from('CCB2-TRANSCRIPT\0'), u32(h.length), h, u32(a.length), a])).digest();
const hm = (label, ...parts) => crypto.createHmac('sha256', K).update(Buffer.concat([Buffer.from(label), ...parts])).digest();
const ps = hm('CCB2-S\0', T, u32(1717), u32(4242));
const pc = hm('CCB2-C\0', T, ps, u32(4242), u32(1717));
const ok = hm('CCB2-OK\0', T, ps, pc);
console.log(JSON.stringify({ H_len: h.length, A_len: a.length, T_hex: T.toString('hex'), proof_s: b64u(ps), proof_c: b64u(pc), ok_proof: b64u(ok) }));

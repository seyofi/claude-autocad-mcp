// Per-message authentication amendment (CCB-IPC/3 proposal): independent second implementation (Node.js / OpenSSL). SCRATCH, design evidence only.
const crypto = require('crypto');
const b64u = (b) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const range = (a, b) => Buffer.from(Array.from({ length: b - a }, (_, i) => a + i));
const K = range(0, 32), NC = range(0x40, 0x60), NS = range(0x60, 0x80), SID = range(0x10, 0x20);
const ID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
function canon(x) {
  if (x === null) return 'null';
  if (typeof x === 'boolean') return x ? 'true' : 'false';
  if (typeof x === 'number') { if (!Number.isInteger(x)) throw new Error('float'); return String(x); }
  if (typeof x === 'string') return JSON.stringify(x);
  if (Array.isArray(x)) return '[' + x.map(canon).join(',') + ']';
  return '{' + Object.keys(x).sort().map((k) => JSON.stringify(k) + ':' + canon(x[k])).join(',') + '}';
}
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const hm = (key, ...parts) => crypto.createHmac('sha256', key).update(Buffer.concat(parts)).digest();
const L = (s) => Buffer.from(s);
const HELLO = { client: { name: 'claude-cad-bridge-server', pid: 4242, version: '0.1.0' }, id: ID(1), nonce_c: b64u(NC), type: 'hello', v: [3], want_class: 'READ' };
const ACK = { build: '0.0.0-g1a+fake', caps: ['cancel', 'cursor'], id: ID(1), limits: { max_frame: 1048576, max_inflight: 1, ping_ms: 5000, read_scanned: 50000, read_returned: 5000 }, max_class: 'READ', nonce_s: b64u(NS), pid: 1717, session_id: b64u(SID), type: 'hello_ack', v: 3 };
const h = Buffer.from(canon(HELLO)), a = Buffer.from(canon(ACK));
const T = crypto.createHash('sha256').update(Buffer.concat([L('CCB3-TRANSCRIPT\0'), u32(h.length), h, u32(a.length), a])).digest();
const ps = hm(K, L('CCB3-S\0'), T, u32(1717), u32(4242));
const pc = hm(K, L('CCB3-C\0'), T, ps, u32(4242), u32(1717));
const ok = hm(K, L('CCB3-OK\0'), T, ps, pc);
const secret = hm(K, L('CCB3-SESSION\0'), T, ps, pc);
const kc = hm(secret, L('CCB3-KEY-C2S\0\x01')), ks = hm(secret, L('CCB3-KEY-S2C\0\x01'));
const tagOf = (key, counter, payload) => hm(key, L('CCB3-FRAME\0'), u64(counter), u32(payload.length), payload);
const frame = (key, counter, msg) => { const p = Buffer.from(canon(msg)); return Buffer.concat([L('CCB3'), u32(p.length), p, tagOf(key, counter, p)]); };
const c2s = [
  { id: ID(1), seq: 1, type: 'ping', v: 3 },
  { args: {}, class: 'READ', deadline_ms: 10000, id: ID(2), seq: 2, tool: 'cad_list_documents', type: 'request', v: 3 },
  { id: ID(3), seq: 3, type: 'ping', v: 3 },
  { args: { limit: 200, types: ['LINE', 'CIRCLE'] }, class: 'READ', deadline_ms: 5000, doc: 'd-0001', id: ID(4), seq: 4, tool: 'cad_query_entities', type: 'request', v: 3 },
  { id: ID(5), seq: 5, target: ID(4), type: 'cancel', v: 3 },
  { id: ID(6), seq: 6, type: 'ping', v: 3 },
  { args: { count: 3 }, class: 'READ', deadline_ms: 10000, id: ID(7), seq: 7, tool: 'cad_get_document_summary', type: 'request', v: 3 },
  { id: ID(8), reason: 'exit', seq: 8, type: 'shutdown', v: 3 },
];
const s2c = [
  { id: ID(1), seq: 1, type: 'pong', v: 3 },
  { audit_head: '0'.repeat(64), id: ID(2), ok: true, result: { documents: [{ doc: 'd-0001', saved: true }] }, seq: 2, truncated: false, type: 'response', v: 3 },
  { id: ID(3), seq: 3, type: 'pong', v: 3 },
  { audit_head: '1'.repeat(64), id: ID(4), ok: false, error: { code: 'E_CANCELLED', message: 'Request cancelled.' }, seq: 4, type: 'response', v: 3 },
];
const sha = (bufs) => crypto.createHash('sha256').update(Buffer.concat(bufs)).digest('hex');
const vecs = [['c2s', 0, c2s[0]], ['s2c', 0, s2c[0]], ['c2s', 1, c2s[1]], ['s2c', 1, s2c[1]]].map(([d, i, m]) => { const key = d === 'c2s' ? kc : ks; const p = Buffer.from(canon(m)); return { direction: d, counter: i, payload_len: p.length, tag_hex: tagOf(key, i, p).toString('hex'), frame_hex: frame(key, i, m).toString('hex') }; });
console.log(JSON.stringify({ T_hex: T.toString('hex'), proof_s: b64u(ps), proof_c: b64u(pc), ok_proof: b64u(ok), session_secret_hex: secret.toString('hex'), K_c2s_hex: kc.toString('hex'), K_s2c_hex: ks.toString('hex'),
  vector_frames: vecs, c2s_stream_sha256: sha(c2s.map((m, i) => frame(kc, i, m))), s2c_stream_sha256: sha(s2c.map((m, i) => frame(ks, i, m))) }));

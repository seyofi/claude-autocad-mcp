// CCB-IPC/3 primitives: error codes, key schedule, frames and the closed schemas of messages the connector receives.
// Normative source: docs/AUTOCAD_CONNECTOR_PROTOCOL.md section 14 (Annex N). Mirrors src/claude_cad_bridge/ipc_protocol/.
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ClaudeCadBridge
{
    internal sealed class ProtocolException : Exception
    {
        public string Code { get; }
        public bool Fatal { get; }
        public int? RetryAfterMs { get; }

        static readonly HashSet<string> ConnectionFatal = new HashSet<string>(StringComparer.Ordinal)
        {
            "E_BAD_FRAME", "E_FRAME_TOO_LARGE", "E_BAD_JSON", "E_VERSION_UNSUPPORTED", "E_AUTH", "E_AUTH_THROTTLED",
            "E_CLIENT_REJECTED", "E_SEQ", "E_UNEXPECTED_MODIFICATION", "E_SHUTDOWN", "E_FRAME_AUTH",
        };

        public static readonly Dictionary<string, string> Messages = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["E_BAD_FRAME"] = "Malformed or timed-out frame.",
            ["E_FRAME_TOO_LARGE"] = "Frame exceeds the size limit.",
            ["E_BAD_JSON"] = "Payload is not acceptable JSON.",
            ["E_SCHEMA"] = "Message does not match its schema.",
            ["E_VERSION_UNSUPPORTED"] = "No common protocol version.",
            ["E_AUTH"] = "Authentication failed.",
            ["E_AUTH_THROTTLED"] = "Too many authentication failures.",
            ["E_CLIENT_REJECTED"] = "Peer identity check failed.",
            ["E_BUSY"] = "A request is already in progress.",
            ["E_BUSY_CLIENT"] = "Another client is connected.",
            ["E_TIMEOUT"] = "Deadline exceeded.",
            ["E_CANCELLED"] = "Request cancelled.",
            ["E_REPLAY"] = "Repeated request identifier.",
            ["E_SEQ"] = "Sequence number out of order.",
            ["E_CLASS_FORBIDDEN"] = "Operation class is not permitted.",
            ["E_CLASS_MISMATCH"] = "Declared class does not match the tool.",
            ["E_UNKNOWN_TOOL"] = "Unknown tool.",
            ["E_DOC_NOT_FOUND"] = "Unknown document.",
            ["E_DOC_CLOSED"] = "Document is closed.",
            ["E_DOC_CHANGED"] = "Document changed.",
            ["E_LIMIT"] = "Resource limit reached.",
            ["E_UNEXPECTED_MODIFICATION"] = "Unexpected modification detected; connector disabled.",
            ["E_AUDIT_UNAVAILABLE"] = "Audit trail unavailable; operation refused.",
            ["E_TARGET_MISMATCH"] = "Build target does not match the host.",
            ["E_PIPE_SQUATTED"] = "Endpoint already taken.",
            ["E_CONNECTOR_DISABLED"] = "Connector is disabled.",
            ["E_SHUTDOWN"] = "Connector is shutting down.",
            ["E_INTERNAL"] = "Internal error.",
            ["E_CONNECTOR_UNAVAILABLE"] = "Connector unavailable.",
            ["E_FRAME_AUTH"] = "Frame authentication failed.",
        };

        public ProtocolException(string code, bool? fatal = null, int? retryAfterMs = null) : base(code)
        {
            Code = code;
            Fatal = fatal ?? ConnectionFatal.Contains(code);
            RetryAfterMs = retryAfterMs;
        }
    }

    internal static class Crypto
    {
        static byte[] Label(string text) => Encoding.ASCII.GetBytes(text + "\0");

        static readonly byte[] LTranscript = Label("CCB3-TRANSCRIPT");
        static readonly byte[] LS = Label("CCB3-S");
        static readonly byte[] LC = Label("CCB3-C");
        static readonly byte[] LOk = Label("CCB3-OK");
        static readonly byte[] LSession = Label("CCB3-SESSION");
        static readonly byte[] LKeyC2S = Label("CCB3-KEY-C2S");
        static readonly byte[] LKeyS2C = Label("CCB3-KEY-S2C");
        static readonly byte[] LFrame = Label("CCB3-FRAME");

        public static byte[] Cat(params byte[][] parts)
        {
            int n = 0;
            foreach (var p in parts) n += p.Length;
            var outp = new byte[n];
            int at = 0;
            foreach (var p in parts) { Buffer.BlockCopy(p, 0, outp, at, p.Length); at += p.Length; }
            return outp;
        }

        public static byte[] U32(uint value)
        {
            var b = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(b, value);
            return b;
        }

        public static byte[] U64(ulong value)
        {
            var b = new byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(b, value);
            return b;
        }

        public static byte[] Hmac(byte[] key, params byte[][] parts) => HMACSHA256.HashData(key, Cat(parts));

        public static byte[] TranscriptHash(Dictionary<string, object> hello, Dictionary<string, object> helloAck)
        {
            var ack = Json.Obj();
            foreach (var kv in helloAck) if (kv.Key != "proof_s") ack[kv.Key] = kv.Value;
            byte[] h = Json.Canonical(hello), a = Json.Canonical(ack);
            return SHA256.HashData(Cat(LTranscript, U32((uint)h.Length), h, U32((uint)a.Length), a));
        }

        public static byte[] ProofS(byte[] key, byte[] t, uint pidConnector, uint pidClient) => Hmac(key, LS, t, U32(pidConnector), U32(pidClient));

        public static byte[] ProofC(byte[] key, byte[] t, byte[] proofS, uint pidClient, uint pidConnector) => Hmac(key, LC, t, proofS, U32(pidClient), U32(pidConnector));

        public static byte[] OkProof(byte[] key, byte[] t, byte[] proofS, byte[] proofC) => Hmac(key, LOk, t, proofS, proofC);

        public static void SessionKeys(byte[] key, byte[] t, byte[] proofS, byte[] proofC, out byte[] secret, out byte[] c2s, out byte[] s2c)
        {
            secret = Hmac(key, LSession, t, proofS, proofC);
            c2s = Hmac(secret, LKeyC2S, new byte[] { 1 });
            s2c = Hmac(secret, LKeyS2C, new byte[] { 1 });
        }

        public static byte[] FrameTag(byte[] key, ulong counter, byte[] payload) => Hmac(key, LFrame, U64(counter), U32((uint)payload.Length), payload);

        public static string B64u(byte[] raw) => Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        public static byte[] B64uDecode(string text, int length)
        {
            if (text == null || text.Length == 0) throw new ProtocolException("E_SCHEMA");
            foreach (char c in text)
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) throw new ProtocolException("E_SCHEMA");
            string std = text.Replace('-', '+').Replace('_', '/');
            std += new string('=', (4 - std.Length % 4) % 4);
            byte[] raw;
            try { raw = Convert.FromBase64String(std); }
            catch (FormatException) { throw new ProtocolException("E_SCHEMA"); }
            if (raw.Length != length || B64u(raw) != text) throw new ProtocolException("E_SCHEMA");
            return raw;
        }

        public static bool KeyIsSane(byte[] key)
        {
            if (key == null || key.Length != 32) return false;
            foreach (byte b in key) if (b != key[0]) return true;
            return false;
        }

        public static string Hex(byte[] raw) => Convert.ToHexString(raw).ToLowerInvariant();
    }

    internal sealed class Frame
    {
        public Dictionary<string, object> Message;
        public ProtocolException Error;
        public long Counter = -1;
    }

    /// Incremental, lazy decoder for one direction (N-7): magic, length, size from the header, tag, then strict JSON.
    internal sealed class FrameDecoder
    {
        public const int HeaderLen = 8;
        public const int TagLen = 32;
        public const int HsMaxPayload = 4096;
        public const int DefaultMaxPayload = 1048576;
        public const int HardMaxPayload = 4194304;
        public const long CounterLast = 4294967295L;
        static readonly byte[] Magic = { 0x43, 0x43, 0x42, 0x33 };

        readonly Func<double> _clock;
        int _max;
        readonly double _timeout;
        byte[] _buf = new byte[8192];
        int _len;
        byte[] _key;
        double? _started;
        ProtocolException _error;

        public bool Tagged { get; private set; }
        public long RxCounter { get; private set; }
        public int Buffered => _len;
        public bool Dead => _error != null;

        public FrameDecoder(Func<double> clock, int maxPayload, double timeout)
        {
            _clock = clock;
            _max = Math.Min(maxPayload, HardMaxPayload);
            _timeout = timeout;
        }

        public void Activate(byte[] key)
        {
            if (Tagged) throw new InvalidOperationException("the frame-tagging latch is one-way");
            if (key == null || key.Length != 32) throw new ArgumentException("a direction key is exactly 32 bytes");
            _key = key;
            Tagged = true;
        }

        Frame Die(string code)
        {
            _error = new ProtocolException(code);
            _len = 0;
            return new Frame { Error = _error };
        }

        public void Push(byte[] data, int count)
        {
            if (_error != null || count == 0) return;
            if (_started == null) _started = _clock();
            else if (_len > 0 && _clock() - _started.Value >= _timeout) { Die("E_BAD_FRAME"); return; }
            if (_len + count > _buf.Length)
            {
                int size = _buf.Length;
                while (size < _len + count) size *= 2;
                Array.Resize(ref _buf, size);
            }
            Buffer.BlockCopy(data, 0, _buf, _len, count);
            _len += count;
        }

        public Frame Pull()
        {
            if (_error != null) return new Frame { Error = _error };
            if (_len == 0) { _started = null; return null; }
            int k = Math.Min(_len, 4);
            for (int i = 0; i < k; i++) if (_buf[i] != Magic[i]) return Die("E_BAD_FRAME");
            if (_len < HeaderLen) return null;
            uint n = BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(_buf, 4, 4));
            if (n == 0) return Die("E_BAD_JSON");
            if (n > (uint)(Tagged ? _max : HsMaxPayload)) return Die("E_FRAME_TOO_LARGE");
            int need = HeaderLen + (int)n + (Tagged ? TagLen : 0);
            if (_len < need) return null;
            var payload = new byte[n];
            Buffer.BlockCopy(_buf, HeaderLen, payload, 0, (int)n);
            long counter = -1;
            if (Tagged)
            {
                if (RxCounter > CounterLast) return Die("E_LIMIT");
                var tag = new byte[TagLen];
                Buffer.BlockCopy(_buf, HeaderLen + (int)n, tag, 0, TagLen);
                if (!CryptographicOperations.FixedTimeEquals(Crypto.FrameTag(_key, (ulong)RxCounter, payload), tag)) return Die("E_FRAME_AUTH");
                counter = RxCounter;
                RxCounter++;
            }
            Buffer.BlockCopy(_buf, need, _buf, 0, _len - need);
            _len -= need;
            _started = _len > 0 ? _clock() : (double?)null;
            try { return new Frame { Message = Json.Decode(payload), Counter = counter }; }
            catch (ProtocolException err)
            {
                if (err.Fatal) return Die(err.Code);
                return new Frame { Error = err, Counter = counter };
            }
        }

        public void CheckTimeout()
        {
            if (_error == null && _started != null && _len > 0 && _clock() - _started.Value >= _timeout)
            {
                Die("E_BAD_FRAME");
                throw new ProtocolException("E_BAD_FRAME");
            }
        }

        public static byte[] Encode(Dictionary<string, object> message)
        {
            byte[] payload = Json.Canonical(message);
            if (payload.Length > HsMaxPayload) throw new ProtocolException("E_FRAME_TOO_LARGE");
            return Crypto.Cat(Magic, Crypto.U32((uint)payload.Length), payload);
        }

        public static byte[] EncodeTagged(Dictionary<string, object> message, byte[] key, long counter, int maxPayload)
        {
            if (counter < 0 || counter > CounterLast) throw new ProtocolException("E_LIMIT");
            byte[] payload = Json.Canonical(message);
            if (payload.Length > Math.Min(maxPayload, HardMaxPayload)) throw new ProtocolException("E_FRAME_TOO_LARGE");
            return Crypto.Cat(Magic, Crypto.U32((uint)payload.Length), payload, Crypto.FrameTag(key, (ulong)counter, payload));
        }
    }

    /// Closed schemas of the messages a connector accepts (PROTOCOL sections 3-5). Unknown or missing members are E_SCHEMA.
    internal static class Schemas
    {
        static readonly Regex Uuid4 = new Regex(@"\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z");
        static readonly Regex Tool = new Regex(@"\A[a-z][a-z0-9_]{0,63}\z");
        static readonly Regex Doc = new Regex(@"\A[A-Za-z0-9_-]{1,64}\z");
        static readonly Regex Name = new Regex(@"\A[A-Za-z0-9._-]{1,64}\z");
        static readonly Regex Version = new Regex(@"\A[A-Za-z0-9.+-]{1,32}\z");
        public const long SeqMax = 2147483647L;
        public static readonly HashSet<string> ReservedTypes = new HashSet<string>(StringComparer.Ordinal) { "propose", "challenge", "commit", "decision" };

        static ProtocolException Bad() => new ProtocolException("E_SCHEMA");

        static void Members(Dictionary<string, object> m, string[] required, string[] optional = null)
        {
            int seen = 0;
            foreach (string name in required)
            {
                if (!m.ContainsKey(name)) throw Bad();
                seen++;
            }
            if (optional != null)
                foreach (string name in optional) if (m.ContainsKey(name)) seen++;
            if (m.Count != seen) throw Bad();
        }

        static void Int(object v, long lo, long hi)
        {
            if (v is not long n || n < lo || n > hi) throw Bad();
        }

        static void Text(object v, Regex pattern)
        {
            if (v is not string s || !pattern.IsMatch(s)) throw Bad();
        }

        static void Const(object v, string expected)
        {
            if (v is not string s || s != expected) throw Bad();
        }

        static void B64(object v, int length)
        {
            if (v is not string s) throw Bad();
            Crypto.B64uDecode(s, length);
        }

        static void Class(object v)
        {
            if (v is not string s || (s != "READ" && s != "PROPOSE" && s != "COMMIT")) throw Bad();
        }

        static void V3(object v)
        {
            if (v is not long n || n != 3) throw Bad();
        }

        /// Returns the message type if the message is valid in the client-to-connector direction.
        public static string Validate(Dictionary<string, object> m)
        {
            if (!m.TryGetValue("type", out object t) || t is not string kind) throw Bad();
            if (ReservedTypes.Contains(kind)) throw new ProtocolException("E_CLASS_FORBIDDEN");
            switch (kind)
            {
                case "hello":
                    Members(m, new[] { "client", "id", "nonce_c", "type", "v", "want_class" });
                    if (m["client"] is not Dictionary<string, object> client) throw Bad();
                    Members(client, new[] { "name", "pid", "version" });
                    Text(client["name"], Name); Int(client["pid"], 1, SeqMax); Text(client["version"], Version);
                    Text(m["id"], Uuid4); B64(m["nonce_c"], 32);
                    if (m["v"] is not List<object> versions || versions.Count < 1 || versions.Count > 8) throw Bad();
                    foreach (var item in versions) Int(item, 0, 65535);
                    Class(m["want_class"]);
                    return kind;
                case "auth":
                    Members(m, new[] { "id", "proof_c", "session_id", "type" });
                    Text(m["id"], Uuid4); B64(m["proof_c"], 32); B64(m["session_id"], 16);
                    return kind;
                case "request":
                    Members(m, new[] { "args", "class", "deadline_ms", "id", "seq", "tool", "type", "v" }, new[] { "doc" });
                    if (m["args"] is not Dictionary<string, object>) throw Bad();
                    Class(m["class"]); Int(m["deadline_ms"], 100, 60000);
                    if (m.TryGetValue("doc", out object doc)) Text(doc, Doc);
                    Text(m["id"], Uuid4); Int(m["seq"], 1, SeqMax); Text(m["tool"], Tool); V3(m["v"]);
                    return kind;
                case "cancel":
                    Members(m, new[] { "id", "seq", "target", "type", "v" });
                    Text(m["id"], Uuid4); Int(m["seq"], 1, SeqMax); Text(m["target"], Uuid4); V3(m["v"]);
                    return kind;
                case "ping":
                case "pong":
                    Members(m, new[] { "id", "seq", "type", "v" });
                    Text(m["id"], Uuid4); Int(m["seq"], 1, SeqMax); V3(m["v"]);
                    return kind;
                case "shutdown":
                    Members(m, new[] { "id", "reason", "seq", "type", "v" });
                    Text(m["id"], Uuid4);
                    if (m["reason"] is not string reason || (reason != "exit" && reason != "fault" && reason != "limit")) throw Bad();
                    Int(m["seq"], 1, SeqMax); V3(m["v"]);
                    return kind;
                default:
                    throw Bad();
            }
        }

        public static bool IsValidShutdown(Dictionary<string, object> m)
        {
            if (m == null || !m.TryGetValue("type", out object t) || !(t is string s) || s != "shutdown") return false;
            try { Validate(m); return true; }
            catch (ProtocolException) { return false; }
        }

        public static string SafeId(Dictionary<string, object> m)
        {
            if (m != null && m.TryGetValue("id", out object v) && v is string s && Uuid4.IsMatch(s)) return s;
            return null;
        }

        public static long? SafeSeq(Dictionary<string, object> m)
        {
            if (m != null && m.TryGetValue("seq", out object v) && v is long n && n >= 1 && n <= SeqMax) return n;
            return null;
        }

        public static string MakeUuid4(byte[] raw16)
        {
            var b = (byte[])raw16.Clone();
            b[6] = (byte)((b[6] & 0x0F) | 0x40);
            b[8] = (byte)((b[8] & 0x3F) | 0x80);
            string h = Crypto.Hex(b);
            return h.Substring(0, 8) + "-" + h.Substring(8, 4) + "-" + h.Substring(12, 4) + "-" + h.Substring(16, 4) + "-" + h.Substring(20);
        }
    }
}

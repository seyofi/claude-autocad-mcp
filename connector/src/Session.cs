// Connector-side session state machine of CCB-IPC/3 (Annex N-10, N-11). A port of src/claude_cad_bridge/ipc_protocol/session.py.
// No AutoCAD or pipe code here: bytes in, bytes out, one thread.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ClaudeCadBridge
{
    internal interface IToolTask
    {
        /// Returns null until the work is finished; throws ProtocolException to answer with an error code.
        TaskResult Step();
        void Abort();
    }

    internal sealed class TaskResult
    {
        public Dictionary<string, object> Data;
        public bool Truncated;
        public string Next;
    }

    internal sealed class ToolDef
    {
        public string Name;
        public string Klass = "READ";
        public Func<Dictionary<string, object>, string, IToolTask> MakeTask;
    }

    /// Hash-chained, metadata-only audit records (PROTOCOL section 11).
    internal sealed class AuditChain
    {
        static readonly HashSet<string> Allowed = new HashSet<string>(StringComparer.Ordinal)
        {
            "type", "ts_utc", "request_id", "session_id", "tool", "class", "doc_id_hash", "decision", "decision_source", "result",
            "entities_returned", "bytes_out", "duration_ms", "client_pid", "reason", "count", "last_hash",
            "code", "cause", "counter", "rx_counter", "tx_counter", "unanswered",
        };
        readonly string _path;
        readonly object _lock = new object();
        long _count;
        public string Head { get; private set; } = new string('0', 64);

        public AuditChain(string path) { _path = path; }

        public void Append(Dictionary<string, object> fields)
        {
            lock (_lock)
            {
                var record = Json.Obj();
                foreach (var kv in fields)
                {
                    if (kv.Value == null) continue;
                    if (!Allowed.Contains(kv.Key)) throw new ArgumentException("audit field not on the metadata allow-list");
                    record[kv.Key] = kv.Value;
                }
                record["ts_utc"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
                record["seq"] = _count + 1;
                string hash = Crypto.Hex(SHA256.HashData(Crypto.Cat(Encoding.ASCII.GetBytes(Head), Json.Canonical(record))));
                record["prev_hash"] = Head;
                record["hash"] = hash;
                try
                {
                    using var stream = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read);
                    byte[] line = Crypto.Cat(Json.Canonical(record), new byte[] { 0x0A });
                    stream.Write(line, 0, line.Length);
                    stream.Flush(true);
                }
                catch (Exception e) when (e is IOException || e is UnauthorizedAccessException)
                {
                    throw new ProtocolException("E_AUDIT_UNAVAILABLE");
                }
                _count++;
                Head = hash;
            }
        }
    }

    internal sealed class AuthThrottle
    {
        readonly List<double> _failures = new List<double>();
        double _lockedUntil;

        public void Check(double now)
        {
            if (now < _lockedUntil) throw new ProtocolException("E_AUTH_THROTTLED");
        }

        public void RecordFailure(double now)
        {
            _failures.RemoveAll(t => now - t > 60.0);
            _failures.Add(now);
            if (_failures.Count >= 3)
            {
                _lockedUntil = now + 60.0;
                _failures.Clear();
            }
        }
    }

    internal sealed class PeerInfo
    {
        public uint Pid;
        public string Image = "";
        public string CommandLine = "";
    }

    internal sealed class Connector
    {
        const int NonceMemory = 4096;
        public readonly byte[] Key;
        public readonly uint Pid;
        public readonly string Build;
        public readonly Func<double> Clock;
        public readonly Dictionary<string, ToolDef> Tools;
        public readonly AuditChain Audit;
        public readonly AuthThrottle Throttle = new AuthThrottle();
        public readonly string CommandLineMarker;
        public volatile bool Enabled;
        public double LastRequest;
        readonly HashSet<string> _nonces = new HashSet<string>(StringComparer.Ordinal);
        readonly Queue<string> _nonceOrder = new Queue<string>();
        readonly HashSet<string> _sessionIds = new HashSet<string>(StringComparer.Ordinal);
        readonly byte[] _auditSalt = RandomNumberGenerator.GetBytes(16);

        public Connector(byte[] key, uint pid, string build, Func<double> clock, Dictionary<string, ToolDef> tools, AuditChain audit, string commandLineMarker)
        {
            if (!Crypto.KeyIsSane(key)) throw new ProtocolException("E_INTERNAL");
            Key = key; Pid = pid; Build = build; Clock = clock; Tools = tools; Audit = audit; CommandLineMarker = commandLineMarker;
            LastRequest = clock();
        }

        public void RememberNonce(byte[] nonce)
        {
            string id = Crypto.Hex(nonce);
            if (!_nonces.Add(id)) throw new ProtocolException("E_AUTH");
            _nonceOrder.Enqueue(id);
            while (_nonceOrder.Count > NonceMemory) _nonces.Remove(_nonceOrder.Dequeue());
        }

        public byte[] NewSessionId()
        {
            for (int i = 0; i < 8; i++)
            {
                byte[] candidate = RandomNumberGenerator.GetBytes(16);
                if (_sessionIds.Add(Crypto.Hex(candidate))) return candidate;
            }
            throw new ProtocolException("E_INTERNAL");
        }

        public string DocHash(string doc)
        {
            if (doc == null) return null;
            return Crypto.Hex(SHA256.HashData(Crypto.Cat(_auditSalt, Encoding.UTF8.GetBytes(doc)))).Substring(0, 16);
        }

        public void Note(string kind, string result)
        {
            var f = Json.Obj();
            f["type"] = kind; f["result"] = result;
            try { Audit.Append(f); } catch (ProtocolException) { }
        }

        public ConnectorSession Accept(PeerInfo peer)
        {
            if (!Enabled) throw new ProtocolException("E_CONNECTOR_DISABLED");
            Throttle.Check(Clock());
            return new ConnectorSession(this, peer);
        }
    }

    internal sealed class ConnectorSession
    {
        const double HandshakeTimeout = 5.0;
        const double GraceTimeout = 5.0;
        const double Heartbeat = 5.0;
        const int HeartbeatMisses = 3;
        const int MaxSeenIds = 65536;
        const long CounterLast = FrameDecoder.CounterLast;

        enum State { AwaitHello, AwaitAuth, Ready, Closed }

        sealed class Pending
        {
            public string Id;
            public long Seq;
            public double Start, Deadline;
            public bool Cancel;
        }

        readonly Connector _conn;
        readonly PeerInfo _peer;
        readonly FrameDecoder _decoder;
        State _state = State.AwaitHello;
        bool _finSent, _finReceived;
        double _t0, _lastIn;
        double? _graceStarted;
        long _inSeq, _outSeq, _txCounter;
        byte[] _txKey;
        readonly HashSet<string> _ids = new HashSet<string>(StringComparer.Ordinal);
        IToolTask _task;
        Pending _pending;
        byte[] _sessionId, _transcript, _proofS;

        public bool Closed => _state == State.Closed;
        public bool Graceful { get; private set; }
        public string CloseCode { get; private set; }

        public ConnectorSession(Connector conn, PeerInfo peer)
        {
            _conn = conn;
            _peer = peer;
            _decoder = new FrameDecoder(conn.Clock, FrameDecoder.DefaultMaxPayload, 5.0);
            _t0 = _lastIn = conn.Clock();
        }

        double Now => _conn.Clock();

        static Dictionary<string, object> Fields(params object[] pairs)
        {
            var d = Json.Obj();
            for (int i = 0; i < pairs.Length; i += 2) d[(string)pairs[i]] = pairs[i + 1];
            return d;
        }

        void AuditSoft(Dictionary<string, object> fields)
        {
            if (_sessionId != null) fields["session_id"] = Crypto.B64u(_sessionId);
            try { _conn.Audit.Append(fields); } catch (ProtocolException) { }
        }

        string NewId() => Schemas.MakeUuid4(RandomNumberGenerator.GetBytes(16));

        byte[] Send(Dictionary<string, object> message)
        {
            if (_state != State.Ready || _finSent || _txKey == null) return Array.Empty<byte>();
            if (_txCounter >= CounterLast && (string)message["type"] != "shutdown") return Shutdown("limit");
            byte[] frame = FrameDecoder.EncodeTagged(message, _txKey, _txCounter, FrameDecoder.DefaultMaxPayload);
            _txCounter++;
            return frame;
        }

        byte[] Error(string code, string mid, long? seq, int? retryAfterMs = null)
        {
            var error = Fields("code", code, "message", ProtocolException.Messages[code]);
            if (retryAfterMs != null) error["retry_after_ms"] = (long)retryAfterMs.Value;
            return Send(Fields("audit_head", _conn.Audit.Head, "error", error, "id", mid, "ok", false, "seq", seq.HasValue ? (object)seq.Value : null, "type", "response", "v", 3L));
        }

        void End(bool graceful, string code = null, string cause = null, bool abrupt = false)
        {
            if (Closed) return;
            if (_task != null) AbortTask();
            _state = State.Closed;
            CloseCode = code;
            Graceful = graceful;
            var f = Fields("type", "session_end", "result", graceful ? "graceful" : "failed");
            if (code != null) f["code"] = code;
            if (cause != null) f["cause"] = cause;
            AuditSoft(f);
            if (abrupt) AuditSoft(Fields("type", "abrupt_end", "cause", cause ?? "unknown", "rx_counter", _decoder.RxCounter, "tx_counter", _txCounter));
        }

        byte[] Fatal(string code, string cause = null)
        {
            if (code == "E_FRAME_AUTH") AuditSoft(Fields("type", "frame_auth_failure", "counter", _decoder.RxCounter));
            End(false, code, cause);
            return Array.Empty<byte>();
        }

        void CheckTerminated()
        {
            if (_state == State.Ready && _finSent && _finReceived) End(true);
        }

        void AbortTask()
        {
            IToolTask task = _task;
            _task = null;
            _pending = null;
            if (task != null)
            {
                try { task.Abort(); } catch (Exception) { /* an aborting task must never break the session */ }
            }
        }

        public void Disconnect()
        {
            if (Closed) return;
            if (_state != State.Ready)
            {
                AuditSoft(Fields("type", "auth", "result", "E_AUTH", "reason", "eof_during_handshake"));
                End(false, "E_AUTH", "eof_during_handshake");
                return;
            }
            End(false, null, _decoder.Buffered > 0 ? "eof_mid_frame" : _finReceived ? "eof_before_local_fin" : "eof_before_fin", abrupt: true);
        }

        public void WriteFailed()
        {
            if (!Closed) End(false, null, "transport_error", abrupt: true);
        }

        public byte[] Shutdown(string reason)
        {
            if (Closed) return Array.Empty<byte>();
            if (_state != State.Ready)
            {
                AuditSoft(Fields("type", "auth", "result", "E_SHUTDOWN", "reason", "shutdown_" + reason));
                End(false, "E_SHUTDOWN", "shutdown_before_auth");
                return Array.Empty<byte>();
            }
            if (_finSent) return Array.Empty<byte>();
            var outp = new MemoryStream();
            if (_pending != null)
            {
                if (_txCounter < CounterLast) Put(outp, AbortWith("E_SHUTDOWN"));
                else AbortTask();
            }
            _outSeq++;
            Put(outp, Send(Fields("id", NewId(), "reason", reason, "seq", _outSeq, "type", "shutdown", "v", 3L)));
            _finSent = true;
            if (_graceStarted == null) _graceStarted = Now;
            AuditSoft(Fields("type", "shutdown_sent", "reason", reason));
            CheckTerminated();
            return outp.ToArray();
        }

        static void Put(MemoryStream stream, byte[] bytes) => stream.Write(bytes, 0, bytes.Length);

        public byte[] Receive(byte[] data, int count)
        {
            if (Closed) return Array.Empty<byte>();
            _lastIn = Now;
            if (_state == State.Ready && _finReceived && count > 0) return Fatal("E_SEQ", "bytes_after_fin");
            _decoder.Push(data, count);
            var outp = new MemoryStream();
            while (!Closed)
            {
                Frame frame = _decoder.Pull();
                if (frame == null) break;
                Put(outp, frame.Error != null ? OnError(frame.Error, null) : OnMessage(frame));
            }
            return outp.ToArray();
        }

        byte[] OnError(ProtocolException err, Dictionary<string, object> message)
        {
            AuditSoft(Fields("type", "reject", "result", err.Code));
            if (_state != State.Ready)
            {
                End(false, err.Code, "pre_auth_error"); // no response body before authentication (no oracle)
                return Array.Empty<byte>();
            }
            if (err.Fatal) return Fatal(err.Code);
            return Error(err.Code, Schemas.SafeId(message), Schemas.SafeSeq(message), err.RetryAfterMs);
        }

        byte[] OnMessage(Frame frame)
        {
            switch (_state)
            {
                case State.AwaitHello: return OnHello(frame.Message);
                case State.AwaitAuth: return OnAuth(frame.Message);
                default: return OnReady(frame.Message, frame.Counter);
            }
        }

        byte[] PreAuthFail(string code, string reason)
        {
            AuditSoft(Fields("type", "auth", "result", code, "reason", reason));
            End(false, code, reason);
            return Array.Empty<byte>();
        }

        static string TypeOf(Dictionary<string, object> m) => m.TryGetValue("type", out object t) ? t as string : null;

        byte[] OnHello(Dictionary<string, object> message)
        {
            if (TypeOf(message) != "hello") return PreAuthFail("E_AUTH", "first_message_not_hello");
            byte[] nonceC;
            try
            {
                Schemas.Validate(message);
                _conn.Throttle.Check(Now);
                var client = (Dictionary<string, object>)message["client"];
                if ((long)client["pid"] != _peer.Pid) throw new ProtocolException("E_CLIENT_REJECTED");
                // Heuristic peer check (PROTOCOL 3.2): not a boundary against the same user.
                if (_conn.CommandLineMarker != null && _peer.CommandLine.IndexOf(_conn.CommandLineMarker, StringComparison.Ordinal) < 0) throw new ProtocolException("E_CLIENT_REJECTED");
                if (!((List<object>)message["v"]).Contains(3L)) throw new ProtocolException("E_VERSION_UNSUPPORTED");
                nonceC = Crypto.B64uDecode((string)message["nonce_c"], 32);
                _conn.RememberNonce(nonceC);
                _sessionId = _conn.NewSessionId();
            }
            catch (ProtocolException err) { return PreAuthFail(err.Code, "hello_rejected"); }
            var ack = Fields(
                "build", _conn.Build,
                "caps", new List<object> { "cancel", "cursor" },
                "id", message["id"],
                "limits", Fields("max_frame", (long)FrameDecoder.DefaultMaxPayload, "max_inflight", 1L, "ping_ms", 5000L, "read_scanned", 50000L, "read_returned", 5000L),
                "max_class", "READ",
                "nonce_s", Crypto.B64u(RandomNumberGenerator.GetBytes(32)),
                "pid", (long)_conn.Pid,
                "session_id", Crypto.B64u(_sessionId),
                "type", "hello_ack",
                "v", 3L);
            _transcript = Crypto.TranscriptHash(message, ack);
            _proofS = Crypto.ProofS(_conn.Key, _transcript, _conn.Pid, _peer.Pid);
            ack["proof_s"] = Crypto.B64u(_proofS);
            _state = State.AwaitAuth;
            return FrameDecoder.Encode(ack);
        }

        byte[] OnAuth(Dictionary<string, object> message)
        {
            if (TypeOf(message) != "auth") return PreAuthFail("E_AUTH", "expected_auth");
            try { Schemas.Validate(message); }
            catch (ProtocolException err) { return PreAuthFail(err.Code, "auth_rejected"); }
            byte[] expected = Crypto.ProofC(_conn.Key, _transcript, _proofS, _peer.Pid, _conn.Pid);
            bool proofOk = CryptographicOperations.FixedTimeEquals(expected, Crypto.B64uDecode((string)message["proof_c"], 32));
            bool sessionOk = (string)message["session_id"] == Crypto.B64u(_sessionId);
            if (!(proofOk && sessionOk))
            {
                _conn.Throttle.RecordFailure(Now);
                return PreAuthFail("E_AUTH", "bad_proof");
            }
            AuditSoft(Fields("type", "auth", "result", "ok", "client_pid", (long)_peer.Pid));
            byte[] confirmation = Crypto.OkProof(_conn.Key, _transcript, _proofS, expected);
            byte[] authOk = FrameDecoder.Encode(Fields("audit_head", _conn.Audit.Head, "id", message["id"], "ok_proof", Crypto.B64u(confirmation), "type", "auth_ok"));
            // T-1: the one-way latch, atomic with emitting auth_ok (the last untagged frame).
            Crypto.SessionKeys(_conn.Key, _transcript, _proofS, expected, out _, out byte[] c2s, out byte[] s2c);
            _decoder.Activate(c2s);
            _txKey = s2c;
            _txCounter = 0;
            _state = State.Ready;
            AuditSoft(Fields("type", "session_start", "result", "ok"));
            return authOk;
        }

        byte[] OnReady(Dictionary<string, object> message, long counter)
        {
            string kind = TypeOf(message);
            bool fin = Schemas.IsValidShutdown(message);
            if (counter == CounterLast && !fin) return OnError(new ProtocolException("E_LIMIT", fatal: true), message);
            if (kind == "hello" || kind == "hello_ack" || kind == "auth" || kind == "auth_ok")
            {
                AuditSoft(Fields("type", "reject", "result", "E_AUTH"));
                return Fatal("E_AUTH", "handshake_message_after_auth");
            }
            long? seq = Schemas.SafeSeq(message);
            if (kind != null && Schemas.ReservedTypes.Contains(kind))
            {
                if (seq == _inSeq + 1) _inSeq = seq.Value;
                return OnError(new ProtocolException("E_CLASS_FORBIDDEN"), message);
            }
            if (seq == null) return OnError(new ProtocolException("E_SCHEMA"), message);
            if (seq.Value != _inSeq + 1) return OnError(new ProtocolException("E_SEQ"), message);
            _inSeq = seq.Value;
            try { Schemas.Validate(message); }
            catch (ProtocolException err)
            {
                if (kind == "shutdown") AuditSoft(Fields("type", "schema_error", "code", err.Code));
                return OnError(err, message);
            }
            string mid = (string)message["id"];
            if (_ids.Contains(mid)) return OnError(new ProtocolException("E_REPLAY"), message);
            if (_ids.Count >= MaxSeenIds) return OnError(new ProtocolException("E_LIMIT", fatal: true), message);
            _ids.Add(mid);
            if (kind == "shutdown") return OnPeerShutdown();
            if (_finSent)
            {
                if (kind == "request") AuditSoft(Fields("type", "request_discarded", "cause", "after_local_fin"));
                return Array.Empty<byte>();
            }
            switch (kind)
            {
                case "ping": return Send(Fields("id", mid, "seq", seq.Value, "type", "pong", "v", 3L));
                case "pong": return Array.Empty<byte>();
                case "cancel":
                    if (_pending != null && _pending.Id == (string)message["target"]) _pending.Cancel = true;
                    else AuditSoft(Fields("type", "cancel_ignored", "request_id", message["target"]));
                    return Array.Empty<byte>();
                default: return OnRequest(message);
            }
        }

        byte[] OnPeerShutdown()
        {
            if (_decoder.Buffered > 0) return Fatal("E_SEQ", "bytes_after_fin");
            _finReceived = true;
            if (_graceStarted == null) _graceStarted = Now;
            AuditSoft(Fields("type", "shutdown_received"));
            var outp = new MemoryStream();
            if (_pending != null && !_finSent) Put(outp, AbortWith("E_CANCELLED"));
            if (!_finSent) Put(outp, Shutdown("exit"));
            CheckTerminated();
            return outp.ToArray();
        }

        byte[] OnRequest(Dictionary<string, object> message)
        {
            string mid = (string)message["id"];
            long seq = (long)message["seq"];
            string name = (string)message["tool"];
            _conn.Tools.TryGetValue(name, out ToolDef tool);
            string code = null;
            if (tool == null) code = "E_UNKNOWN_TOOL";
            else if ((string)message["class"] != tool.Klass) code = "E_CLASS_MISMATCH";
            else if (tool.Klass != "READ") code = "E_CLASS_FORBIDDEN";
            else if (_task != null)
            {
                AuditSoft(Fields("type", "reject", "request_id", mid, "tool", name, "result", "E_BUSY"));
                return Error("E_BUSY", mid, seq, 200);
            }
            if (code != null)
            {
                var f = Fields("type", "reject", "request_id", mid, "result", code);
                if (tool != null) f["tool"] = name;
                AuditSoft(f);
                return Error(code, mid, seq);
            }
            string doc = message.TryGetValue("doc", out object d) ? (string)d : null;
            try
            {
                var begin = Fields("type", "begin", "request_id", mid, "tool", tool.Name, "class", tool.Klass, "doc_id_hash", _conn.DocHash(doc), "session_id", Crypto.B64u(_sessionId));
                _conn.Audit.Append(begin);
            }
            catch (ProtocolException) { return Error("E_AUDIT_UNAVAILABLE", mid, seq); } // fail closed: nothing was executed
            IToolTask task;
            try { task = tool.MakeTask((Dictionary<string, object>)message["args"], doc); }
            catch (ProtocolException err) { return FinishError(err.Code, mid, seq); }
            catch (Exception) { return FinishError("E_INTERNAL", mid, seq); }
            double now = Now;
            _conn.LastRequest = now;
            _task = task;
            _pending = new Pending { Id = mid, Seq = seq, Start = now, Deadline = now + (long)message["deadline_ms"] / 1000.0 };
            return Array.Empty<byte>();
        }

        /// Runs one slice of the pending task.
        public byte[] Pump()
        {
            if (Closed || _task == null || _pending == null) return Array.Empty<byte>();
            if (_pending.Cancel) return AbortWith("E_CANCELLED");
            if (Now > _pending.Deadline) return AbortWith("E_TIMEOUT");
            TaskResult result;
            try { result = _task.Step(); }
            catch (ProtocolException err)
            {
                byte[] reply = AbortWith(err.Code);
                if (err.Code == "E_UNEXPECTED_MODIFICATION")
                {
                    _conn.Enabled = false; // the read-only invariant was violated: the connector is latched off
                    reply = Crypto.Cat(reply, Shutdown("fault"));
                }
                return reply;
            }
            catch (Exception) { return AbortWith("E_INTERNAL"); }
            if (result == null) return Array.Empty<byte>();
            return FinishOk(result);
        }

        byte[] AbortWith(string code)
        {
            Pending pending = _pending;
            AbortTask();
            return FinishError(code, pending.Id, pending.Seq);
        }

        byte[] FinishError(string code, string mid, long seq)
        {
            _task = null;
            _pending = null;
            AuditSoft(Fields("type", "end", "request_id", mid, "result", code));
            return Error(code, mid, seq);
        }

        byte[] FinishOk(TaskResult result)
        {
            Pending pending = _pending;
            _task = null;
            _pending = null;
            AuditSoft(Fields("type", "end", "request_id", pending.Id, "result", "ok", "duration_ms", (long)((Now - pending.Start) * 1000)));
            var response = Fields("audit_head", _conn.Audit.Head, "id", pending.Id, "ok", true, "result", result.Data, "seq", pending.Seq, "truncated", result.Truncated, "type", "response", "v", 3L);
            if (result.Next != null) response["next"] = result.Next;
            try { return Send(response); }
            catch (ProtocolException err) { return Error(err.Code == "E_FRAME_TOO_LARGE" ? "E_LIMIT" : "E_INTERNAL", pending.Id, pending.Seq); }
        }

        /// Time-driven checks: frame timeout, handshake deadline, shutdown grace, heartbeat loss.
        public byte[] Tick()
        {
            if (Closed) return Array.Empty<byte>();
            double now = Now;
            try { _decoder.CheckTimeout(); }
            catch (ProtocolException err)
            {
                AuditSoft(Fields("type", "reject", "result", err.Code));
                End(false, err.Code, "frame_timeout");
                return Array.Empty<byte>();
            }
            if (_state != State.Ready)
            {
                if (now - _t0 > HandshakeTimeout)
                {
                    AuditSoft(Fields("type", "auth", "result", "E_AUTH", "reason", "handshake_timeout"));
                    End(false, "E_AUTH", "handshake_timeout");
                }
                return Array.Empty<byte>();
            }
            if (_graceStarted != null && now - _graceStarted.Value >= GraceTimeout)
            {
                End(false, null, "grace_expired", abrupt: true);
                return Array.Empty<byte>();
            }
            if (_finSent || _finReceived) return Array.Empty<byte>();
            if (now - _lastIn > Heartbeat * HeartbeatMisses)
            {
                End(false, null, "heartbeat_lost", abrupt: true);
                return Array.Empty<byte>();
            }
            return Array.Empty<byte>();
        }
    }
}

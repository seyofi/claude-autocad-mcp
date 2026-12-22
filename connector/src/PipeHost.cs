// Named-pipe listener and discovery record (PROTOCOL section 1, Annex N-3). One instance, one connection at a time,
// current-user-only DACL, remote clients rejected, FILE_FLAG_FIRST_PIPE_INSTANCE. Runs on its own thread; it never touches AutoCAD.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace ClaudeCadBridge
{
    internal sealed class PipeHost
    {
        const uint PipeAccessDuplex = 0x00000003;
        const uint FlagFirstPipeInstance = 0x00080000;
        const uint FlagOverlapped = 0x40000000;
        const uint PipeRejectRemoteClients = 0x00000008;
        const uint ProcessQueryLimited = 0x1000;
        const int ProcessCommandLineInformation = 60;
        const double IdleDisableSeconds = 3600.0;

        [StructLayout(LayoutKind.Sequential)]
        struct SecurityAttributes
        {
            public int Length;
            public IntPtr SecurityDescriptor;
            public int InheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode, uint maxInstances, uint outBuffer, uint inBuffer, uint defaultTimeout, ref SecurityAttributes attributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder name, ref uint size);

        [DllImport("ntdll.dll")]
        static extern int NtQueryInformationProcess(IntPtr process, int infoClass, IntPtr buffer, int length, out int returned);

        readonly string _runDir;
        readonly Connector _conn;
        readonly NamedPipeServerStream _stream;
        readonly CancellationTokenSource _stop = new CancellationTokenSource();
        readonly object _cleanupLock = new object();
        bool _cleaned;
        Thread _thread;

        public bool Running => !_stop.IsCancellationRequested;
        public string StopReason { get; private set; } = "";

        PipeHost(string runDir, Connector conn, NamedPipeServerStream stream)
        {
            _runDir = runDir;
            _conn = conn;
            _stream = stream;
        }

        /// Creates the pipe, the key and the discovery record, then starts listening. Throws ProtocolException on failure (fail closed).
        public static PipeHost Start(string runDir, string auditDir, Dictionary<string, ToolDef> tools, string build, string commandLineMarker)
        {
            Directory.CreateDirectory(runDir);
            Directory.CreateDirectory(auditDir);
            var process = Process.GetCurrentProcess();
            var clockStart = Stopwatch.StartNew();
            Func<double> clock = () => clockStart.Elapsed.TotalSeconds;
            string stamp = DateTime.UtcNow.ToString("yyyyMMdd'-'HHmmss", CultureInfo.InvariantCulture);
            var audit = new AuditChain(Path.Combine(auditDir, "connector-" + stamp + "-" + process.Id + ".jsonl"));

            byte[] key;
            try { key = RandomNumberGenerator.GetBytes(32); }
            catch (CryptographicException) { throw new ProtocolException("E_INTERNAL"); }
            var conn = new Connector(key, (uint)process.Id, build, clock, tools, audit, commandLineMarker);

            string sid = WindowsIdentity.GetCurrent().User.Value;
            string leaf = "ccb-v3-" + Crypto.Hex(SHA256.HashData(Crypto.Cat(Encoding.UTF8.GetBytes(sid), RandomNumberGenerator.GetBytes(16)))).Substring(0, 16);
            NamedPipeServerStream stream;
            try { stream = CreatePipe(leaf, sid); }
            catch (ProtocolException err)
            {
                conn.Note("enable_refused", err.Code);
                throw;
            }

            var record = Json.Obj();
            record["build"] = build;
            record["key_b64u"] = Crypto.B64u(key);
            record["pid"] = (long)process.Id;
            record["pipe"] = leaf;
            record["started_utc"] = process.StartTime.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
            record["v"] = 3L;
            try
            {
                var f = Json.Obj();
                f["type"] = "enabled"; f["result"] = "ok";
                audit.Append(f); // no audit trail, no listener
                WriteDiscovery(runDir, record);
            }
            catch (Exception err)
            {
                stream.Dispose();
                Array.Clear(key, 0, key.Length);
                throw err is ProtocolException ? err : new ProtocolException("E_INTERNAL");
            }

            var host = new PipeHost(runDir, conn, stream);
            conn.Enabled = true;
            host._thread = new Thread(host.Run) { IsBackground = true, Name = "ClaudeCadBridge pipe" };
            host._thread.Start();
            return host;
        }

        static NamedPipeServerStream CreatePipe(string leaf, string sid)
        {
            // Current user only. 0x12019B = read + write + synchronize, WITHOUT FILE_CREATE_PIPE_INSTANCE (0x4).
            var descriptor = new RawSecurityDescriptor("D:P(A;;0x12019b;;;" + sid + ")");
            var bytes = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bytes, 0);
            GCHandle pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try
            {
                var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), SecurityDescriptor = pin.AddrOfPinnedObject(), InheritHandle = 0 };
                SafePipeHandle handle = CreateNamedPipeW(@"\\.\pipe\" + leaf, PipeAccessDuplex | FlagFirstPipeInstance | FlagOverlapped, PipeRejectRemoteClients, 1, 65536, 65536, 0, ref attributes);
                if (handle.IsInvalid) throw new ProtocolException("E_PIPE_SQUATTED");
                return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
            }
            finally { pin.Free(); }
        }

        static void WriteDiscovery(string runDir, Dictionary<string, object> record)
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User, FileSystemRights.FullControl, AccessControlType.Allow));
            string final = Path.Combine(runDir, "connection.json");
            string temp = Path.Combine(runDir, "connection.json.tmp");
            if (File.Exists(temp)) File.Delete(temp);
            using (FileStream stream = new FileInfo(temp).Create(FileMode.CreateNew, FileSystemRights.WriteData, FileShare.None, 4096, FileOptions.WriteThrough, security))
            {
                byte[] bytes = Json.Canonical(record);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
            File.Move(temp, final, true);
        }

        static void DeleteDiscovery(string runDir)
        {
            string path = Path.Combine(runDir, "connection.json");
            try
            {
                if (!File.Exists(path)) return;
                long length = new FileInfo(path).Length;
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                {
                    stream.Write(new byte[length], 0, (int)length);
                    stream.Flush(true);
                }
            }
            catch (Exception) { /* best effort (K-6) */ }
            try { File.Delete(path); } catch (Exception) { }
        }

        public void Stop(string reason = "disabled")
        {
            _conn.Enabled = false;
            Cleanup(reason);
        }

        void Cleanup(string reason)
        {
            lock (_cleanupLock)
            {
                if (_cleaned) return;
                _cleaned = true;
                StopReason = reason;
                DeleteDiscovery(_runDir);
                _conn.Note("disabled", "ok");
                _stop.Cancel();
            }
        }

        void Run()
        {
            var buffer = new byte[65536];
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    Task wait = _stream.WaitForConnectionAsync(_stop.Token);
                    bool connected = false;
                    while (true)
                    {
                        try
                        {
                            if (wait.Wait(500)) { connected = true; break; }
                        }
                        catch (AggregateException) { break; }
                        if (!_conn.Enabled) { Cleanup("fault"); break; }
                        if (_conn.Clock() - _conn.LastRequest > IdleDisableSeconds)
                        {
                            _conn.Enabled = false;
                            Cleanup("idle");
                            break;
                        }
                    }
                    if (_stop.IsCancellationRequested) break;
                    if (connected)
                    {
                        try { Serve(buffer); }
                        catch (Exception) { /* a failed session never ends the listener */ }
                    }
                    Disconnect();
                    if (!_conn.Enabled) Cleanup("fault");
                }
            }
            catch (Exception) { Cleanup("error"); }
            finally
            {
                Cleanup("stopped");
                try { _stream.Dispose(); } catch (Exception) { }
                Array.Clear(_conn.Key, 0, _conn.Key.Length);
            }
        }

        void Disconnect()
        {
            try { _stream.Disconnect(); } catch (InvalidOperationException) { } catch (IOException) { }
        }

        void Serve(byte[] buffer)
        {
            ConnectorSession session;
            try { session = _conn.Accept(PeerOf(_stream.SafePipeHandle)); }
            catch (ProtocolException) { return; }

            Task<int> read = _stream.ReadAsync(buffer, 0, buffer.Length);
            bool closing = false;
            while (!session.Closed)
            {
                bool completed;
                try { completed = read.Wait(15); }
                catch (AggregateException) { session.Disconnect(); break; }
                if (completed)
                {
                    int count = read.Result;
                    if (count == 0) { session.Disconnect(); break; }
                    if (!Write(session, session.Receive(buffer, count))) break;
                    if (session.Closed) break;
                    read = _stream.ReadAsync(buffer, 0, buffer.Length);
                }
                if (!Write(session, session.Pump())) break;
                if (!Write(session, session.Tick())) break;
                if (!closing && !_conn.Enabled)
                {
                    closing = true;
                    if (!Write(session, session.Shutdown("disabled"))) break;
                }
            }
            if (session.Graceful)
            {
                // Both FINs are exchanged: give the client a moment to read ours before the instance is disconnected.
                try { Task.Run(() => _stream.WaitForPipeDrain()).Wait(2000); } catch (AggregateException) { }
            }
        }

        bool Write(ConnectorSession session, byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return true;
            try
            {
                if (_stream.WriteAsync(bytes, 0, bytes.Length).Wait(5000)) return true;
            }
            catch (AggregateException) { }
            catch (IOException) { }
            catch (InvalidOperationException) { }
            session.WriteFailed();
            return false;
        }

        static PeerInfo PeerOf(SafePipeHandle pipe)
        {
            if (!GetNamedPipeClientProcessId(pipe, out uint pid)) throw new ProtocolException("E_CLIENT_REJECTED");
            var peer = new PeerInfo { Pid = pid };
            IntPtr process = OpenProcess(ProcessQueryLimited, false, pid);
            if (process == IntPtr.Zero) throw new ProtocolException("E_CLIENT_REJECTED");
            try
            {
                var name = new StringBuilder(1024);
                uint size = 1024;
                if (QueryFullProcessImageNameW(process, 0, name, ref size)) peer.Image = name.ToString();
                IntPtr buffer = Marshal.AllocHGlobal(70000);
                try
                {
                    if (NtQueryInformationProcess(process, ProcessCommandLineInformation, buffer, 70000, out _) == 0)
                    {
                        int length = Marshal.ReadInt16(buffer) & 0xFFFF;
                        IntPtr text = Marshal.ReadIntPtr(buffer, IntPtr.Size);
                        if (text != IntPtr.Zero && length > 0) peer.CommandLine = Marshal.PtrToStringUni(text, length / 2);
                    }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseHandle(process); }
            return peer;
        }
    }
}

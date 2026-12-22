// AutoCAD commands: CCB_ENABLE, CCB_STATUS, CCB_DISABLE (ARCHITECTURE AD-06). Nothing listens until a person runs CCB_ENABLE
// in a drawing and answers Yes to the disclosure.
using System;
using System.IO;
using Autodesk.AutoCAD.ApplicationServices;
using Autodesk.AutoCAD.EditorInput;
using Autodesk.AutoCAD.Runtime;
using AcApp = Autodesk.AutoCAD.ApplicationServices.Core.Application;

[assembly: ExtensionApplication(typeof(ClaudeCadBridge.Plugin))]
[assembly: CommandClass(typeof(ClaudeCadBridge.Plugin))]

namespace ClaudeCadBridge
{
    /// Posts work to AutoCAD's main thread through its message loop. Must be constructed on the main thread.
    internal sealed class UiThread : IMainThread
    {
        readonly System.Windows.Forms.Control _control = new System.Windows.Forms.Control();

        public UiThread()
        {
            _ = _control.Handle; // creates the window handle on this thread, which is what BeginInvoke targets
        }

        public void Post(Action action) => _control.BeginInvoke(action);
    }

    public sealed class Plugin : IExtensionApplication
    {
        public const string Build = "0.2.0";
        const string CommandLineMarker = "-m claude_cad_bridge.server";

        static PipeHost _host;
        static UiThread _ui;

        static string BaseDir
        {
            get
            {
#if CCB_TEST
                string testDir = Environment.GetEnvironmentVariable("CCB_TEST_BASE_DIR");
                if (!string.IsNullOrEmpty(testDir)) return testDir;
#endif
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClaudeCADBridge");
            }
        }

        public void Initialize()
        {
            AcApp.DocumentManager.DocumentToBeDestroyed += OnDocumentToBeDestroyed;
            Say("Claude CAD Bridge " + Build + " loaded (read-only). Type CCB_ENABLE to let Claude read this drawing.");
        }

        public void Terminate()
        {
            _host?.Stop("exit");
            _host = null;
        }

        static void OnDocumentToBeDestroyed(object sender, DocumentCollectionEventArgs e)
        {
            Exposed.Remove(e.Document);
        }

        static void Say(string message)
        {
            Document doc = AcApp.DocumentManager.MdiActiveDocument;
            doc?.Editor.WriteMessage("\n" + message + "\n");
        }

        [CommandMethod("CCB_ENABLE")]
        public void Enable()
        {
            Document doc = AcApp.DocumentManager.MdiActiveDocument;
            if (doc == null) return;
            Editor ed = doc.Editor;

            string version = Convert.ToString(AcApp.GetSystemVariable("ACADVER"), System.Globalization.CultureInfo.InvariantCulture) ?? "";
            if (Environment.Version.Major != 8 || !version.StartsWith("25.1", StringComparison.Ordinal))
            {
                Say("E_TARGET_MISMATCH: this build is for AutoCAD 2026 on .NET 8 (found AutoCAD " + version + ", .NET " + Environment.Version + "). Nothing was enabled.");
                return;
            }

            Say("Claude CAD Bridge - READ-ONLY access to this drawing: " + Exposed.DisplayName(doc));
            Say("Claude will be able to read layers, objects, coordinates and texts of this drawing.");
            Say("Whatever Claude reads is sent to the AI provider (Anthropic). Claude cannot change or save the drawing through this bridge.");
            Say("CCB_DISABLE switches it off at any time; it also switches off after 60 minutes without use.");
            var options = new PromptKeywordOptions("\nAllow Claude to read this drawing?");
            options.Keywords.Add("Yes");
            options.Keywords.Add("No");
            options.Keywords.Default = "No";
            options.AllowNone = true;
            PromptResult answer = ed.GetKeywords(options);
            if (answer.Status != PromptStatus.OK || answer.StringResult != "Yes")
            {
                Say("Nothing was enabled.");
                return;
            }

            try
            {
                if (_ui == null) _ui = new UiThread();
                if (_host == null || !_host.Running)
                {
                    Exposed.Clear();
                    _host = PipeHost.Start(Path.Combine(BaseDir, "run"), Path.Combine(BaseDir, "audit"), Reads.Tools(_ui), Build, CommandLineMarker);
                }
                Exposed.Add(doc);
                Say("Enabled. Claude can now read: " + Exposed.DisplayName(doc) + "   (CCB_DISABLE to stop)");
            }
            catch (ProtocolException err)
            {
                Say("Could not enable: " + err.Code + ". Nothing is listening.");
            }
            catch (System.Exception err)
            {
                Say("Could not enable: " + err.GetType().Name + ". Nothing is listening.");
            }
        }

        [CommandMethod("CCB_DISABLE")]
        public void Disable()
        {
            _host?.Stop("disabled");
            _host = null;
            Exposed.Clear();
            Say("Claude CAD Bridge is off. Claude cannot read any drawing.");
        }

        [CommandMethod("CCB_STATUS")]
        public void Status()
        {
            if (_host == null || !_host.Running)
            {
                Say("Claude CAD Bridge is off. Type CCB_ENABLE to let Claude read this drawing.");
                return;
            }
            var exposed = Exposed.All();
            Say("Claude CAD Bridge is ON (read-only). Drawings Claude can read: " + exposed.Count);
            foreach (var kv in exposed) Say("  " + kv.Key + "  " + Exposed.DisplayName(kv.Value));
        }

#if CCB_TEST
        // Test build only (never shipped): serves the current drawing from AutoCAD Core Console, pumping the main thread by hand.
        [CommandMethod("CCB_TEST_SERVE")]
        public void TestServe()
        {
            string runDir = Environment.GetEnvironmentVariable("CCB_TEST_RUN_DIR");
            if (string.IsNullOrEmpty(runDir)) return;
            // CCB_TEST_UI=1 exercises the production dispatcher (UiThread) with a hand-run message loop; otherwise a plain queue.
            IMainThread pump;
            Action idle;
            if (Environment.GetEnvironmentVariable("CCB_TEST_UI") == "1")
            {
                pump = new UiThread();
                idle = () =>
                {
                    System.Windows.Forms.Application.DoEvents();
                    System.Threading.Thread.Sleep(10);
                };
            }
            else
            {
                var queue = new TestPump();
                pump = queue;
                idle = () => queue.RunPending(50);
            }
            Exposed.Clear();
            Exposed.Add(AcApp.DocumentManager.MdiActiveDocument);
            var tools = Reads.Tools(pump);
            tools["cad_test_violation"] = new ToolDef
            {
                Name = "cad_test_violation",
                MakeTask = (args, docId) => new MainThreadTask(pump, cancelled =>
                {
                    // Negative control for the read-only latch: deliberately modifies the database inside a transaction.
                    Document doc = Exposed.Get(docId);
                    bool modified = false;
                    var db = doc.Database;
                    Autodesk.AutoCAD.DatabaseServices.ObjectEventHandler changed = (s, e) => modified = true;
                    db.ObjectAppended += changed;
                    using (doc.LockDocument())
                    using (var tr = db.TransactionManager.StartTransaction())
                    {
                        var space = (Autodesk.AutoCAD.DatabaseServices.BlockTableRecord)tr.GetObject(Autodesk.AutoCAD.DatabaseServices.SymbolUtilityServices.GetBlockModelSpaceId(db), Autodesk.AutoCAD.DatabaseServices.OpenMode.ForWrite);
                        var line = new Autodesk.AutoCAD.DatabaseServices.Line();
                        space.AppendEntity(line);
                        tr.AddNewlyCreatedDBObject(line, true);
                        tr.Abort();
                    }
                    db.ObjectAppended -= changed;
                    if (modified) throw new ProtocolException("E_UNEXPECTED_MODIFICATION");
                    return new TaskResult { Data = Json.Obj() };
                }),
            };
            PipeHost host = PipeHost.Start(runDir, runDir, tools, Build, Environment.GetEnvironmentVariable("CCB_TEST_MARKER") ?? CommandLineMarker);
            File.WriteAllText(Path.Combine(runDir, "ready"), "ready");
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (clock.Elapsed < TimeSpan.FromSeconds(150) && !File.Exists(Path.Combine(runDir, "stop")))
                idle();
            host.Stop("test_end");
            System.Threading.Thread.Sleep(300);
        }

        sealed class TestPump : IMainThread
        {
            readonly System.Collections.Concurrent.BlockingCollection<Action> _queue = new System.Collections.Concurrent.BlockingCollection<Action>();
            public void Post(Action action) => _queue.Add(action);
            public void RunPending(int waitMs)
            {
                if (_queue.TryTake(out Action action, waitMs)) action();
            }
        }
#endif
    }
}

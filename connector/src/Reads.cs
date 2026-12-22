// The READ tools (ARCHITECTURE AD-04, AD-05, AD-10, AD-13). Every database access runs on AutoCAD's main thread, under a document
// lock, inside a transaction that is ALWAYS aborted, with objects opened ForRead only and a modification latch armed.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Autodesk.AutoCAD.ApplicationServices;
using Autodesk.AutoCAD.DatabaseServices;
using Autodesk.AutoCAD.Geometry;
using AcRuntimeException = Autodesk.AutoCAD.Runtime.Exception;

namespace ClaudeCadBridge
{
    internal interface IMainThread
    {
        void Post(Action action);
    }

    internal sealed class MainThreadTask : IToolTask
    {
        readonly IMainThread _main;
        readonly Func<Func<bool>, TaskResult> _work;
        bool _posted;
        volatile bool _done, _abort;
        TaskResult _result;
        ProtocolException _error;

        public MainThreadTask(IMainThread main, Func<Func<bool>, TaskResult> work)
        {
            _main = main;
            _work = work;
        }

        public TaskResult Step()
        {
            if (!_posted)
            {
                _posted = true;
                _main.Post(Run);
                return null;
            }
            if (!_done) return null;
            if (_error != null) throw _error;
            return _result;
        }

        void Run()
        {
            try
            {
                if (_abort) throw new ProtocolException("E_CANCELLED");
                _result = _work(() => _abort);
            }
            catch (ProtocolException err) { _error = err; }
            catch (Exception) { _error = new ProtocolException("E_INTERNAL"); } // no exception crosses into AutoCAD
            finally { _done = true; }
        }

        public void Abort() => _abort = true;
    }

    /// The drawings the person explicitly exposed with CCB_ENABLE, by opaque session id. Main thread only.
    internal static class Exposed
    {
        static readonly Dictionary<string, Document> Docs = new Dictionary<string, Document>(StringComparer.Ordinal);

        public static string Add(Document doc)
        {
            foreach (var kv in Docs) if (kv.Value == doc) return kv.Key;
            string id = "d-" + Crypto.Hex(RandomNumberGenerator.GetBytes(8));
            Docs[id] = doc;
            return id;
        }

        public static void Remove(Document doc)
        {
            string found = null;
            foreach (var kv in Docs) if (kv.Value == doc) found = kv.Key;
            if (found != null) Docs.Remove(found);
        }

        public static void Clear() => Docs.Clear();

        public static List<KeyValuePair<string, Document>> All() => new List<KeyValuePair<string, Document>>(Docs);

        public static Document Get(string id)
        {
            if (id == null || !Docs.TryGetValue(id, out Document doc)) throw new ProtocolException("E_DOC_NOT_FOUND");
            if (doc.IsDisposed) { Docs.Remove(id); throw new ProtocolException("E_DOC_CLOSED"); }
            return doc;
        }

        public static string DisplayName(Document doc) => Reads.Clean(Path.GetFileName(doc.Name ?? ""), 255);
    }

    internal static class Reads
    {
        const int MaxScanned = 50000;
        const int MaxPage = 200;
        const int MaxVertices = 500;
        const int MaxAttributes = 200;

        static Dictionary<string, object> Obj() => Json.Obj();

        public static Dictionary<string, ToolDef> Tools(IMainThread main)
        {
            var tools = new Dictionary<string, ToolDef>(StringComparer.Ordinal);
            void Add(string name, Func<Dictionary<string, object>, string, Func<Func<bool>, TaskResult>> prepare)
            {
                tools[name] = new ToolDef { Name = name, MakeTask = (args, doc) => new MainThreadTask(main, prepare(args, doc)) };
            }
            Add("cad_list_documents", ListDocuments);
            Add("cad_get_document_summary", Summary);
            Add("cad_list_layers", Layers);
            Add("cad_query_entities", Query);
            Add("cad_get_entity", GetEntity);
            return tools;
        }

        // ------------------------------------------------------------------ argument checks (closed)
        static void Closed(Dictionary<string, object> args, params string[] allowed)
        {
            foreach (string key in args.Keys)
                if (Array.IndexOf(allowed, key) < 0) throw new ProtocolException("E_SCHEMA");
        }

        static int IntArg(Dictionary<string, object> args, string name, int fallback, int lo, int hi)
        {
            if (!args.TryGetValue(name, out object v)) return fallback;
            if (v is not long n || n < lo || n > hi) throw new ProtocolException("E_SCHEMA");
            return (int)n;
        }

        static void NeedDoc(string doc)
        {
            if (doc == null) throw new ProtocolException("E_SCHEMA");
        }

        // ------------------------------------------------------------------ the read-only envelope
        static T WithDocument<T>(string docId, Func<Document, Database, Transaction, T> body)
        {
            Document doc = Exposed.Get(docId);
            DocumentLock locked;
            try { locked = doc.LockDocument(DocumentLockMode.Read, null, null, false); }
            catch (AcRuntimeException) { throw new ProtocolException("E_BUSY", retryAfterMs: 1000); }
            using (locked)
            {
                Database db = doc.Database;
                bool modified = false;
                ObjectEventHandler changed = (s, e) => modified = true;
                ObjectErasedEventHandler erased = (s, e) => modified = true;
                db.ObjectModified += changed;
                db.ObjectAppended += changed;
                db.ObjectErased += erased;
                T result;
                Transaction tr = db.TransactionManager.StartTransaction();
                try
                {
                    result = body(doc, db, tr);
                }
                finally
                {
                    tr.Abort();
                    tr.Dispose();
                    db.ObjectModified -= changed;
                    db.ObjectAppended -= changed;
                    db.ObjectErased -= erased;
                }
                if (modified) throw new ProtocolException("E_UNEXPECTED_MODIFICATION");
                return result;
            }
        }

        // ------------------------------------------------------------------ value formatting: no floats on the wire
        public static string Clean(string text, int max)
        {
            if (text == null) return "";
            var sb = new StringBuilder(Math.Min(text.Length, max));
            for (int i = 0; i < text.Length && sb.Length < max; i++)
            {
                char c = text[i];
                if (char.IsHighSurrogate(c))
                {
                    if (i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]) && sb.Length + 2 <= max) { sb.Append(c).Append(text[i + 1]); i++; }
                    continue;
                }
                if (char.IsLowSurrogate(c)) continue;
                if (c == '\n' || c == '\t') { sb.Append(' '); continue; }
                if (char.IsControl(c)) continue;
                if ((c >= '​' && c <= '‏') || (c >= '‪' && c <= '‮') || (c >= '⁠' && c <= '⁩') || c == '؜' || c == '﻿') continue;
                sb.Append(c);
            }
            return sb.ToString();
        }

        static object Num(double value)
        {
            if (double.IsNaN(value) || double.IsInfinity(value) || Math.Abs(value) > 1e12) return null;
            string s = value.ToString("0.#########", CultureInfo.InvariantCulture);
            return s == "-0" ? "0" : s;
        }

        static List<object> Pt(Point3d p) => new List<object> { Num(p.X), Num(p.Y), Num(p.Z) };

        static object Degrees(double radians) => Num(radians * 180.0 / Math.PI);

        static void Try(Dictionary<string, object> target, string name, Func<object> get)
        {
            try { target[name] = get(); }
            catch (AcRuntimeException) { target[name] = null; }
            catch (ArgumentException) { target[name] = null; }
            catch (InvalidOperationException) { target[name] = null; }
            catch (NotImplementedException) { target[name] = null; }
        }

        static object Bounds(Entity ent)
        {
            try
            {
                Extents3d e = ent.GeometricExtents;
                var b = Obj();
                b["min"] = Pt(e.MinPoint);
                b["max"] = Pt(e.MaxPoint);
                return b;
            }
            catch (AcRuntimeException) { return null; }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        static string TypeName(ObjectId id)
        {
            string name = id.ObjectClass.DxfName;
            return string.IsNullOrEmpty(name) ? Clean(id.ObjectClass.Name, 64) : Clean(name, 64);
        }

        static string BlockName(BlockReference br, Transaction tr)
        {
            ObjectId definition = br.IsDynamicBlock ? br.DynamicBlockTableRecord : br.BlockTableRecord;
            var btr = (BlockTableRecord)tr.GetObject(definition, OpenMode.ForRead);
            return Clean(btr.Name, 255);
        }

        static Dictionary<string, object> Brief(Entity ent, ObjectId id, Transaction tr)
        {
            var row = Obj();
            row["handle"] = id.Handle.ToString();
            row["type"] = TypeName(id);
            row["layer"] = Clean(ent.Layer, 255);
            row["color_index"] = (long)ent.ColorIndex;
            row["bounds"] = Bounds(ent);
            switch (ent)
            {
                case DBText text: row["text"] = Clean(text.TextString, 512); break;
                case MText mtext: row["text"] = Clean(mtext.Text, 512); break;
                case BlockReference br: Try(row, "block", () => BlockName(br, tr)); break;
            }
            return row;
        }

        // ------------------------------------------------------------------ tools
        static Func<Func<bool>, TaskResult> ListDocuments(Dictionary<string, object> args, string doc)
        {
            Closed(args);
            return cancelled =>
            {
                var rows = new List<object>();
                Document active = Autodesk.AutoCAD.ApplicationServices.Core.Application.DocumentManager.MdiActiveDocument;
                foreach (var kv in Exposed.All())
                {
                    if (kv.Value.IsDisposed) { Exposed.Remove(kv.Value); continue; }
                    var row = Obj();
                    row["doc"] = kv.Key;
                    row["name"] = Exposed.DisplayName(kv.Value);
                    row["active"] = kv.Value == active;
                    rows.Add(row);
                }
                var data = Obj();
                data["documents"] = rows;
                data["untrusted_content"] = true;
                return new TaskResult { Data = data };
            };
        }

        static Func<Func<bool>, TaskResult> Summary(Dictionary<string, object> args, string docId)
        {
            Closed(args);
            NeedDoc(docId);
            return cancelled => WithDocument(docId, (doc, db, tr) =>
            {
                var counts = new SortedDictionary<string, long>(StringComparer.Ordinal);
                var space = (BlockTableRecord)tr.GetObject(SymbolUtilityServices.GetBlockModelSpaceId(db), OpenMode.ForRead);
                long scanned = 0;
                bool cut = false;
                Extents3d? extents = null;
                foreach (ObjectId id in space)
                {
                    if (scanned >= MaxScanned) { cut = true; break; }
                    if (cancelled()) throw new ProtocolException("E_CANCELLED");
                    scanned++;
                    string type = TypeName(id);
                    counts[type] = counts.TryGetValue(type, out long n) ? n + 1 : 1;
                    if (tr.GetObject(id, OpenMode.ForRead) is Entity ent)
                    {
                        try
                        {
                            Extents3d e = ent.GeometricExtents;
                            if (extents == null) extents = e;
                            else { Extents3d u = extents.Value; u.AddExtents(e); extents = u; }
                        }
                        catch (AcRuntimeException) { }
                        catch (ArgumentException) { }
                        catch (InvalidOperationException) { }
                    }
                }
                var types = new List<object>();
                foreach (var kv in counts)
                {
                    var row = Obj();
                    row["type"] = kv.Key;
                    row["count"] = kv.Value;
                    types.Add(row);
                }
                long layers = 0;
                foreach (ObjectId _ in (LayerTable)tr.GetObject(db.LayerTableId, OpenMode.ForRead)) layers++;
                var layouts = new List<object>();
                foreach (DBDictionaryEntry entry in (DBDictionary)tr.GetObject(db.LayoutDictionaryId, OpenMode.ForRead))
                    if (layouts.Count < 500) layouts.Add(Clean(entry.Key, 255));

                var data = Obj();
                data["doc"] = docId;
                data["name"] = Exposed.DisplayName(doc);
                data["units"] = db.Insunits.ToString();
                data["layer_count"] = layers;
                data["layouts"] = layouts;
                data["model_space_entities"] = scanned;
                data["entities_by_type"] = types;
                data["scan_truncated"] = cut;
                if (extents == null) data["extents"] = null;
                else
                {
                    var b = Obj();
                    b["min"] = Pt(extents.Value.MinPoint);
                    b["max"] = Pt(extents.Value.MaxPoint);
                    data["extents"] = b;
                }
                data["untrusted_content"] = true;
                return new TaskResult { Data = data, Truncated = cut };
            });
        }

        static Func<Func<bool>, TaskResult> Layers(Dictionary<string, object> args, string docId)
        {
            Closed(args, "offset", "limit");
            NeedDoc(docId);
            int offset = IntArg(args, "offset", 0, 0, MaxScanned);
            int limit = IntArg(args, "limit", MaxPage, 1, MaxPage);
            return cancelled => WithDocument(docId, (doc, db, tr) =>
            {
                var rows = new List<object>();
                int index = 0;
                foreach (ObjectId id in (LayerTable)tr.GetObject(db.LayerTableId, OpenMode.ForRead))
                {
                    if (cancelled()) throw new ProtocolException("E_CANCELLED");
                    if (index >= offset && rows.Count < limit)
                    {
                        var layer = (LayerTableRecord)tr.GetObject(id, OpenMode.ForRead);
                        var row = Obj();
                        row["name"] = Clean(layer.Name, 255);
                        row["color_index"] = (long)layer.Color.ColorIndex;
                        row["on"] = !layer.IsOff;
                        row["frozen"] = layer.IsFrozen;
                        row["locked"] = layer.IsLocked;
                        row["plottable"] = layer.IsPlottable;
                        row["current"] = id == db.Clayer;
                        Try(row, "linetype", () => Clean(((LinetypeTableRecord)tr.GetObject(layer.LinetypeObjectId, OpenMode.ForRead)).Name, 255));
                        rows.Add(row);
                    }
                    index++;
                }
                var data = Obj();
                data["doc"] = docId;
                data["layers"] = rows;
                data["total"] = (long)index;
                data["offset"] = (long)offset;
                data["untrusted_content"] = true;
                bool more = offset + rows.Count < index;
                return new TaskResult { Data = data, Truncated = more, Next = more ? (offset + rows.Count).ToString(CultureInfo.InvariantCulture) : null };
            });
        }

        static Func<Func<bool>, TaskResult> Query(Dictionary<string, object> args, string docId)
        {
            Closed(args, "types", "layer", "offset", "limit");
            NeedDoc(docId);
            int offset = IntArg(args, "offset", 0, 0, MaxScanned);
            int limit = IntArg(args, "limit", 50, 1, MaxPage);
            HashSet<string> types = null;
            if (args.TryGetValue("types", out object rawTypes))
            {
                if (rawTypes is not List<object> list || list.Count < 1 || list.Count > 32) throw new ProtocolException("E_SCHEMA");
                types = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (object item in list)
                {
                    if (item is not string t || t.Length < 1 || t.Length > 64) throw new ProtocolException("E_SCHEMA");
                    types.Add(t);
                }
            }
            string layer = null;
            if (args.TryGetValue("layer", out object rawLayer))
            {
                if (rawLayer is not string name || name.Length < 1 || name.Length > 255) throw new ProtocolException("E_SCHEMA");
                layer = name;
            }
            return cancelled => WithDocument(docId, (doc, db, tr) =>
            {
                var rows = new List<object>();
                long scanned = 0, matched = 0;
                bool cut = false;
                var space = (BlockTableRecord)tr.GetObject(SymbolUtilityServices.GetBlockModelSpaceId(db), OpenMode.ForRead);
                foreach (ObjectId id in space)
                {
                    if (scanned >= MaxScanned) { cut = true; break; }
                    if (cancelled()) throw new ProtocolException("E_CANCELLED");
                    scanned++;
                    if (types != null && !types.Contains(TypeName(id))) continue;
                    if (tr.GetObject(id, OpenMode.ForRead) is not Entity ent) continue;
                    if (layer != null && !string.Equals(ent.Layer, layer, StringComparison.OrdinalIgnoreCase)) continue;
                    if (matched >= offset && rows.Count < limit) rows.Add(Brief(ent, id, tr));
                    matched++;
                }
                var data = Obj();
                data["doc"] = docId;
                data["entities"] = rows;
                data["matched"] = matched;
                data["scanned"] = scanned;
                data["offset"] = (long)offset;
                data["scan_truncated"] = cut;
                data["untrusted_content"] = true;
                bool more = offset + rows.Count < matched;
                return new TaskResult { Data = data, Truncated = more || cut, Next = more ? (offset + rows.Count).ToString(CultureInfo.InvariantCulture) : null };
            });
        }

        static readonly Regex HandlePattern = new Regex(@"\A[0-9A-Fa-f]{1,16}\z");

        static Func<Func<bool>, TaskResult> GetEntity(Dictionary<string, object> args, string docId)
        {
            Closed(args, "handle");
            NeedDoc(docId);
            if (!args.TryGetValue("handle", out object raw) || raw is not string text || !HandlePattern.IsMatch(text)) throw new ProtocolException("E_SCHEMA");
            long value = Convert.ToInt64(text, 16);
            return cancelled => WithDocument(docId, (doc, db, tr) =>
            {
                var data = Obj();
                data["doc"] = docId;
                data["untrusted_content"] = true;
                if (value <= 0 || !db.TryGetObjectId(new Handle(value), out ObjectId id) || !id.IsValid || id.IsErased || tr.GetObject(id, OpenMode.ForRead) is not Entity ent)
                {
                    data["found"] = false;
                    return new TaskResult { Data = data };
                }
                data["found"] = true;
                Dictionary<string, object> row = Brief(ent, id, tr);
                Details(row, ent, tr, cancelled);
                data["entity"] = row;
                return new TaskResult { Data = data };
            });
        }

        static void Details(Dictionary<string, object> row, Entity ent, Transaction tr, Func<bool> cancelled)
        {
            if (ent is Curve curve)
            {
                Try(row, "length", () => Num(curve.GetDistanceAtParameter(curve.EndParam) - curve.GetDistanceAtParameter(curve.StartParam)));
                Try(row, "closed", () => curve.Closed);
            }
            switch (ent)
            {
                case Line line:
                    row["start"] = Pt(line.StartPoint);
                    row["end"] = Pt(line.EndPoint);
                    break;
                case Circle circle:
                    row["center"] = Pt(circle.Center);
                    row["radius"] = Num(circle.Radius);
                    Try(row, "area", () => Num(circle.Area));
                    break;
                case Arc arc:
                    row["center"] = Pt(arc.Center);
                    row["radius"] = Num(arc.Radius);
                    row["start_angle_deg"] = Degrees(arc.StartAngle);
                    row["end_angle_deg"] = Degrees(arc.EndAngle);
                    break;
                case Polyline poly:
                    {
                        int count = poly.NumberOfVertices;
                        var vertices = new List<object>();
                        for (int i = 0; i < count && i < MaxVertices; i++)
                        {
                            if (cancelled()) throw new ProtocolException("E_CANCELLED");
                            var v = Obj();
                            v["point"] = Pt(poly.GetPoint3dAt(i));
                            v["bulge"] = Num(poly.GetBulgeAt(i));
                            vertices.Add(v);
                        }
                        row["vertex_count"] = (long)count;
                        row["vertices"] = vertices;
                        row["vertices_truncated"] = count > MaxVertices;
                        if (poly.Closed) Try(row, "area", () => Num(poly.Area));
                        break;
                    }
                case DBText t:
                    row["text"] = Clean(t.TextString, 4096);
                    row["position"] = Pt(t.Position);
                    row["height"] = Num(t.Height);
                    row["rotation_deg"] = Degrees(t.Rotation);
                    break;
                case MText m:
                    row["text"] = Clean(m.Text, 4096);
                    row["position"] = Pt(m.Location);
                    row["height"] = Num(m.TextHeight);
                    row["width"] = Num(m.Width);
                    row["rotation_deg"] = Degrees(m.Rotation);
                    break;
                case BlockReference br:
                    {
                        row["position"] = Pt(br.Position);
                        row["scale"] = new List<object> { Num(br.ScaleFactors.X), Num(br.ScaleFactors.Y), Num(br.ScaleFactors.Z) };
                        row["rotation_deg"] = Degrees(br.Rotation);
                        var attributes = new List<object>();
                        foreach (ObjectId attId in br.AttributeCollection)
                        {
                            if (attributes.Count >= MaxAttributes || cancelled()) break;
                            if (attId.IsErased || tr.GetObject(attId, OpenMode.ForRead) is not AttributeReference att) continue;
                            var a = Obj();
                            a["tag"] = Clean(att.Tag, 255);
                            a["text"] = Clean(att.TextString, 1024);
                            attributes.Add(a);
                        }
                        row["attributes"] = attributes;
                        break;
                    }
                case Dimension dim:
                    Try(row, "measurement", () => Num(dim.Measurement));
                    row["text_override"] = Clean(dim.DimensionText, 1024);
                    Try(row, "text_position", () => Pt(dim.TextPosition));
                    break;
                case Hatch hatch:
                    Try(row, "pattern", () => Clean(hatch.PatternName, 255));
                    Try(row, "area", () => Num(hatch.Area));
                    break;
            }
        }
    }
}

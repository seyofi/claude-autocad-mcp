// Strict JSON for CCB-IPC/3 (Annex N-1, N-7 step 5) and the canonical writer used for hashing and framing.
// Mirrors src/claude_cad_bridge/ipc_protocol/canonical.py: integers only, unique [a-z0-9_]{1,32} keys, depth <= 16, no floats.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace ClaudeCadBridge
{
    internal static class Json
    {
        public const int MaxDepth = 16;
        public const int MaxString = 65536;
        public const int MaxArray = 10000;
        public const int MaxIntDigits = 20;

        static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

        public static Dictionary<string, object> Obj() => new Dictionary<string, object>(StringComparer.Ordinal);

        public static byte[] Canonical(object value)
        {
            var sb = new StringBuilder(256);
            Write(sb, value);
            try { return StrictUtf8.GetBytes(sb.ToString()); }
            catch (EncoderFallbackException) { throw new ProtocolException("E_BAD_JSON"); }
        }

        static void Write(StringBuilder sb, object value)
        {
            switch (value)
            {
                case null: sb.Append("null"); return;
                case bool b: sb.Append(b ? "true" : "false"); return;
                case string s: WriteString(sb, s); return;
                case int i: sb.Append(i.ToString(CultureInfo.InvariantCulture)); return;
                case long l: sb.Append(l.ToString(CultureInfo.InvariantCulture)); return;
                case BigInteger big: sb.Append(big.ToString(CultureInfo.InvariantCulture)); return;
                case Dictionary<string, object> map:
                    {
                        var keys = new List<string>(map.Keys);
                        keys.Sort(StringComparer.Ordinal);
                        sb.Append('{');
                        for (int k = 0; k < keys.Count; k++)
                        {
                            if (k > 0) sb.Append(',');
                            WriteString(sb, keys[k]);
                            sb.Append(':');
                            Write(sb, map[keys[k]]);
                        }
                        sb.Append('}');
                        return;
                    }
                case System.Collections.IList list:
                    {
                        sb.Append('[');
                        for (int k = 0; k < list.Count; k++)
                        {
                            if (k > 0) sb.Append(',');
                            Write(sb, list[k]);
                        }
                        sb.Append(']');
                        return;
                    }
                default:
                    throw new ProtocolException("E_BAD_JSON"); // floats and every other type are refused
            }
        }

        static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        public static Dictionary<string, object> Decode(byte[] payload)
        {
            if (payload.Length >= 3 && payload[0] == 0xEF && payload[1] == 0xBB && payload[2] == 0xBF)
                throw new ProtocolException("E_BAD_JSON");
            string text;
            try { text = StrictUtf8.GetString(payload); }
            catch (DecoderFallbackException) { throw new ProtocolException("E_BAD_JSON"); }
            if (ScanDepth(text) > MaxDepth) throw new ProtocolException("E_SCHEMA");
            var parser = new Parser(text);
            object root = parser.ParseDocument();
            if (root is not Dictionary<string, object> obj) throw new ProtocolException("E_BAD_JSON");
            WalkLimits(obj);
            return obj;
        }

        static int ScanDepth(string text)
        {
            int depth = 0, best = 0;
            bool inString = false, escaped = false;
            foreach (char ch in text)
            {
                if (inString)
                {
                    if (escaped) escaped = false;
                    else if (ch == '\\') escaped = true;
                    else if (ch == '"') inString = false;
                }
                else if (ch == '"') inString = true;
                else if (ch == '[' || ch == '{')
                {
                    depth++;
                    if (depth > best) best = depth;
                    if (best > MaxDepth) return best;
                }
                else if (ch == ']' || ch == '}') depth--;
            }
            return best;
        }

        static void WalkLimits(object root)
        {
            var stack = new Stack<object>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                object node = stack.Pop();
                if (node is string s)
                {
                    int codePoints = 0;
                    bool lone = false;
                    for (int i = 0; i < s.Length; i++)
                    {
                        codePoints++;
                        if (char.IsHighSurrogate(s[i]))
                        {
                            if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) i++;
                            else lone = true;
                        }
                        else if (char.IsLowSurrogate(s[i])) lone = true;
                    }
                    if (codePoints > MaxString) throw new ProtocolException("E_SCHEMA");
                    if (lone) throw new ProtocolException("E_BAD_JSON");
                }
                else if (node is List<object> list)
                {
                    if (list.Count > MaxArray) throw new ProtocolException("E_SCHEMA");
                    foreach (var item in list) stack.Push(item);
                }
                else if (node is Dictionary<string, object> map)
                {
                    foreach (var item in map.Values) stack.Push(item);
                }
            }
        }

        sealed class Parser
        {
            readonly string _t;
            int _i;
            public Parser(string text) { _t = text; }

            static ProtocolException Bad() => new ProtocolException("E_BAD_JSON");

            public object ParseDocument()
            {
                Space();
                object value = Value();
                Space();
                if (_i != _t.Length) throw Bad();
                return value;
            }

            void Space()
            {
                while (_i < _t.Length && (_t[_i] == ' ' || _t[_i] == '\t' || _t[_i] == '\n' || _t[_i] == '\r')) _i++;
            }

            object Value()
            {
                if (_i >= _t.Length) throw Bad();
                char c = _t[_i];
                if (c == '{') return ParseObject();
                if (c == '[') return ParseArray();
                if (c == '"') return ParseString();
                if (c == 't') { Literal("true"); return true; }
                if (c == 'f') { Literal("false"); return false; }
                if (c == 'n') { Literal("null"); return null; }
                if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber();
                throw Bad(); // includes NaN and Infinity
            }

            void Literal(string word)
            {
                if (string.CompareOrdinal(_t, _i, word, 0, word.Length) != 0) throw Bad();
                _i += word.Length;
            }

            object ParseNumber()
            {
                int start = _i;
                if (_t[_i] == '-') _i++;
                if (_i >= _t.Length || _t[_i] < '0' || _t[_i] > '9') throw Bad();
                if (_t[_i] == '0') _i++;
                else while (_i < _t.Length && _t[_i] >= '0' && _t[_i] <= '9') _i++;
                if (_i < _t.Length && (_t[_i] == '.' || _t[_i] == 'e' || _t[_i] == 'E' || (_t[_i] >= '0' && _t[_i] <= '9'))) throw Bad();
                if (_i - start > MaxIntDigits) throw Bad();
                string token = _t.Substring(start, _i - start);
                if (long.TryParse(token, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long small)) return small;
                return BigInteger.Parse(token, CultureInfo.InvariantCulture);
            }

            Dictionary<string, object> ParseObject()
            {
                var map = Obj();
                _i++;
                Space();
                if (_i < _t.Length && _t[_i] == '}') { _i++; return map; }
                while (true)
                {
                    Space();
                    if (_i >= _t.Length || _t[_i] != '"') throw Bad();
                    string key = ParseString();
                    Space();
                    if (_i >= _t.Length || _t[_i] != ':') throw Bad();
                    _i++;
                    Space();
                    object value = Value();
                    if (!KeyOk(key) || map.ContainsKey(key)) throw Bad();
                    map[key] = value;
                    Space();
                    if (_i >= _t.Length) throw Bad();
                    if (_t[_i] == ',') { _i++; continue; }
                    if (_t[_i] == '}') { _i++; return map; }
                    throw Bad();
                }
            }

            static bool KeyOk(string key)
            {
                if (key.Length < 1 || key.Length > 32) return false;
                foreach (char c in key)
                    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
                return true;
            }

            List<object> ParseArray()
            {
                var list = new List<object>();
                _i++;
                Space();
                if (_i < _t.Length && _t[_i] == ']') { _i++; return list; }
                while (true)
                {
                    Space();
                    list.Add(Value());
                    Space();
                    if (_i >= _t.Length) throw Bad();
                    if (_t[_i] == ',') { _i++; continue; }
                    if (_t[_i] == ']') { _i++; return list; }
                    throw Bad();
                }
            }

            string ParseString()
            {
                _i++;
                var sb = new StringBuilder();
                while (true)
                {
                    if (_i >= _t.Length) throw Bad();
                    char c = _t[_i++];
                    if (c == '"') return sb.ToString();
                    if (c < 0x20) throw Bad();
                    if (c != '\\') { sb.Append(c); continue; }
                    if (_i >= _t.Length) throw Bad();
                    char e = _t[_i++];
                    switch (e)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (_i + 4 > _t.Length) throw Bad();
                            int code = 0;
                            for (int k = 0; k < 4; k++)
                            {
                                char h = _t[_i++];
                                int d = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1;
                                if (d < 0) throw Bad();
                                code = code * 16 + d;
                            }
                            sb.Append((char)code);
                            break;
                        default: throw Bad();
                    }
                }
            }
        }
    }
}

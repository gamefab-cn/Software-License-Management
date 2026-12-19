using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace LicenGuard.Unity.Json
{
    /// <summary>
    /// Zero-reflection, AOT/IL2CPP-safe RFC 8259 JSON parser and serializer compatible with
    /// Unity .NET Standard 2.1 / C# 9.0 without any external dependencies.
    /// </summary>
    public static class SimpleJson
    {
        public static object Parse(string json)
        {
            if (json == null)
            {
                throw new ArgumentNullException(nameof(json));
            }
            var parser = new Parser(json);
            var value = parser.ParseValue();
            parser.SkipWhitespace();
            if (!parser.IsAtEnd)
            {
                throw new FormatException("Unexpected trailing characters in JSON at index " + parser.Position);
            }
            return value;
        }

        public static Dictionary<string, object> ParseObject(string json)
        {
            var val = Parse(json);
            if (val is Dictionary<string, object> dict)
            {
                return dict;
            }
            throw new FormatException("Expected JSON object");
        }

        public static string Serialize(object value)
        {
            var sb = new StringBuilder(128);
            WriteValue(sb, value);
            return sb.ToString();
        }

        public static string GetString(IDictionary<string, object> obj, string key, string defaultValue = "")
        {
            if (obj != null && obj.TryGetValue(key, out var val) && val != null)
            {
                return Convert.ToString(val, CultureInfo.InvariantCulture) ?? defaultValue;
            }
            return defaultValue;
        }

        public static bool GetBool(IDictionary<string, object> obj, string key, bool defaultValue = false)
        {
            if (obj != null && obj.TryGetValue(key, out var val) && val != null)
            {
                if (val is bool b)
                {
                    return b;
                }
                if (bool.TryParse(Convert.ToString(val, CultureInfo.InvariantCulture), out var parsed))
                {
                    return parsed;
                }
            }
            return defaultValue;
        }

        public static long GetInt64(IDictionary<string, object> obj, string key, long defaultValue = 0)
        {
            if (obj != null && obj.TryGetValue(key, out var val) && val != null)
            {
                if (val is long l) return l;
                if (val is int i) return i;
                if (val is double d) return (long)d;
                if (long.TryParse(Convert.ToString(val, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
                {
                    return parsed;
                }
            }
            return defaultValue;
        }

        public static long? GetNullableInt64(IDictionary<string, object> obj, string key)
        {
            if (obj != null && obj.TryGetValue(key, out var val) && val != null)
            {
                if (val is long l) return l;
                if (val is int i) return i;
                if (val is double d) return (long)d;
                if (long.TryParse(Convert.ToString(val, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
                {
                    return parsed;
                }
            }
            return null;
        }

        public static int GetInt32(IDictionary<string, object> obj, string key, int defaultValue = 0)
        {
            return (int)GetInt64(obj, key, defaultValue);
        }

        public static Dictionary<string, object> GetObject(IDictionary<string, object> obj, string key)
        {
            if (obj != null && obj.TryGetValue(key, out var val) && val is Dictionary<string, object> dict)
            {
                return dict;
            }
            return null;
        }

        public static List<object> GetArray(IDictionary<string, object> obj, string key)
        {
            if (obj != null && obj.TryGetValue(key, out var val) && val is List<object> list)
            {
                return list;
            }
            return null;
        }

        private static void WriteValue(StringBuilder sb, object value)
        {
            if (value == null)
            {
                sb.Append("null");
                return;
            }
            if (value is string s)
            {
                WriteString(sb, s);
                return;
            }
            if (value is bool b)
            {
                sb.Append(b ? "true" : "false");
                return;
            }
            if (value is int i)
            {
                sb.Append(i.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is long l)
            {
                sb.Append(l.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is uint ui)
            {
                sb.Append(ui.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is ulong ul)
            {
                sb.Append(ul.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is short sh)
            {
                sb.Append(sh.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is byte bt)
            {
                sb.Append(bt.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is double d)
            {
                sb.Append(d.ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            if (value is float f)
            {
                sb.Append(f.ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            if (value is decimal dec)
            {
                sb.Append(dec.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is IDictionary dict)
            {
                sb.Append('{');
                bool first = true;
                foreach (DictionaryEntry entry in dict)
                {
                    if (!first) sb.Append(',');
                    first = false;
                    WriteString(sb, Convert.ToString(entry.Key, CultureInfo.InvariantCulture) ?? string.Empty);
                    sb.Append(':');
                    WriteValue(sb, entry.Value);
                }
                sb.Append('}');
                return;
            }
            if (value is IEnumerable enumerable)
            {
                sb.Append('[');
                bool first = true;
                foreach (var item in enumerable)
                {
                    if (!first) sb.Append(',');
                    first = false;
                    WriteValue(sb, item);
                }
                sb.Append(']');
                return;
            }
            WriteString(sb, Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty);
        }

        private static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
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
                        if (c < 0x20)
                        {
                            sb.Append("\\u");
                            sb.Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            sb.Append('"');
        }

        private sealed class Parser
        {
            private readonly string _src;
            private int _pos;

            public int Position => _pos;
            public bool IsAtEnd => _pos >= _src.Length;

            public Parser(string src)
            {
                _src = src;
                _pos = 0;
            }

            public void SkipWhitespace()
            {
                while (_pos < _src.Length)
                {
                    char c = _src[_pos];
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                    {
                        _pos++;
                    }
                    else
                    {
                        break;
                    }
                }
            }

            public object ParseValue()
            {
                SkipWhitespace();
                if (IsAtEnd)
                {
                    throw new FormatException("Unexpected end of JSON");
                }
                char c = _src[_pos];
                switch (c)
                {
                    case '{': return ParseObject();
                    case '[': return ParseArray();
                    case '"': return ParseString();
                    case 't': return ParseLiteral("true", true);
                    case 'f': return ParseLiteral("false", false);
                    case 'n': return ParseLiteral("null", null);
                    default:
                        if (c == '-' || (c >= '0' && c <= '9'))
                        {
                            return ParseNumber();
                        }
                        throw new FormatException("Unexpected token '" + c + "' at index " + _pos);
                }
            }

            private Dictionary<string, object> ParseObject()
            {
                var dict = new Dictionary<string, object>(StringComparer.Ordinal);
                _pos++; // '{'
                SkipWhitespace();
                if (!IsAtEnd && _src[_pos] == '}')
                {
                    _pos++;
                    return dict;
                }
                while (true)
                {
                    SkipWhitespace();
                    if (IsAtEnd || _src[_pos] != '"')
                    {
                        throw new FormatException("Expected string key in object at index " + _pos);
                    }
                    string key = ParseString();
                    SkipWhitespace();
                    if (IsAtEnd || _src[_pos] != ':')
                    {
                        throw new FormatException("Expected ':' after object key at index " + _pos);
                    }
                    _pos++;
                    object value = ParseValue();
                    dict[key] = value;
                    SkipWhitespace();
                    if (IsAtEnd)
                    {
                        throw new FormatException("Unterminated JSON object");
                    }
                    char sep = _src[_pos++];
                    if (sep == '}')
                    {
                        return dict;
                    }
                    if (sep != ',')
                    {
                        throw new FormatException("Expected ',' or '}' in object at index " + (_pos - 1));
                    }
                }
            }

            private List<object> ParseArray()
            {
                var list = new List<object>();
                _pos++; // '['
                SkipWhitespace();
                if (!IsAtEnd && _src[_pos] == ']')
                {
                    _pos++;
                    return list;
                }
                while (true)
                {
                    list.Add(ParseValue());
                    SkipWhitespace();
                    if (IsAtEnd)
                    {
                        throw new FormatException("Unterminated JSON array");
                    }
                    char sep = _src[_pos++];
                    if (sep == ']')
                    {
                        return list;
                    }
                    if (sep != ',')
                    {
                        throw new FormatException("Expected ',' or ']' in array at index " + (_pos - 1));
                    }
                }
            }

            private string ParseString()
            {
                _pos++; // '"'
                var sb = new StringBuilder();
                while (!IsAtEnd)
                {
                    char c = _src[_pos++];
                    if (c == '"')
                    {
                        return sb.ToString();
                    }
                    if (c == '\\')
                    {
                        if (IsAtEnd)
                        {
                            throw new FormatException("Unterminated escape sequence");
                        }
                        char esc = _src[_pos++];
                        switch (esc)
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
                                if (_pos + 4 > _src.Length)
                                {
                                    throw new FormatException("Incomplete \\u escape sequence");
                                }
                                string hex = _src.Substring(_pos, 4);
                                _pos += 4;
                                int codeUnit = int.Parse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                                sb.Append((char)codeUnit);
                                break;
                            default:
                                throw new FormatException("Invalid escape '\\" + esc + "' at index " + (_pos - 1));
                        }
                    }
                    else
                    {
                        sb.Append(c);
                    }
                }
                throw new FormatException("Unterminated JSON string");
            }

            private object ParseLiteral(string expected, object result)
            {
                if (_pos + expected.Length <= _src.Length &&
                    string.CompareOrdinal(_src, _pos, expected, 0, expected.Length) == 0)
                {
                    _pos += expected.Length;
                    return result;
                }
                throw new FormatException("Expected '" + expected + "' at index " + _pos);
            }

            private object ParseNumber()
            {
                int start = _pos;
                bool isFloat = false;
                if (_src[_pos] == '-') _pos++;
                while (!IsAtEnd && _src[_pos] >= '0' && _src[_pos] <= '9') _pos++;
                if (!IsAtEnd && _src[_pos] == '.')
                {
                    isFloat = true;
                    _pos++;
                    while (!IsAtEnd && _src[_pos] >= '0' && _src[_pos] <= '9') _pos++;
                }
                if (!IsAtEnd && (_src[_pos] == 'e' || _src[_pos] == 'E'))
                {
                    isFloat = true;
                    _pos++;
                    if (!IsAtEnd && (_src[_pos] == '+' || _src[_pos] == '-')) _pos++;
                    while (!IsAtEnd && _src[_pos] >= '0' && _src[_pos] <= '9') _pos++;
                }
                string token = _src.Substring(start, _pos - start);
                if (!isFloat && long.TryParse(token, NumberStyles.Integer, CultureInfo.InvariantCulture, out var intVal))
                {
                    return intVal;
                }
                if (double.TryParse(token, NumberStyles.Float, CultureInfo.InvariantCulture, out var dblVal))
                {
                    return dblVal;
                }
                throw new FormatException("Invalid number '" + token + "' at index " + start);
            }
        }
    }
}

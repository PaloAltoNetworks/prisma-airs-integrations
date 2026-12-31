// Runs an API Management policy offline: the real C# of its expressions (compiled by gen.py), the real Newtonsoft.Json, and a small
// runner for the policy statements around them. A stand-in answers for Prisma AIRS.
//
// usage: Bench <cases.json> <results.json> <fragment-id>=<file> [...] [policy=<file>]
//
// It behaves like a gateway in Azure in the points that matter here (compared with one, call by call):
//   - a body can be read again only when it was read with preserveContent, and in outbound only when inbound has read it
//   - only the first JSON document of a body counts, and of a name that stands twice the last value
//   - an empty body is no JSON, and a reply without a body (HTTP 202, 204) has an empty one, not none
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

// ---------------------------------------------------------------- what an expression sees as "context"

public class Headers : Dictionary<string, string[]>, IReadOnlyDictionary<string, string[]>
{
    public Headers() : base(StringComparer.OrdinalIgnoreCase) { }
}

public class MessageBody
{
    readonly byte[] raw;
    bool consumed;
    public string Encoding, Charset;
    public bool WasRead;

    public MessageBody(byte[] bytes) { raw = bytes; }

    public T As<T>(bool preserveContent = false)
    {
        if (consumed) { throw new InvalidOperationException("The body was read already"); }
        consumed = !preserveContent;
        WasRead = WasRead || preserveContent;
        string text = Text();
        if (typeof(T) == typeof(string)) { return (T)(object)text; }
        if (typeof(T) == typeof(byte[])) { return (T)(object)raw; }
        if (text.Length == 0) { throw new JsonReaderException("Error reading JToken from JsonReader. Path '', line 0, position 0."); }
        JToken json;
        using (var reader = new JsonTextReader(new StringReader(text))) { json = JToken.ReadFrom(reader); }
        if (typeof(T) == typeof(JToken)) { return (T)(object)json; }
        if (typeof(T) == typeof(JObject)) { return (T)(object)(JObject)json; }
        if (typeof(T) == typeof(JArray)) { return (T)(object)(JArray)json; }
        throw new NotSupportedException(typeof(T).Name);
    }

    string Text()
    {
        byte[] bytes = raw;
        if ((Encoding ?? "").Trim().ToLower() == "gzip")
        {
            using (var packed = new GZipStream(new MemoryStream(raw), CompressionMode.Decompress))
            using (var plain = new MemoryStream())
            {
                try { packed.CopyTo(plain); bytes = plain.ToArray(); } catch (InvalidDataException) { }
            }
        }
        // without a charset API Management goes by the byte order mark (measured with a request)
        bool little = Charset == null && bytes.Length > 1 && bytes[0] == 0xFF && bytes[1] == 0xFE, big = Charset == null && bytes.Length > 1 && bytes[0] == 0xFE && bytes[1] == 0xFF;
        Encoding charset = Charset == "utf-16" || little ? System.Text.Encoding.Unicode
            : Charset == "utf-16be" || big ? System.Text.Encoding.BigEndianUnicode
            : Charset == "iso-8859-1" ? System.Text.Encoding.GetEncoding("iso-8859-1")
            : new UTF8Encoding(false);
        return charset.GetString(bytes).TrimStart('\ufeff');
    }
}

public class Url
{
    public string Scheme = "https", Host = "gateway.example.com", Path = "/", QueryString = "";
    public int Port = 443;
    public Dictionary<string, string[]> Query = new Dictionary<string, string[]>();
}

public class Request
{
    public string Method = "POST", IpAddress = "203.0.113.7";
    public Url OriginalUrl = new Url(), Url = new Url();
    public Headers Headers = new Headers();
    public MessageBody Body;
}

public interface IResponse
{
    int StatusCode { get; }
    MessageBody Body { get; }
    Headers Headers { get; }
}

public class Response : IResponse
{
    public int StatusCode { get; set; } = 200;
    public MessageBody Body { get; set; }
    public Headers Headers { get; set; } = new Headers();
}

public class Api { public string Name = Environment.GetEnvironmentVariable("BENCH_API_NAME") ?? "shop"; }

public class Variables : Dictionary<string, object>, IReadOnlyDictionary<string, object> { }

public class Ctx
{
    public Request Request = new Request();
    public Response Response;
    public Variables Store = new Variables();
    public IReadOnlyDictionary<string, object> Variables => Store;
    public Api Api = new Api();
    public Guid RequestId = new Guid("11111111-2222-3333-4444-555555555555");
}

public static class ContextExtensions
{
    // As in API Management: a value of another type is an error, not the default.
    public static T GetValueOrDefault<T>(this IReadOnlyDictionary<string, object> store, string name, T other = default(T))
    {
        return store.TryGetValue(name, out var value) ? (T)value : other;
    }

    public static string GetValueOrDefault(this Headers headers, string name, string other)
    {
        return headers.TryGetValue(name, out var values) ? string.Join(",", values) : other;
    }

    public static string[] GetValueOrDefault(this Headers headers, string name, string[] other)
    {
        return headers.TryGetValue(name, out var values) ? values : other;
    }
}

// ---------------------------------------------------------------- the runner

class ReturnResponse : Exception { public Response Response; }

// The waits of retry take no time here, they only move this clock.
public static class Clock
{
    public static double Waited;
    public static DateTime Now => DateTime.UtcNow.AddSeconds(Waited);
}

public static class Program
{
    static readonly Dictionary<string, XElement> fragments = new Dictionary<string, XElement>();
    static XElement policy;
    static Dictionary<string, object> cache = new Dictionary<string, object>();

    // of the case that is running
    static JObject current;
    static JArray scans, traces, logins;
    static int answered, tokens;
    static Dictionary<int, int> load;   // scans in each second of the simulated clock
    static Dictionary<string, int> tried;   // how often the same scan was sent

    public static int Main(string[] args)
    {
        foreach (string arg in args.Skip(2))
        {
            string[] pair = arg.Split(new[] { '=' }, 2);
            if (pair[0] == "policy") { policy = Load(pair[1]); } else { fragments[pair[0]] = Load(pair[1]); }
        }
        JArray cases;
        using (var reader = new JsonTextReader(new StreamReader(args[0])) { DateParseHandling = DateParseHandling.None }) { cases = JArray.Load(reader); }
        var results = new JArray(cases.Select(c => Run((JObject)c)));
        File.WriteAllText(args[1], results.ToString(Formatting.None));
        Console.WriteLine(results.Count + " cases, policy errors: " + results.Count(r => (string)r["ended"] == "policy error"));
        return 0;
    }

    static XElement Load(string file)
    {
        // named values: {{airs-api}} ...
        string text = Regex.Replace(File.ReadAllText(file), "\\{\\{([\\w-]+)\\}\\}", m => m.Groups[1].Value.ToLower() == "airs-api" ? "stub-key" : "nv-" + m.Groups[1].Value);
        return XDocument.Parse(text.TrimStart('\ufeff'), LoadOptions.PreserveWhitespace).Root;
    }

    static JObject Run(JObject test)
    {
        current = test;
        scans = new JArray();
        traces = new JArray();
        logins = new JArray();
        answered = tokens = 0;
        load = new Dictionary<int, int>();
        tried = new Dictionary<string, int>();
        Clock.Waited = 0;
        if ((bool?)test["keep_cache"] != true) { cache = new Dictionary<string, object>(); }

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var context = new Ctx();
        ReadRequest(context.Request, test);
        var result = new JObject(new JProperty("id", test["id"]));
        try
        {
            SetVariables(context, test["base"]);
            Section(context, "inbound", test["inbound"]);
            bool wasRead = context.Request.Body != null && context.Request.Body.WasRead;
            result["backend"] = new JObject(
                new JProperty("body", context.Request.Body?.As<string>(true)),
                new JProperty("content_type", context.Request.Headers.GetValueOrDefault("Content-Type", "")),
                new JProperty("accept_encoding", context.Request.Headers.GetValueOrDefault("Accept-Encoding", "")));
            if (context.Request.Body != null && !wasRead) { context.Request.Body = new MessageBody(new byte[0]); }
            if (test["reply"] is JObject reply)
            {
                ReadReply(context, reply);
                Section(context, "outbound", test["outbound"]);
                result["client"] = Show(context.Response);
                result["ended"] = "passed";
            }
            else { result["ended"] = "no reply in this case"; }
        }
        catch (ReturnResponse stop)
        {
            result["client"] = Show(stop.Response);
            result["ended"] = context.Response == null ? "stopped in inbound" : "stopped in outbound";
        }
        catch (Exception error)
        {
            result["ended"] = "policy error";
            result["error"] = error.GetType().Name + ": " + error.Message + " " + (error.StackTrace ?? "").Split('\n')[0].Trim();
        }
        result["ms"] = watch.ElapsedMilliseconds;
        result["waited"] = Clock.Waited;
        result["sent"] = scans;
        if (traces.Count > 0) { result["traces"] = traces; }
        if (logins.Count > 0) { result["tokens"] = logins; }
        return result;
    }

    // One section of a whole policy, or, without one, the variables of the case and the fragment panw-airs-scan.
    // null instead of variables: the fragment is not included in this section.
    static void Section(Ctx context, string name, JToken variables)
    {
        bool inbound = name == "inbound";
        if (policy != null) { Statements(policy.Element(name), context, null, null, inbound); return; }
        if (variables == null || variables.Type == JTokenType.Null) { return; }
        SetVariables(context, variables);
        Statements(fragments["panw-airs-scan"], context, null, null, inbound);
    }

    static void ReadRequest(Request request, JObject test)
    {
        string path = (string)test["path"];
        int query = path.IndexOf('?');
        request.Method = (string)test["method"] ?? "POST";
        request.OriginalUrl.Path = request.Url.Path = query < 0 ? path : path.Substring(0, query);
        request.OriginalUrl.QueryString = request.Url.QueryString = query < 0 ? "" : path.Substring(query);
        foreach (var header in ((JObject)test["headers"] ?? new JObject()).Properties()) { request.Headers[header.Name] = new[] { (string)header.Value }; }
        byte[] body = Convert.FromBase64String((string)test["body"] ?? "");
        if (body.Length > 0) { request.Body = new MessageBody(body) { Charset = CharsetOf(request.Headers) }; }
    }

    static string CharsetOf(Headers headers)
    {
        var charset = Regex.Match(headers.GetValueOrDefault("Content-Type", ""), "charset=\"?([\\w-]+)", RegexOptions.IgnoreCase);
        return charset.Success ? charset.Groups[1].Value.ToLower() : null;
    }

    static void ReadReply(Ctx context, JObject reply)
    {
        context.Response = new Response { StatusCode = (int?)reply["status"] ?? 200 };
        foreach (var header in ((JObject)reply["headers"] ?? new JObject()).Properties()) { context.Response.Headers[header.Name] = new[] { (string)header.Value }; }
        byte[] body = Convert.FromBase64String((string)reply["body"] ?? "");
        context.Response.Body = new MessageBody(body) { Encoding = context.Response.Headers.GetValueOrDefault("Content-Encoding", (string)null), Charset = CharsetOf(context.Response.Headers) };
    }

    static void SetVariables(Ctx context, JToken variables)
    {
        if (!(variables is JObject)) { return; }
        foreach (var v in ((JObject)variables).Properties())
        {
            context.Store[v.Name] = v.Value.Type == JTokenType.Boolean ? (object)(bool)v.Value : v.Value is JObject ? (object)(JObject)v.Value : (string)v.Value;
        }
    }

    static JObject Show(Response response)
    {
        return new JObject(
            new JProperty("status", response.StatusCode),
            new JProperty("headers", new JObject(response.Headers.Select(h => new JProperty(h.Key.ToLower(), string.Join(",", h.Value))))),
            new JProperty("body", response.Body?.As<string>(true)));
    }

    // ---------------------------------------------------------------- expressions and statements

    static string Hash(string text)
    {
        using (var sha = SHA256.Create()) { return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text))).Replace("-", "").ToLower(); }
    }

    static object Value(string text, Ctx context)
    {
        string code = (text ?? "").Trim();
        if (!code.StartsWith("@(") && !code.StartsWith("@{")) { return text; }
        if (!Expr.All.TryGetValue(Hash(code), out var run)) { throw new Exception("This expression was not compiled: " + code.Substring(0, Math.Min(80, code.Length))); }
        if (Environment.GetEnvironmentVariable("BENCH_TIMES") == null) { return run(context); }
        // which expressions are slow?
        var watch = System.Diagnostics.Stopwatch.StartNew();
        object result = run(context);
        if (watch.ElapsedMilliseconds > 15) { Console.WriteLine(watch.ElapsedMilliseconds + " ms  " + Regex.Replace(code.Substring(0, Math.Min(400, code.Length)), "\\s+", " ").Substring(0, 110)); }
        return result;
    }

    static string Str(object value) { return value == null ? "" : value is bool b ? (b ? "True" : "False") : value.ToString(); }

    static string Attribute(XElement e, string name, Ctx context, string other = "") { return e.Attribute(name) == null ? other : Str(Value((string)e.Attribute(name), context)); }

    static void Statements(XElement parent, Ctx context, Response returned, Request sent, bool inbound)
    {
        foreach (var e in parent.Elements()) { Statement(e, context, returned, sent, inbound); }
    }

    // returned: inside return-response. sent: inside send-request.
    static void Statement(XElement e, Ctx context, Response returned, Request sent, bool inbound)
    {
        switch (e.Name.LocalName)
        {
            case "base": case "set-backend-service": case "rewrite-uri": case "set-query-parameter":
                return;
            case "set-variable":
                context.Store[(string)e.Attribute("name")] = Value((string)e.Attribute("value"), context);
                return;
            case "choose":
                foreach (var branch in e.Elements())
                {
                    if (branch.Name.LocalName == "otherwise" || (bool)Value((string)branch.Attribute("condition"), context))
                    {
                        Statements(branch, context, returned, sent, inbound);
                        return;
                    }
                }
                return;
            case "include-fragment":
                Statements(fragments[(string)e.Attribute("fragment-id")], context, returned, sent, inbound);
                return;
            case "wait":
                // The children run at the same time: here one after the other, but each from the same moment on. Measured in Azure: each of them has its own copy of the
                // variables, so a child doesn't see what another one sets. After wait, all changes are there. An object in a variable is the same one for all of them.
                double from = Clock.Waited, to = from;
                var before = context.Store;
                var after = new Variables();
                foreach (var v in before) { after[v.Key] = v.Value; }
                foreach (var child in e.Elements())
                {
                    Clock.Waited = from;
                    context.Store = new Variables();
                    foreach (var v in before) { context.Store[v.Key] = v.Value; }
                    Statement(child, context, returned, sent, inbound);
                    foreach (var v in context.Store) { if (!before.TryGetValue(v.Key, out var old) || !ReferenceEquals(old, v.Value)) { after[v.Key] = v.Value; } }
                    to = Math.Max(to, Clock.Waited);
                }
                context.Store = after;
                Clock.Waited = to;
                return;
            case "retry":
                // Measured in Azure: the condition is evaluated before the first pass, too, but the first pass always runs. The waits are interval, interval + delta, interval + 2 * delta ...
                int count = int.Parse(Attribute(e, "count", context, "1")), interval = int.Parse(Attribute(e, "interval", context, "0")), delta = int.Parse(Attribute(e, "delta", context, "0"));
                Value((string)e.Attribute("condition"), context);
                for (int pass = 0; ; pass++)
                {
                    Statements(e, context, returned, sent, inbound);
                    if (pass == count || !(bool)Value((string)e.Attribute("condition"), context)) { return; }
                    Clock.Waited += interval + pass * delta;
                }
            case "set-header":
                SetHeader(e, context, returned != null ? returned.Headers : sent != null ? sent.Headers : inbound ? context.Request.Headers : context.Response.Headers);
                return;
            case "set-body":
                var body = new MessageBody(Encoding.UTF8.GetBytes(Str(Value(e.Value, context)))) { WasRead = true };
                // API Management writes UTF-8 and corrects the header (measured)
                var headers = returned != null ? returned.Headers : sent != null ? null : inbound ? context.Request.Headers : context.Response.Headers;
                if (headers != null && CharsetOf(headers) != null) { headers["Content-Type"] = new[] { Regex.Replace(headers.GetValueOrDefault("Content-Type", ""), "charset=\"?[\\w-]+\"?", "charset=utf-8", RegexOptions.IgnoreCase) }; }
                if (returned != null) { returned.Body = body; } else if (sent != null) { sent.Body = body; } else if (inbound) { context.Request.Body = body; } else { context.Response.Body = body; }
                return;
            case "set-status":
                (returned ?? context.Response).StatusCode = int.Parse(Attribute(e, "code", context));
                return;
            case "return-response":
                var response = new Response();
                Statements(e, context, response, null, inbound);
                throw new ReturnResponse { Response = response };
            case "send-request":
                var request = new Request();
                foreach (var part in e.Elements().Where(x => x.Name.LocalName != "set-url" && x.Name.LocalName != "set-method")) { Statement(part, context, null, request, inbound); }
                context.Store[(string)e.Attribute("response-variable-name")] = Answer(Str(Value(e.Element("set-url").Value, context)).Trim(), request, inbound);
                return;
            case "cache-lookup-value":
                if (cache.TryGetValue(Attribute(e, "key", context), out var known)) { context.Store[(string)e.Attribute("variable-name")] = known; }
                else if (e.Attribute("default-value") != null) { context.Store[(string)e.Attribute("variable-name")] = Value((string)e.Attribute("default-value"), context); }
                return;
            case "cache-store-value":
                cache[Attribute(e, "key", context)] = Value((string)e.Attribute("value"), context);
                return;
            case "cache-remove-value":
                cache.Remove(Attribute(e, "key", context));
                return;
            case "trace":
                traces.Add(Str(Value(e.Element("message")?.Value, context)));
                return;
            default:
                throw new Exception("The runner does not know the policy " + e.Name.LocalName);
        }
    }

    static void SetHeader(XElement e, Ctx context, Headers headers)
    {
        string name = Attribute(e, "name", context), action = Attribute(e, "exists-action", context, "override");
        if (action == "delete") { headers.Remove(name); return; }
        if (action == "skip" && headers.ContainsKey(name)) { return; }
        string[] values = e.Elements("value").Select(v => Str(Value(v.Value, context)).Trim()).ToArray();
        headers[name] = action == "append" && headers.ContainsKey(name) ? headers[name].Concat(values).ToArray() : values;
    }

    // ---------------------------------------------------------------- the servers the fragments ask

    static Response Reply(int status, JToken body)
    {
        string text = body == null ? "{}" : body.Type == JTokenType.String ? (string)body : body.ToString(Formatting.None);
        return new Response { StatusCode = status, Body = new MessageBody(Encoding.UTF8.GetBytes(text)) };
    }

    // "airs" of a case: a list of answers ({status, body}, or "down" for none), a mode of the stand-in, or an object with these members:
    //   limit   the tenant takes only so many scans a second, the others get HTTP 429
    //   late    a text with the word LATECOMER gets HTTP 429 for so many seconds
    //   lost    a text with the word LOSTONE gets no answer for the first so many times
    //   broken  a text with the word BROKEN gets HTTP 500 for the first so many times
    //   slow    seconds that a scan takes
    //   refuse  a token that is refused with HTTP 401
    //   mode    the mode of the stand-in for all other scans
    // "login" of a case: "fails" if the sign-in server gives no second token.
    static Response Answer(string url, Request request, bool inbound)
    {
        string authorization = request.Headers.GetValueOrDefault("Authorization", "");
        bool exchange = url.Contains("/client_credential/accesstoken");
        if (exchange || url.Contains("auth.apps.paloaltonetworks.com"))
        {
            logins.Add((exchange ? "token, with " : "login, with ") + authorization.Split(' ')[0]);
            if (exchange && (string)current["login"] == "fails") { return Reply(503, null); }
            return Reply(200, new JObject(new JProperty("access_token", exchange ? "tok-" + (++tokens) : "scm"), new JProperty("expires_in", "10800")));
        }
        var scan = JToken.Parse(request.Body.As<string>(true));
        scans.Add(new JObject(
            new JProperty("phase", inbound ? "inbound" : "outbound"),
            new JProperty("url", url),
            new JProperty("auth", request.Headers.ContainsKey("x-pan-token") ? "x-pan-token" : authorization != "" ? "bearer" : "none"),
            new JProperty("token", authorization),
            new JProperty("body", scan),
            new JProperty("hash", Hash(scan["contents"].ToString(Formatting.None)).Substring(0, 20))));
        var one = (JObject)scans.Last;
        one["status"] = 200;
        // as Prisma AIRS does (measured): a text of blanks only is refused
        if (scan["contents"].Any(c => ((JObject)c).Properties().Any(p => p.Value.Type == JTokenType.String && string.IsNullOrWhiteSpace((string)p.Value)))) { one["status"] = 400; return Reply(400, JObject.Parse("{error: {message: 'empty content'}}")); }
        if (current["airs"] is JArray answers)
        {
            var answer = answers[Math.Min(answered++, answers.Count - 1)];
            one["status"] = answer.Type == JTokenType.String ? 0 : (int?)answer["status"] ?? 200;
            return answer.Type == JTokenType.String ? null : Reply((int)one["status"], answer["body"]);
        }
        if (current["airs"] is JObject plan)
        {
            string text = scan.ToString(), key = (string)one["hash"];
            tried.TryGetValue(key, out int before);
            tried[key] = before + 1;
            Clock.Waited += (int?)plan["slow"] ?? 0;
            if (plan["refuse"] != null && authorization == "Bearer " + plan["refuse"]) { one["status"] = 401; return Reply(401, null); }
            if (text.Contains("LOSTONE") && before < ((int?)plan["lost"] ?? 0)) { one["status"] = 0; return null; }
            if (text.Contains("BROKEN") && before < ((int?)plan["broken"] ?? 0)) { one["status"] = 500; return Reply(500, null); }
            load.TryGetValue((int)Clock.Waited, out int n);
            if (n >= ((int?)plan["limit"] ?? 100000) || (Clock.Waited < ((int?)plan["late"] ?? 0) && text.Contains("LATECOMER"))) { one["status"] = 429; return Reply(429, JObject.Parse("{error: {message: 'Requests per second exceeded limit'}}")); }
            load[(int)Clock.Waited] = n + 1;
            return Reply(200, StandIn.Judge((JObject)scan, (string)plan["mode"]));
        }
        return Reply(200, StandIn.Judge((JObject)scan, (string)current["airs"]));
    }
}

// ---------------------------------------------------------------- a stand-in for Prisma AIRS

// Blocks a text with the word BLOCKME. The form of its answers is the real one. Card numbers:
//   mode "mask"  allows them, and returns a masked copy
//   mode "dlp"   blocks them, and returns a masked copy. Prisma AIRS does it like this when a profile blocks sensitive data and masks it (measured)
//   otherwise    doesn't look for them
public static class StandIn
{
    static readonly Regex card = new Regex(@"(?<!\w)\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?!\w)");
    static readonly string[] kinds = { "agent", "db_security", "dlp", "injection", "malicious_code", "toxic_content", "url_cats" };

    static JObject Flags(bool attack, bool number)
    {
        return new JObject(kinds.Select(k => new JProperty(k, k == "injection" ? attack : k == "dlp" && number)));
    }

    // the mode "dlp"
    static JObject BlockAndMask(JObject scan)
    {
        var answer = JObject.Parse(@"{action: 'allow', category: 'benign', error: false, errors: [], masked: false, timeout: false, prompt_detected: {}, response_detected: {}, tool_detected: {}, scan_id: '00000000-0000-0000-0000-000000000001'}");
        foreach (var content in scan["contents"])
        {
            foreach (string side in new[] { "prompt", "response" })
            {
                if (content[side] == null) { continue; }
                string text = (string)content[side];
                var masked = Mask(text);
                answer[side + "_detected"] = Flags(text.Contains("BLOCKME"), masked != null);
                if (masked != null) { answer[side + "_masked_data"] = masked; answer["masked"] = true; }
                if (masked != null || text.Contains("BLOCKME")) { Block(answer); }
            }
            if (content["tool_event"] == null) { continue; }
            var tool = new JObject();
            bool attack = false, number = false;
            foreach (string side in new[] { "input", "output" })
            {
                string text = (string)content["tool_event"][side];
                // of a list of tools it reads each tool on its own, in a form of its own: the places belong to that text, not to the one that was sent
                bool list = (string)content["tool_event"]["metadata"]["method"] == "tools/list";
                var parts = text == null ? new List<string>() : !list ? new List<string> { text }
                    : JArray.Parse(text).Select(t => new JObject(new JProperty("description", t["description"]), new JProperty("inputSchema", t["inputSchema"]), new JProperty("name", t["name"])).ToString(Formatting.None)).ToList();
                var entries = new JArray();
                foreach (string part in parts)
                {
                    var masked = Regex.IsMatch(part, "^\\s*[{\\[]") ? Mask(part) : null;   // masked text only for JSON
                    var entry = new JObject(new JProperty("detections", Flags(part.Contains("BLOCKME"), card.IsMatch(part))), new JProperty("threats", new JArray()));
                    if (masked != null) { entry["masked_data"] = masked; answer["masked"] = true; }
                    attack = attack || part.Contains("BLOCKME");
                    number = number || card.IsMatch(part);
                    entries.Add(entry);
                }
                tool[side + "_detected"] = new JObject(new JProperty("detection_entries", entries.Count == 0 ? null : entries));
            }
            tool["summary"] = new JObject(new JProperty("detections", Flags(attack, number)), new JProperty("threats", new JArray()));
            tool["verdict"] = attack || number ? "malicious" : "benign";
            answer["tool_detected"] = tool;
            if (attack || number) { Block(answer); }
        }
        return answer;
    }

    public static JObject Judge(JObject scan, string mode)
    {
        if (mode == "dlp") { return BlockAndMask(scan); }
        var answer = JObject.Parse(@"{action: 'allow', category: 'benign', error: false, errors: [], timeout: false, prompt_detected: {}, response_detected: {}, tool_detected: {}, scan_id: '00000000-0000-0000-0000-000000000001'}");
        foreach (var content in scan["contents"])
        {
            foreach (string side in new[] { "prompt", "response" })
            {
                if (content[side] == null) { continue; }
                string text = (string)content[side];
                if (text.Contains("BLOCKME")) { Block(answer); answer[side + "_detected"] = new JObject(new JProperty("injection", true)); }
                var masked = mode == "mask" ? Mask(text) : null;
                if (masked != null) { answer[side + "_detected"] = new JObject(new JProperty("dlp", true)); answer[side + "_masked_data"] = masked; }
            }
            foreach (string side in new[] { "input", "output" })
            {
                if (content["tool_event"]?[side] == null) { continue; }
                string text = (string)content["tool_event"][side];
                if (text.Contains("BLOCKME")) { Block(answer); answer["tool_detected"] = JObject.Parse("{verdict: 'malicious', summary: {detections: {injection: true}}}"); }
                var masked = mode == "mask" ? Mask(text) : null;
                if (masked == null) { continue; }
                if (!Regex.IsMatch(text, "^\\s*[{\\[]")) { masked.Remove("data"); }   // masked text only for JSON
                answer["tool_detected"][side + "_detected"] = new JObject(new JProperty("detection_entries", new JArray(new JObject(new JProperty("masked_data", masked)))));
            }
        }
        return answer;
    }

    static void Block(JObject answer)
    {
        answer["action"] = "block";
        answer["category"] = "malicious";
    }

    static JObject Mask(string text)
    {
        var found = card.Matches(text);
        if (found.Count == 0) { return null; }
        return new JObject(
            new JProperty("data", card.Replace(text, m => new string('X', m.Length))),
            new JProperty("pattern_detections", new JArray(new JObject(
                new JProperty("pattern", "Credit Card Number"),
                new JProperty("locations", new JArray(found.Cast<Match>().Select(m => new JArray(m.Index, m.Index + m.Length - 1))))))));
    }
}

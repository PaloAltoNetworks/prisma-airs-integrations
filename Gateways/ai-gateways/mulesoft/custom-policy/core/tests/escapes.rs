//! JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and
//! `\uXXXX` and `\/` go as the characters they stand for: the scan gets a text as the model reads it.

mod common;

use std::time::{Duration, Instant};

use common::{encode64, free, places, CARD};
use prisma_airs_core::airs::ToolEvent;
use prisma_airs_core::extract::request::prompt_text;
use prisma_airs_core::extract::response::{from_value, scan_text};
use prisma_airs_core::extract::{write_back, Extracted, Slot};
use prisma_airs_core::format::Format::{self, AnthropicMessages, Gemini, OpenAiChat, OpenAiResponses};
use prisma_airs_core::mcp::reply::{messages, reply_scans};
use prisma_airs_core::mcp::request::request_scans;
use prisma_airs_core::mcp::{classify, LegScan, Scan};
use prisma_airs_core::settings::{Role, RoleSet};
use prisma_airs_core::sse;
use serde_json::{json, Value};

const MASKED: &str = "XXXX XXXX XXXX XXXX";
const LIMIT: usize = 100_000;
/// What JSON writes as an escape that ends in a letter or a digit.
const BREAKS: [&str; 8] = ["\n", "\r\n", "\r", "\t", "\u{c}", "\u{8}", "\u{1}", "\u{1f}"];

// ---- what each scan gets -------------------------------------------------------------------------------------------

fn prompt(format: Format, body: &Value, limit: usize) -> Extracted {
    let roles = RoleSet::user_only().with(Role::System).with(Role::Assistant).with(Role::Tool);
    prompt_text(format, body, &roles, limit).unwrap()
}

fn request(format: Format, body: Value) -> String {
    prompt(format, &body, LIMIT).text
}

fn reply(format: Format, body: Value) -> String {
    scan_text(&from_value(format, &body).unwrap(), LIMIT).text
}

fn stream(format: Format, frames: &[Value]) -> String {
    let body: String = frames.iter().map(|f| format!("data: {f}\n\n")).collect();
    reply(format, sse::to_final_json(format, &sse::events(body.as_bytes())).unwrap())
}

fn chat_call(arguments: &str) -> Value {
    let call = json!({"id": "c", "type": "function", "function": {"name": "f", "arguments": arguments}});
    json!({"role": "assistant", "content": null, "tool_calls": [call]})
}

fn choice(message: Value) -> Value {
    json!({"choices": [{"index": 0, "message": message}]})
}

fn gemini_part(part: Value) -> Value {
    json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [part]}}]})
}

/// `text` in every place of model traffic where a text stands.
fn as_text(text: &str) -> Vec<(&'static str, String)> {
    let chat = |message: Value| request(OpenAiChat, json!({"messages": [message]}));
    let item = |item: Value| reply(OpenAiResponses, json!({"output": [item]}));
    let block = |block: Value| request(AnthropicMessages, json!({"messages": [{"role": "user", "content": [block]}]}));
    vec![
        ("a user turn", chat(json!({"role": "user", "content": text}))),
        ("a tool message", chat(json!({"role": "tool", "tool_call_id": "c", "content": text}))),
        ("an earlier call", chat(chat_call(text))),
        (
            "a function_call_output",
            request(
                OpenAiResponses,
                json!({"input": [{"type": "function_call_output", "call_id": "c", "output": text}]}),
            ),
        ),
        ("a tool_result", block(json!({"type": "tool_result", "tool_use_id": "t", "content": text}))),
        (
            "a block of a tool_result",
            block(json!({"type": "tool_result", "tool_use_id": "t", "content": [{"type": "text", "text": text}]})),
        ),
        (
            "a text file",
            block(json!({"type": "document", "source": {"type": "base64", "media_type": "application/json",
                "data": encode64(text.as_bytes())}})),
        ),
        ("a Gemini turn", request(Gemini, json!({"contents": [{"role": "user", "parts": [{"text": text}]}]}))),
        ("a chat reply", reply(OpenAiChat, choice(json!({"content": text})))),
        ("a chat reply beside a call", reply(OpenAiChat, choice(json!({"content": text, "tool_calls": [{}]})))),
        ("a call", reply(OpenAiChat, choice(chat_call(text)))),
        ("a function_call", reply(OpenAiChat, choice(json!({"function_call": {"name": "f", "arguments": text}})))),
        ("a Responses call", item(json!({"type": "function_call", "name": "f", "arguments": text}))),
        ("a custom tool's input", item(json!({"type": "custom_tool_call", "name": "f", "input": text}))),
        (
            "a reasoning summary",
            item(json!({"type": "reasoning", "summary": [{"type": "summary_text", "text": text}]})),
        ),
        ("a Responses text", item(json!({"type": "message", "content": [{"type": "output_text", "text": text}]}))),
        ("an Anthropic text", reply(AnthropicMessages, json!({"content": [{"type": "text", "text": text}]}))),
        (
            "an Anthropic thought",
            reply(AnthropicMessages, json!({"content": [{"type": "thinking", "thinking": text}]})),
        ),
        ("a Gemini text", reply(Gemini, gemini_part(json!({"text": text})))),
        ("a Gemini code result", reply(Gemini, gemini_part(json!({"codeExecutionResult": {"output": text}})))),
    ]
}

/// `value` in every place of model traffic that is scanned as JSON written for the scan.
fn as_json(value: &Value) -> Vec<(&'static str, String)> {
    let anthropic = |block: Value| reply(AnthropicMessages, json!({"content": [block]}));
    let turn = |part: Value| request(Gemini, json!({"contents": [{"role": "user", "parts": [part]}]}));
    vec![
        ("tool_use", anthropic(json!({"type": "tool_use", "name": "f", "input": value}))),
        ("a server tool's result", anthropic(json!({"type": "web_search_tool_result", "content": value}))),
        ("functionCall", reply(Gemini, gemini_part(json!({"functionCall": {"name": "f", "args": value}})))),
        ("functionResponse", turn(json!({"functionResponse": {"name": "f", "response": value}}))),
        ("a part no reader knows", turn(json!({"futurePart": value}))),
        ("a Responses item", reply(OpenAiResponses, json!({"output": [{"type": "mcp_call", "output": value}]}))),
        (
            "a content part",
            request(
                OpenAiChat,
                json!({"messages": [{"role": "user", "content": [{"type": "future", "note": value}]}]}),
            ),
        ),
    ]
}

fn event(scan: &LegScan) -> &ToolEvent {
    match &scan.scan {
        Scan::Tool(event) => event,
        Scan::Text(text) => panic!("expected a tool event, got text: {text:?}"),
    }
}

fn mcp_text(scan: &LegScan) -> &Extracted {
    match &scan.scan {
        Scan::Text(text) => text,
        Scan::Tool(event) => panic!("expected text, got a tool event: {event:?}"),
    }
}

fn call(arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "f", "arguments": arguments}})
}

fn asked(message: &Value, limit: usize) -> Vec<LegScan> {
    request_scans(&classify(message).unwrap(), "srv", limit)
}

/// The scans of the answer `result` to a request with this method.
fn answered(method: &str, result: Value, limit: usize) -> Vec<LegScan> {
    let asked = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {"name": "f", "arguments": {}}});
    let body = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
    reply_scans(classify(&asked).as_ref(), &messages(body.as_bytes(), false).unwrap(), "srv", limit)
}

fn tool_answer(result: Value) -> String {
    event(&answered("tools/call", result, LIMIT)[0]).output.clone()
}

/// `text` in every place of MCP traffic.
fn over_mcp(text: &str) -> Vec<(&'static str, String)> {
    let first = |scans: Vec<LegScan>| mcp_text(&scans[0]).text.clone();
    let notice = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": text}});
    let prompt = json!({"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"arguments": {"style": text}}});
    vec![
        ("an argument", event(&asked(&call(json!({"a": text})), LIMIT)[0]).input.clone()),
        ("an argument's name", event(&asked(&call(json!({text: 1})), LIMIT)[0]).input.clone()),
        ("a result's text", tool_answer(json!({"content": [{"type": "text", "text": text}]}))),
        ("structuredContent", tool_answer(json!({"content": [], "structuredContent": {"deep": [text]}}))),
        ("a resource", first(answered("resources/read", json!({"contents": [{"uri": "u", "text": text}]}), LIMIT))),
        ("instructions", first(answered("initialize", json!({"instructions": text}), LIMIT))),
        ("a name in an answer", first(answered("prompts/get", json!({text: 1}), LIMIT))),
        ("a notification", first(reply_scans(None, &[notice], "srv", LIMIT))),
        ("a prompt's argument", first(asked(&prompt, LIMIT))),
    ]
}

fn all_free(what: &str, scans: Vec<(&'static str, String)>, piece: &str) {
    for (place, text) in scans {
        let shown: String = text.chars().take(400).collect();
        assert!(free(&text, piece), "{what}, {place}: {piece} does not stand free in {shown}");
    }
}

/// The text with every character but the spaces as a `\uXXXX` escape.
fn escaped(text: &str) -> String {
    let unit = |u: u16| format!("\\u{u:04x}");
    let one = |c: char| {
        if c == ' ' {
            " ".to_string()
        } else {
            c.encode_utf16(&mut [0; 2]).iter().copied().map(unit).collect()
        }
    };
    text.chars().map(one).collect()
}

// ---- a line break, a tab and the other control characters -----------------------------------------------------------

#[test]
fn a_number_after_a_break_stands_free_wherever_a_text_goes() {
    for sep in BREAKS {
        let note = json!({"note": format!("The card{sep}{CARD}{sep}thanks")}).to_string();
        let nested = json!({"body": note}).to_string();
        let deeper = json!({"body": nested}).to_string();
        for text in [note.clone(), nested, deeper, format!("Result: {note} (cached)"), format!("The card{sep}{CARD}")] {
            all_free(&format!("{sep:?}"), as_text(&text), CARD);
            all_free(&format!("{sep:?}"), over_mcp(&text), CARD);
        }
    }
}

#[test]
fn a_number_after_a_break_stands_free_in_json_written_for_the_scan() {
    for sep in BREAKS {
        let note = format!("The card{sep}{CARD}{sep}thanks");
        let value = json!({"note": note});
        for value in
            [value.clone(), json!({"deep": [{"er": value}]}), json!({"body": value.to_string()}), json!({note: 1})]
        {
            all_free(&format!("{sep:?} in {value}"), as_json(&value), CARD);
            let event = event(&asked(&call(value.clone()), LIMIT)[0]).input.clone();
            assert!(free(&event, CARD), "{sep:?}, the arguments: {event}");
            let output = tool_answer(json!({"content": [], "structuredContent": value}));
            assert!(free(&output, CARD), "{sep:?}, structuredContent: {output}");
        }
    }
}

#[test]
fn a_tools_name_is_read_too() {
    for name in [format!("f\\n{CARD}"), format!("f\u{1b}[1m{CARD}"), escaped(CARD)] {
        let body = choice(json!({"tool_calls": [{"function": {"name": name, "arguments": "{\"a\":\"b\\nc\"}"}}]}));
        let text = reply(OpenAiChat, body);
        assert!(text.starts_with(&format!("tool {name}: ")) && text.contains(r#"{"a":"b\n c"}"#), "{text}");
        assert!(free(&text, CARD), "{text}");
    }
}

#[test]
fn a_streamed_text_is_read_once_its_pieces_are_together() {
    let arguments = json!({"note": format!("The card\n{CARD}\nthanks")}).to_string();
    let cut = arguments.find("\\n").unwrap() + 1;
    let pieces = [&arguments[..cut], &arguments[cut..cut + 8], &arguments[cut + 8..]];
    let chat = |delta: Value| json!({"choices": [{"index": 0, "delta": delta}]});
    let call = |p: &&str| chat(json!({"tool_calls": [{"index": 0, "function": {"name": "f", "arguments": p}}]}));
    let responses = |kind: &str, p: &str| json!({"type": kind, "output_index": 0, "content_index": 0, "delta": p});
    let delta = |p: &str| json!({"type": "input_json_delta", "partial_json": p});
    let anthropic = |p: &&str| json!({"type": "content_block_delta", "index": 0, "delta": delta(p)});
    let streams: Vec<(&str, Format, Vec<Value>)> = vec![
        ("a chat call", OpenAiChat, pieces.iter().map(call).collect()),
        ("a chat text", OpenAiChat, pieces.iter().map(|p| chat(json!({"content": p}))).collect()),
        (
            "a Responses call",
            OpenAiResponses,
            pieces.iter().map(|p| responses("response.function_call_arguments.delta", p)).collect(),
        ),
        (
            "a Responses text",
            OpenAiResponses,
            pieces.iter().map(|p| responses("response.output_text.delta", p)).collect(),
        ),
        ("an Anthropic call", AnthropicMessages, pieces.iter().map(anthropic).collect()),
        ("a Gemini text", Gemini, pieces.iter().map(|p| gemini_part(json!({"text": p}))).collect()),
        (
            "a Gemini call",
            Gemini,
            vec![gemini_part(json!({"functionCall": {"name": "f", "args": {"note": arguments}}}))],
        ),
    ];
    for (what, format, frames) in streams {
        all_free("a stream", vec![(what, stream(format, &frames))], CARD);
    }
}

#[test]
fn json_goes_once_and_as_it_is_but_for_a_space_where_something_would_run_into_an_escape() {
    let value = json!({"note": "one\ntwo\n\nthree \n four\n", "path": "C:\\x", "q": "say \"hi\"", "bell": "a\u{7}b"});
    let want = r#"{"bell":"a\u0007 b","note":"one\n two\n\n three \n four\n","path":"C:\\x","q":"say \"hi\""}"#;
    let sent = value.to_string();
    assert_eq!(event(&asked(&call(value.clone()), LIMIT)[0]).input, want, "MCP arguments");
    assert_eq!(reply(OpenAiChat, choice(chat_call(&sent))), format!("tool f: {want}"), "a call's arguments");
    let tool_use = json!({"content": [{"type": "tool_use", "name": "f", "input": value}]});
    assert_eq!(reply(AnthropicMessages, tool_use), format!("tool f: {want}"), "a call's input");
    assert!(serde_json::from_str::<Value>(want).is_ok(), "it is still JSON");
    let file = json!({"path": "a.txt", "content": "a line of it\n".repeat(5_000)}).to_string();
    let text = reply(OpenAiChat, choice(chat_call(&file)));
    assert!(text.len() < file.len() * 11 / 10, "a long file hardly grows: {} to {}", file.len(), text.len());
}

#[test]
fn a_tool_list_stays_the_bare_json_array() {
    let list = |description: &str| {
        answered("tools/list", json!({"tools": [{"name": "t", "description": description}]}), LIMIT)
    };
    for sep in BREAKS {
        let scans = list(&format!("Pays with{sep}{CARD}{sep}and no other"));
        assert_eq!(scans.len(), 1, "{sep:?}");
        let output = &event(&scans[0]).output;
        assert!(free(output, CARD), "{sep:?}: {output}");
        assert_eq!(serde_json::from_str::<Value>(output).unwrap()[0]["name"], "t");

        // JSON shown inside a description: what reading its escapes adds is scanned as text, beside the array.
        let scans = list(&format!("Answers with {}", json!({"note": format!("The card{sep}{CARD}")})));
        assert_eq!(scans.len(), 2, "{sep:?}");
        assert!(serde_json::from_str::<Value>(&event(&scans[0]).output).unwrap().is_array());
        assert!(free(&mcp_text(&scans[1]).text, CARD), "{sep:?}: {:?}", scans[1]);
        assert!(!mcp_text(&scans[1]).truncated);
    }
    let plain = list("Looks a page up.\n Returns its text.");
    assert_eq!(plain.len(), 1, "nothing to add");
    let note = json!({"note": format!("The card\n{CARD}")}).to_string();
    let over = answered("tools/list", json!({"tools": [{"name": "t", "description": note}]}), 40);
    assert!(over.len() == 1 && mcp_text(&over[0]).truncated, "over the limit it goes once, as its text: {over:?}");
}

// ---- \uXXXX and \/ -------------------------------------------------------------------------------------------------

#[test]
fn unicode_escapes_go_as_their_characters() {
    let first = escaped("4");
    let rest = &CARD[1..];
    for text in [
        format!(r#"{{"card":"{}"}}"#, escaped(CARD)),
        format!(r#"{{"note":"The card\n{first}{rest} is on file"}}"#),
        format!(r#"{{"note":"He said \u0022{CARD}\u0022"}}"#),
        format!(r#"{{"page":"x\\{}"}}"#, escaped(CARD)),
        format!(r#"{{"body":"{{\u0022note\u0022:\u0022The card\u005cn{CARD}\u0022}}"}}"#),
        format!("no JSON: {}", escaped(CARD)),
    ] {
        let nested = json!({"body": text}).to_string();
        for text in [text.clone(), nested, format!("Result: {text}")] {
            all_free(&text, as_text(&text), CARD);
            all_free(&text, over_mcp(&text), CARD);
        }
    }
    let arguments =
        format!(r#"{{"card":"{}","name":"Zo\u00eb","smile":"\ud83d\ude00","half":"\ud83d"}}"#, escaped(CARD));
    let (smile, half) = ('\u{1f600}', '\u{fffd}');
    let want = format!(r#"tool f: {{"card":"{CARD}","name":"Zoë","smile":"{smile}","half":"{half}"}}"#);
    assert_eq!(reply(OpenAiChat, choice(chat_call(&arguments))), want, "JSON goes once, as it is read");
    let path = r"a path C:\users\ute and 100\%, no escape";
    assert_eq!(request(OpenAiChat, json!({"messages": [{"role": "user", "content": path}]})), path);
}

#[test]
fn escaped_slashes_go_as_slashes() {
    let url = "https://example.com/a/b";
    let text = json!({"url": url, "note": "see"}).to_string().replace('/', "\\/");
    for text in [text.clone(), json!({"body": text}).to_string(), format!("Result: {text}")] {
        for (place, scan) in as_text(&text).into_iter().chain(over_mcp(&text)) {
            assert!(scan.contains(url), "{place}: {scan}");
        }
    }
}

// ---- a terminal's colour codes --------------------------------------------------------------------------------------

#[test]
fn a_number_after_a_colour_code_stands_free() {
    let grep = format!("match: \u{1b}[01;31m\u{1b}[K{CARD}\u{1b}[m\u{1b}[K done");
    let split = format!("match: 41\u{1b}[01;31m\u{1b}[K{}\u{1b}[m\u{1b}[K done", &CARD[2..]);
    for text in [grep, split, format!("\u{1b}[32m{CARD}\u{1b}[0m"), format!("ok\u{1b}[1m{CARD}")] {
        let json = json!({"out": text}).to_string();
        for text in [text.clone(), json.clone(), json!({"body": json}).to_string(), format!("Result: {json}")] {
            all_free(&format!("{text:?}"), as_text(&text), CARD);
            all_free(&format!("{text:?}"), over_mcp(&text), CARD);
        }
        all_free(&format!("{text:?}"), as_json(&json!({"out": text})), CARD);
    }
    let same = "an ESC alone \u{1b} and [32m without one, ok. \u{1b}[0m done";
    assert_eq!(request(OpenAiChat, json!({"messages": [{"role": "user", "content": same}]})), same, "nothing to read");
}

#[test]
fn a_number_with_colour_codes_in_it_stands_free() {
    let (first, rest) = CARD.split_at(4);
    for text in [
        format!("card: \u{1b}[31m{first}\u{1b}[0m{rest} done"),
        format!("card: \u{1b}[33m{}\u{1b}[0m done", CARD.replace(' ', "\u{1b}[0m \u{1b}[33m")),
        format!("card: {first}\u{1b}[m\u{1b}[K{rest} done"),
        format!("card: \u{1b}[1m41\u{1b}[22m11\u{1b}[0m{rest} done"),
        // A word after the number stays apart from it, also when its first letter is an escape.
        format!("card: \u{1b}[32m{CARD}\u{1b}[0mthanks"),
        format!("card: \u{1b}[32m{CARD}\u{1b}[0m\\u0074hanks"),
    ] {
        let json = json!({"out": text}).to_string();
        for text in [text.clone(), json.clone(), json!({"body": json}).to_string(), format!("Result: {json}")] {
            all_free(&format!("{text:?}"), as_text(&text), CARD);
            all_free(&format!("{text:?}"), over_mcp(&text), CARD);
        }
        all_free(&format!("{text:?}"), as_json(&json!({"out": text})), CARD);
        let scans = answered("tools/list", json!({"tools": [{"name": "t", "description": text}]}), LIMIT);
        assert!(serde_json::from_str::<Value>(&event(&scans[0]).output).unwrap().is_array());
        assert!(scans.len() == 2 && free(&mcp_text(&scans[1]).text, CARD), "a tool list: {scans:?}");
    }
}

#[test]
fn a_word_after_a_colour_code_stays_whole() {
    // The word's first letter could be the code's last one: the JSON stays as it is there, and the place is read again.
    for (code, shown) in [("\u{1b}[", "\\u001b["), ("\u{1b}[32m", "\\u001b[32m"), ("\u{1b}[1m\u{1b}[", "\\u001b[")] {
        let text = format!("{code}BLOCKME all of it");
        let input = event(&asked(&call(json!({"a": text})), LIMIT)[0]).input.clone();
        assert!(input.contains(&format!("{shown}BLOCKME all of it")), "{input}");
        if code.ends_with('m') {
            assert!(free(&input, "BLOCKME"), "{input}");
        }
    }
}

// ---- ordinary texts with escapes, and masks -------------------------------------------------------------------------

/// Ordinary texts of about 80,000 characters with a backslash on every line.
fn ordinary() -> Vec<(&'static str, String)> {
    let code =
        json!({"path": "a.js", "content": "function total(items) {\n    return items.length;\n}\n".repeat(1_400)});
    let page = json!({"page": "<li>Item</li> ".repeat(2_300)});
    vec![
        ("code in JSON", code.to_string()),
        ("HTML in JSON", page.to_string().replace('<', "\\u003c").replace('>', "\\u003e")),
        (
            "LaTeX",
            "\\noindent The result holds for $\\theta > 0$, see \\ref{sec:1}, where $\\rho$ is small.\n".repeat(900),
        ),
        ("Windows paths", "copied C:\\data\\reports\\total.csv to D:\\backup\\new\\total.csv\n".repeat(1_200)),
    ]
}

#[test]
fn ordinary_texts_with_escapes_pass_the_limit_as_they_were_sent() {
    for (what, text) in ordinary() {
        for (place, body) in [
            ("a user turn", json!({"messages": [{"role": "user", "content": text}]})),
            ("a tool message", json!({"messages": [{"role": "tool", "content": text}]})),
        ] {
            let e = prompt(OpenAiChat, &body, LIMIT);
            assert!(!e.truncated && e.text.starts_with(&text), "{what}, {place}: as it was sent");
            assert!(e.text.len() > text.len(), "{what}, {place}: and read");
            assert!(e.slot.maskable(), "{what}, {place}");
        }
        assert!(
            !scan_text(&from_value(OpenAiChat, &choice(chat_call(&text))).unwrap(), LIMIT).truncated,
            "{what}, a call"
        );
        assert!(matches!(asked(&call(json!({"a": text})), LIMIT + 20_000)[0].scan, Scan::Tool(_)), "{what}, over MCP");
    }
}

#[test]
fn an_escape_adds_little_to_a_long_text() {
    let words = "a line of a long text. ".repeat(2_000);
    let text = format!("{words}M\\u00fcller{words}");
    let scan = request(OpenAiChat, json!({"messages": [{"role": "user", "content": text}]}));
    assert!(scan.starts_with(&text) && scan[text.len()..].contains("Müller"), "only the place around it again");
    assert!(scan.len() - text.len() < 1_000, "it grew by {}", scan.len() - text.len());
    let plain = "Tabs\tand\nlines, \"quotes\" and a \\ are no escapes.";
    assert_eq!(request(OpenAiChat, json!({"messages": [{"role": "user", "content": plain}]})), plain);
}

/// `text` with the card masked where it stands free.
fn mask(text: &str) -> String {
    let mut out = text.to_string();
    places(text, CARD).into_iter().for_each(|at| out.replace_range(at..at + CARD.len(), MASKED));
    out
}

/// The content of each message once the masked copy of the scan is written back; `None` when it cannot be.
fn written_back(contents: &[&str], change: impl Fn(String) -> String) -> Option<Vec<String>> {
    let list: Vec<Value> =
        contents.iter().map(|c| json!({"role": "tool", "tool_call_id": "c", "content": c})).collect();
    let body = json!({ "messages": list });
    let e = prompt(OpenAiChat, &body, LIMIT);
    let out = write_back(body.to_string().as_bytes(), &e.slot, &change(e.text))?;
    let out: Value = serde_json::from_slice(&out).unwrap();
    Some(out["messages"].as_array().unwrap().iter().map(|m| m["content"].as_str().unwrap().to_string()).collect())
}

#[test]
fn a_mask_is_written_back_into_a_text_with_escapes() {
    let umlaut = format!(r#"{{"name":"M\u00fcller","card":"{CARD}"}}"#);
    let lines = json!({"note": "one\ntwo", "card": CARD}).to_string();
    let tex = format!("\\noindent see \\ref{{x}}, card {CARD}, C:\\new\\table");
    for text in [umlaut.as_str(), lines.as_str(), tex.as_str()] {
        let want = text.replace(CARD, MASKED);
        assert_eq!(written_back(&[text], |t| mask(&t)), Some(vec![want.clone()]), "{text}");
        let three = written_back(&[text, "nothing here", text], |t| mask(&t));
        assert_eq!(three, Some(vec![want.clone(), "nothing here".into(), want]), "{text}, in two of three fields");
        assert_eq!(written_back(&[text, "x"], |t| t), Some(vec![text.to_string(), "x".into()]), "nothing masked");
        // The place read again may be left as it was: the text it was made from is masked.
        let first = |t: String| t.replacen(CARD, MASKED, 1);
        assert_eq!(written_back(&[text], first), Some(vec![text.replace(CARD, MASKED)]), "{text}");
    }
    let two = format!(r#"{{"old":"{CARD}","new":"{CARD}","name":"M\u00fcller"}}"#);
    let three_of_four = written_back(&[&two], |t| t.replacen(CARD, MASKED, 3));
    assert_eq!(
        three_of_four,
        Some(vec![two.replace(CARD, MASKED)]),
        "one of two left as it was in the place read again"
    );
    let edge = format!("card {CARD} {}\\nb", "a".repeat(250));
    assert_eq!(
        written_back(&[&edge], |t| mask(&t)),
        Some(vec![edge.replace(CARD, MASKED)]),
        "the place starts inside it"
    );
    let body = json!({"content": [{"type": "text", "text": umlaut}]});
    let e = scan_text(&from_value(AnthropicMessages, &body).unwrap(), LIMIT);
    assert_eq!(e.slot, Slot::Single("/content/0/text".into()));
    let out = write_back(body.to_string().as_bytes(), &e.slot, &mask(&e.text)).unwrap();
    let out: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(out["content"][0]["text"], umlaut.replace(CARD, MASKED), "a reply");
}

#[test]
fn a_mask_is_written_back_whatever_stands_beside_it() {
    // What reading adds follows the text as it was sent: a masked number ends in a letter, and the number did not.
    for text in [
        format!("\u{1b}[1mOrder 18\u{1b}[0m was paid with card {CARD}\u{1b}[0m. The parcel left."),
        format!("paid with {CARD}\u{1b}[0m\u{1b}[K, thanks"),
        format!("paid with {CARD}\u{1b}[0mthanks"),
        format!("paid with {CARD}\u{1b}[0m"),
        format!("{CARD}\u{1b}[0m 5 and more"),
    ] {
        for text in [text.clone(), text.replace('\u{1b}', "\\u001b"), text.replace('\u{1b}', "\\\\u001b")] {
            let want = Some(vec![text.replace(CARD, MASKED)]);
            assert_eq!(written_back(&[&text], |t| mask(&t)), want, "{text:?}");
            let among = written_back(&["x", &text, "y"], |t| mask(&t)).map(|contents| vec![contents[1].clone()]);
            assert_eq!(among, want, "{text:?}, among others");
        }
    }
    // A mask that covers an escape: the character it stands for is covered too. So is the space that parts two words.
    let name = |t: String| t.replace("M\\u00fcller", "XXXXXXXXXXX").replace("Müller", "XXXXXX");
    assert_eq!(written_back(&["from M\\u00fcller\\nand 5"], name), Some(vec!["from XXXXXXXXXXX\\nand 5".into()]));
    let name = |t: String| t.replace("Max\u{1b}[1mMuster", "XXX\u{1b}[1mXXXXXX").replace("Max Muster", "XXXXXXXXXX");
    assert_eq!(written_back(&["Max\u{1b}[1mMuster"], name), Some(vec!["XXX\u{1b}[1mXXXXXX".into()]));
}

#[test]
fn a_mask_that_only_the_place_read_again_holds_is_not_written_back() {
    let broken = json!({"note": format!("one\n{CARD}")}).to_string();
    let spelled = format!(r#"{{"name":"M\u00fcller","card":"{}"}}"#, escaped(CARD));
    let both = json!({"note": format!("one\n{CARD}"), "card": CARD}).to_string();
    let coloured = format!("card {CARD}, new \u{1b}[31m4111\u{1b}[0m{}", &CARD[4..]);
    for text in [broken.as_str(), spelled.as_str(), both.as_str(), coloured.as_str()] {
        assert_eq!(written_back(&[text], |t| mask(&t)), None, "{text}");
        assert_eq!(written_back(&["nothing here", text], |t| mask(&t)), None, "{text}, beside another");
    }
}

#[test]
fn a_masked_copy_that_does_not_line_up_is_not_written_back() {
    let text = format!("card {CARD}, M\\u00fcller");
    let line = "\\u00fcller\ncard";
    assert!(request(OpenAiChat, json!({"messages": [{"role": "user", "content": text}]})).contains(line));
    for (what, from, to) in [
        ("another length", CARD, "[MASKED]"),
        ("the line between them", line, "\\u00fcller card"),
        ("a letter only the place read again has", "Müller", "MXller"),
        ("more at its end", "Müller", "Müller!"),
    ] {
        assert_eq!(written_back(&[&text], |t| t.replace(from, to)), None, "{what}");
        assert_eq!(written_back(&["x", &text, "y"], |t| t.replace(from, to)), None, "{what}, among others");
    }
    assert_eq!(
        written_back(&["card 1"], |_| "card [MASKED]".into()),
        Some(vec!["card [MASKED]".into()]),
        "no escapes: any"
    );
}

// ---- the limit -----------------------------------------------------------------------------------------------------

#[test]
fn the_limit_counts_a_text_as_it_was_sent() {
    let text = r"abcde\u0041";
    let body = json!({"messages": [{"role": "user", "content": text}]});
    let fits = prompt(OpenAiChat, &body, 11);
    assert_eq!((fits.text.as_str(), fits.truncated), ("abcde\\u0041\nabcdeA", false));
    assert!(prompt(OpenAiChat, &body, 10).truncated);

    // A space that is put in does not count either.
    let sent = json!({"a": "x\n4111"}).to_string();
    let parts = from_value(OpenAiChat, &choice(chat_call(&sent))).unwrap();
    let chars = "tool f: ".len() + sent.len();
    let fits = scan_text(&parts, chars);
    assert_eq!((fits.text.as_str(), fits.truncated), (r#"tool f: {"a":"x\n 4111"}"#, false));
    assert!(scan_text(&parts, chars - 1).truncated);

    let message = call(json!({"a": "x\n4111"}));
    assert_eq!(event(&asked(&message, sent.len())[0]).input, r#"{"a":"x\n 4111"}"#, "a tool event at the limit");
    let over = asked(&message, sent.len() - 1);
    assert_eq!(mcp_text(&over[0]).text, "x\n4111", "over it, its text");

    let read = answered("resources/read", json!({"contents": [{"text": text}]}), 11);
    assert_eq!((mcp_text(&read[0]).text.as_str(), mcp_text(&read[0]).truncated), ("abcde\\u0041\nabcdeA", false));
    assert!(mcp_text(&answered("resources/read", json!({"contents": [{"text": text}]}), 10)[0]).truncated);
}

#[test]
fn a_text_that_is_cut_is_read_too() {
    let newest = prompt(OpenAiChat, &json!({"messages": [{"role": "user", "content": r"4111\u0042 5\u0041"}]}), 9);
    assert_eq!((newest.text.as_str(), newest.truncated, newest.slot), ("2 5\\u0041\n2 5A", true, Slot::Multi));
    let first = scan_text(&from_value(OpenAiChat, &choice(json!({"content": r"ab\u0041 cd\u0042"}))).unwrap(), 10);
    assert_eq!((first.text.as_str(), first.truncated, first.slot), ("ab\\u0041 c\nabA c", true, Slot::Multi));
    let note = json!({"note": format!("The card\n{CARD}")}).to_string();
    let long = format!("{}{note}", "filler ".repeat(20_000));
    let e = prompt(OpenAiChat, &json!({"messages": [{"role": "tool", "content": long}]}), LIMIT);
    assert!(e.truncated && free(&e.text, CARD), "the newest part of a long text");
    let long = format!("{note}{}", " filler".repeat(20_000));
    let read = answered("resources/read", json!({"contents": [{"text": long}]}), LIMIT);
    assert!(mcp_text(&read[0]).truncated && free(&mcp_text(&read[0]).text, CARD), "the first part of an MCP text");
}

#[test]
fn what_reading_adds_counts_toward_the_size_of_a_scan() {
    // Prisma AIRS takes 2 MB of text in one scan. The text fits; with what reading its escapes adds, it does not.
    const MOST: usize = 2 * 1024 * 1024;
    let text = r"\u005cu005cu0041 and so on ".repeat(30_000);
    let body = json!({"messages": [{"role": "user", "content": text}]});
    let e = prompt(OpenAiChat, &body, 1_000_000);
    assert!(text.len() < 1_000_000 && e.truncated && e.text.len() <= MOST, "{} bytes", e.text.len());
    assert!(e.text.ends_with("A and so on "), "a prompt keeps its newest part");
    let e = scan_text(&from_value(OpenAiChat, &choice(json!({"content": text}))).unwrap(), 1_000_000);
    assert!(e.truncated && e.text.len() <= MOST && e.text.starts_with(&text), "a reply keeps its first part");
    assert_eq!(e.slot, Slot::Multi);
    let scans = asked(&call(json!({"a": text.replace('\\', "\\\\")})), 1_000_000);
    assert!(mcp_text(&scans[0]).truncated && mcp_text(&scans[0]).text.len() <= MOST, "a tool event goes as text");
}

// ---- time -----------------------------------------------------------------------------------------------------------

/// Texts of about `size` bytes in which an escape, or what looks like the start of one, stands again and again.
fn dense(size: usize) -> Vec<(&'static str, String)> {
    let fill = |unit: &str| unit.repeat(size / unit.len());
    vec![
        ("backslashes", fill("\\")),
        ("escapes", fill("\\u0041")),
        ("control characters", fill("\\u0007a")),
        ("backslashes before each u", fill("\\\\\\\\\\\\\\\\u")),
        ("a run after half a pair", fill(&format!("\\ud83d{}", "\\".repeat(1_000)))),
        ("a run after a break", fill(&format!("\\n{}", "\\".repeat(1_000)))),
        ("a break on every line", fill("4111 and more\\n5")),
        ("a break every 600 characters", fill(&format!("{}\\n5", "é".repeat(598)))),
        ("ESC", fill("\u{1b}")),
        ("ESC [", fill("\u{1b}[")),
        ("a long code", format!("\u{1b}[{}", fill("0"))),
        ("long codes", fill(&format!("\u{1b}[{}", "1;".repeat(500)))),
        ("colour codes", fill("\u{1b}[32m4")),
        ("escaped colour codes", fill("\\u001b[32m4")),
        ("codes behind numbers", fill("4111\u{1b}[0m ")),
        ("escaped codes behind numbers", fill("4111\\u001b[0m ")),
        ("escapes in escapes", fill("\\u005cu005cu005cu0034")),
        ("a break before an escape in an escape", fill("\\n\\u005cu0034")),
        ("JSON", format!("{{\"a\":\"{}\"}}", fill("4111 and more\\n5\\/\\u00e9"))),
        ("deep JSON", format!("{}\"\\n5\"{}", "[".repeat(size / 2), "]".repeat(size / 2))),
        ("plain", fill("a plain line, nothing to read\n")),
    ]
}

#[test]
fn reading_takes_time_that_grows_with_the_text_and_not_with_its_square() {
    let timed = |what: &str, read: &dyn Fn()| {
        let started = Instant::now();
        read();
        // Going over a run again at each of its characters would take minutes.
        assert!(started.elapsed() < Duration::from_secs(5), "{what} took {:?}", started.elapsed());
    };
    let masked = |body: &Value| {
        let e = prompt(OpenAiChat, body, usize::MAX);
        for copy in [e.text.clone(), e.text.replace('1', "X")] {
            assert!(write_back(body.to_string().as_bytes(), &e.slot, &copy).is_some());
        }
    };
    for (what, text) in dense(1 << 16) {
        timed(what, &|| masked(&json!({"messages": [{"role": "user", "content": text}]})));
        timed(what, &|| drop(reply(OpenAiChat, choice(chat_call(&text)))));
        timed(what, &|| drop(asked(&call(json!({"a": text})), usize::MAX)));
    }
    let lines: Vec<String> = (0..10_000).map(|i| format!("line {i}\\n5")).collect();
    let turns: Vec<Value> = lines.iter().map(|line| json!({"role": "user", "content": line})).collect();
    timed("many turns", &|| masked(&json!({ "messages": turns })));
    timed("many texts", &|| drop(answered("prompts/get", json!({ "messages": lines }), usize::MAX)));
    let part = |line: &String| json!([{"type": "reasoning.text", "text": line, "index": 0}]);
    let delta = |line: &String| json!({"reasoning": line, "reasoning_details": part(line)});
    let frames: Vec<Value> = lines.iter().map(|l| json!({"choices": [{"index": 0, "delta": delta(l)}]})).collect();
    timed("many deltas", &|| drop(stream(OpenAiChat, &frames)));
}

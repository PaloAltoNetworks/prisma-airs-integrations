//! Server-sent events: parsing a buffered `text/event-stream` body, and rebuilding each format's streamed reply into
//! the JSON shape of its non-streamed reply, so one extractor reads both kinds.

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Map, Value};

use crate::extract::response::{arguments, thought, CHAT_TOOLS};
use crate::extract::{ExtractError, REASONING};
use crate::format::Format;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Parses a whole stream. Comment lines and `id:`/`retry:` fields are ignored, the `data:` lines of one event are
/// joined with `\n`, CRLF, CR and LF all end a line, and an event still open at the end of the body counts.
pub fn events(body: &[u8]) -> Vec<SseEvent> {
    let text = String::from_utf8_lossy(body);
    let mut out = Vec::new();
    let mut event: Option<String> = None;
    let mut data: Vec<String> = Vec::new();
    for line in lines(&text) {
        if line.is_empty() {
            dispatch(&mut out, &mut event, &mut data);
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.find(':') {
            Some(i) => {
                let value = &line[i + 1..];
                (&line[..i], value.strip_prefix(' ').unwrap_or(value))
            }
            None => (line, ""),
        };
        match field {
            "event" => event = Some(value.to_string()),
            "data" => data.push(value.to_string()),
            _ => {}
        }
    }
    dispatch(&mut out, &mut event, &mut data);
    out
}

fn dispatch(out: &mut Vec<SseEvent>, event: &mut Option<String>, data: &mut Vec<String>) {
    let name = event.take();
    if !data.is_empty() {
        out.push(SseEvent { event: name, data: data.join("\n") });
        data.clear();
    }
}

fn lines(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let (mut start, mut i) = (0, 0);
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                out.push(&text[start..i]);
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
                start = i + 1;
            }
            b'\n' => {
                out.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < bytes.len() {
        out.push(&text[start..]);
    }
    out
}

/// Rebuilds a streamed reply as the format's non-streamed JSON. Every event's data must be JSON (or `[DONE]`): a
/// stream the policy cannot read is reported as unreadable, never treated as empty.
pub fn to_final_json(format: Format, events: &[SseEvent]) -> Result<Value, ExtractError> {
    let mut frames = Vec::with_capacity(events.len());
    for e in events {
        let data = e.data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let value: Value =
            serde_json::from_str(data).map_err(|_| ExtractError::Unreadable("a stream event is not JSON".into()))?;
        let kind = value.get("type").and_then(Value::as_str).map(str::to_string).or_else(|| e.event.clone());
        frames.push((kind.unwrap_or_default(), value));
    }
    Ok(match format {
        Format::OpenAiChat => openai_chat(&frames),
        Format::OpenAiResponses => openai_responses(&frames),
        Format::AnthropicMessages => anthropic(&frames),
        Format::Gemini => gemini(&frames),
    })
}

type Frames = [(String, Value)];

fn index(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// Appends `delta` to the string at `obj[key]`, creating it.
fn append(obj: &mut Value, key: &str, delta: &str) {
    if !obj.is_object() {
        *obj = Value::Object(Map::new());
    }
    let current = obj.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    obj[key] = Value::String(current + delta);
}

// ---- OpenAI Chat Completions --------------------------------------------------------------------------------------

#[derive(Default)]
struct ChatChoice {
    content: Whole,
    refusal: Option<String>,
    transcript: Option<String>,
    /// The [`REASONING`] members.
    reasoning: [Whole; REASONING.len()],
    /// The tool calls, by index and by what they run (see [`CHAT_TOOLS`]).
    tools: BTreeMap<(u64, &'static str), Call>,
    function_call: Option<Call>,
}

/// A member that is a text, or a list of parts when a piece was one, as its pieces add up.
#[derive(Default)]
struct Whole {
    value: Value,
    /// Where the newest part of each `index` stands in the list.
    places: BTreeMap<u64, usize>,
}

/// A streamed tool call, as its pieces add up.
#[derive(Default)]
struct Call {
    id: String,
    name: String,
    given: String,
}

impl Call {
    /// Adds a piece of the call: what it is `given`, and its name, which some servers repeat in every piece.
    fn add(&mut self, piece: &Value, given: &str) {
        let name = piece.get("name").and_then(Value::as_str).unwrap_or("");
        if self.name != name {
            self.name.push_str(name);
        }
        self.given.push_str(&arguments(piece.get(given)));
    }
}

fn push_opt(slot: &mut Option<String>, delta: &str) {
    slot.get_or_insert_with(String::new).push_str(delta);
}

impl Whole {
    /// Adds a piece to what came before it: a text goes on, and so does the last part of a list, or the last one with
    /// the same `index`, when the piece is more of its text; any other piece stands beside what came before.
    fn add(&mut self, piece: &Value) {
        if piece.is_null() || goes_on(&mut self.value, piece) {
            return;
        }
        let pieces = match piece {
            Value::Array(pieces) => pieces.as_slice(),
            one if self.value.is_null() => {
                self.value = one.clone();
                return;
            }
            one => std::slice::from_ref(one),
        };
        // The parts of the first list that comes are told apart by their server.
        let first = !self.value.is_array();
        let mut parts = match self.value.take() {
            Value::Null => Vec::new(),
            Value::Array(parts) => parts,
            one => vec![one],
        };
        for piece in pieces {
            let at = piece.get("index").and_then(Value::as_u64);
            let place = at.and_then(|at| self.places.get(&at).copied()).or(parts.len().checked_sub(1));
            if !first && place.is_some_and(|place| goes_on(&mut parts[place], piece)) {
                continue;
            }
            self.places.extend(at.map(|at| (at, parts.len())));
            parts.push(piece.clone());
        }
        self.value = Value::Array(parts);
    }
}

/// Joins `piece` to `last` when it is more of it: a text after a text, or a part that differs from the last one only in
/// its text (which can be a list of texts).
fn goes_on(last: &mut Value, piece: &Value) -> bool {
    let is_text = |key: &str| matches!(key, "text" | "summary" | "thinking" | "refusal" | "data");
    match (last, piece) {
        (Value::String(last), Value::String(piece)) => last.push_str(piece),
        (Value::Object(last), Value::Object(piece)) => {
            let more = |key: &String, new: &Value| match (last.get(key), new) {
                (Some(Value::String(_)), Value::String(_)) | (Some(Value::Array(_)), Value::Array(_)) => is_text(key),
                _ => false,
            };
            let same = |(key, new): (&String, &Value)| more(key, new) || last.get(key) == Some(new);
            if !piece.iter().all(same) || !piece.iter().any(|(key, new)| more(key, new)) {
                return false;
            }
            for (key, new) in piece.iter().filter(|(key, _)| is_text(key)) {
                if let Some(text) = last.get_mut(key) {
                    let mut whole = Whole { value: text.take(), ..Whole::default() };
                    whole.add(new);
                    *text = whole.value;
                }
            }
        }
        _ => return false,
    }
    true
}

fn openai_chat(frames: &Frames) -> Value {
    let mut choices: BTreeMap<u64, ChatChoice> = BTreeMap::new();
    for (_, frame) in frames {
        // Azure's first event carries prompt-filter results and an empty `choices`; usage-only events do too.
        for choice in frame.get("choices").and_then(Value::as_array).into_iter().flatten() {
            let acc = choices.entry(index(choice, "index")).or_default();
            let Some(delta) = choice.get("delta") else { continue };
            if let Some(piece) = delta.get("content") {
                acc.content.add(piece);
            }
            if let Some(s) = delta.get("refusal").and_then(Value::as_str) {
                push_opt(&mut acc.refusal, s);
            }
            if let Some(s) = delta.pointer("/audio/transcript").and_then(Value::as_str) {
                push_opt(&mut acc.transcript, s);
            }
            for (key, whole) in REASONING.iter().zip(&mut acc.reasoning) {
                if let Some(piece) = delta.get(*key) {
                    whole.add(piece);
                }
            }
            for call in delta.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                for (kind, given) in CHAT_TOOLS.into_iter().filter(|(kind, _)| !call[*kind].is_null()) {
                    let acc = acc.tools.entry((index(call, "index"), kind)).or_default();
                    if let Some(v) = call.get("id").and_then(Value::as_str).filter(|v| !v.is_empty()) {
                        acc.id = v.to_string();
                    }
                    acc.add(&call[kind], given);
                }
            }
            if let Some(piece) = delta.get("function_call").filter(|piece| !piece.is_null()) {
                acc.function_call.get_or_insert_with(Call::default).add(piece, "arguments");
            }
        }
    }
    let list: Vec<Value> = choices
        .into_iter()
        .map(|(i, c)| {
            let mut message = json!({"role": "assistant", "content": c.content.value});
            if let Some(refusal) = c.refusal {
                message["refusal"] = Value::String(refusal);
            }
            for (key, whole) in REASONING.iter().zip(c.reasoning).filter(|(_, whole)| !whole.value.is_null()) {
                message[*key] = whole.value;
            }
            if let Some(transcript) = c.transcript {
                message["audio"] = json!({ "transcript": transcript });
            }
            if !c.tools.is_empty() {
                let call = |((_, kind), call): ((u64, &str), Call)| {
                    let given = if kind == "custom" { "input" } else { "arguments" };
                    json!({"id": call.id, "type": kind, kind: {"name": call.name, given: call.given}})
                };
                message["tool_calls"] = c.tools.into_iter().map(call).collect();
            }
            if let Some(Call { name, given, .. }) = c.function_call {
                message["function_call"] = json!({"name": name, "arguments": given});
            }
            json!({"index": i, "message": message})
        })
        .collect();
    json!({ "choices": list })
}

// ---- OpenAI Responses -----------------------------------------------------------------------------------------------

/// An event that brings a text of a Responses item in pieces: its type, the type of the item, and the member that holds
/// the text. Where that is a list, also the type of its part, the member of the part that holds the text, and the
/// member of the event that counts the parts.
type Delta = (&'static str, &'static str, &'static str, Option<(&'static str, &'static str, &'static str)>);
const DELTAS: [Delta; 7] = [
    ("response.output_text.delta", "message", "content", Some(("output_text", "text", "content_index"))),
    ("response.refusal.delta", "message", "content", Some(("refusal", "refusal", "content_index"))),
    ("response.reasoning_text.delta", "reasoning", "content", Some(("reasoning_text", "text", "content_index"))),
    ("response.reasoning_summary_text.delta", "reasoning", "summary", Some(("summary_text", "text", "summary_index"))),
    ("response.function_call_arguments.delta", "function_call", "arguments", None),
    ("response.custom_tool_call_input.delta", "custom_tool_call", "input", None),
    ("response.mcp_call_arguments.delta", "mcp_call", "arguments", None),
];

/// An item of a Responses reply, as its events add up.
#[derive(Default)]
struct Item<'a> {
    /// The item as the server announced it, or gave it once it was done.
    given: Option<&'a Value>,
    done: bool,
    /// The texts that its pieces make, by the part they belong to and by their place in [`DELTAS`].
    told: BTreeMap<(u64, usize), String>,
}

impl Item<'_> {
    /// The item as it was announced, with the texts that its pieces make. One of another kind has an item of its own.
    fn put_together(&self) -> Vec<Value> {
        let mut items: Vec<Value> = self.given.cloned().into_iter().collect();
        for ((_, n), text) in &self.told {
            let (_, kind, member, part) = DELTAS[*n];
            let place = items.iter().position(|item| item["type"] == kind).unwrap_or(items.len());
            if place == items.len() {
                items.push(json!({ "type": kind }));
            }
            let item = &mut items[place];
            let Some((part, key, _)) = part else {
                append(item, member, text);
                continue;
            };
            if !item[member].is_array() {
                item[member] = json!([]);
            }
            if let Some(parts) = item[member].as_array_mut() {
                parts.push(json!({"type": part, key: text}));
            }
        }
        items
    }
}

/// The last event's reply, or the items that the events before it make. A text that came in pieces and that no item the
/// server gave whole repeats follows as a text of its own: the client has read it.
fn openai_responses(frames: &Frames) -> Value {
    let mut items: BTreeMap<u64, Item> = BTreeMap::new();
    let mut last: Option<&Value> = None;
    for (kind, frame) in frames {
        let at = index(frame, "output_index");
        match kind.as_str() {
            "response.completed" | "response.incomplete" | "response.failed" => {
                let reply = frame.get("response");
                last = reply.filter(|r| r.get("output").is_some_and(|list| *list != json!([]))).or(last);
            }
            "response.output_item.added" | "response.output_item.done" => {
                let done = kind.ends_with("done");
                if let Some(given) = frame.get("item").filter(|item| item.is_object()) {
                    let item = items.entry(at).or_default();
                    if done || item.given.is_none() {
                        (item.given, item.done) = (Some(given), done);
                    }
                }
            }
            kind => {
                if let Some(n) = DELTAS.iter().position(|(event, ..)| *event == kind) {
                    let part = DELTAS[n].3.map_or(0, |(.., count)| index(frame, count));
                    let text = items.entry(at).or_default().told.entry((part, n)).or_default();
                    text.push_str(frame.get("delta").and_then(Value::as_str).unwrap_or(""));
                }
            }
        }
    }
    let whole: Vec<&Value> = match last {
        Some(reply) => vec![&reply["output"]],
        None => items.values().filter(|item| item.done).filter_map(|item| item.given).collect(),
    };
    let mut repeated = HashSet::new();
    whole.into_iter().for_each(|value| texts(value, &mut repeated));
    let mut output = Vec::new();
    for item in items.values() {
        if last.is_none() && !item.done {
            output.extend(item.put_together());
            continue;
        }
        output.extend(item.given.filter(|_| last.is_none()).cloned());
        let told = item.told.values().filter(|text| !repeated.contains(text.trim()));
        output.extend(told.map(|text| json!({"content": [{ "text": text }]})));
    }
    let Some(reply) = last else { return json!({ "output": output }) };
    let mut reply = reply.clone();
    if let Some(items) = reply["output"].as_array_mut() {
        items.extend(output);
    }
    reply
}

/// Every text in `value`, without the white space around it.
fn texts<'a>(value: &'a Value, all: &mut HashSet<&'a str>) {
    match value {
        Value::String(text) => {
            all.insert(text.trim());
        }
        Value::Array(items) => items.iter().for_each(|item| texts(item, all)),
        Value::Object(members) => members.values().for_each(|member| texts(member, all)),
        _ => {}
    }
}

// ---- Anthropic Messages ---------------------------------------------------------------------------------------------

fn anthropic(frames: &Frames) -> Value {
    let mut message = json!({ "content": [] });
    // By index. One that is no object is read as the value it is, and stands before the block that its deltas make.
    let mut blocks: BTreeMap<(u64, bool), Value> = BTreeMap::new();
    let mut partial_json: BTreeMap<u64, String> = BTreeMap::new();
    for (kind, frame) in frames {
        match kind.as_str() {
            "message_start" => {
                if let Some(m) = frame.get("message") {
                    message = m.clone();
                    for (i, block) in m.get("content").and_then(Value::as_array).into_iter().flatten().enumerate() {
                        blocks.insert((i as u64, block.is_object()), block.clone());
                    }
                }
            }
            "content_block_start" => {
                if let Some(block) = frame.get("content_block") {
                    blocks.insert((index(frame, "index"), block.is_object()), block.clone());
                }
            }
            "content_block_delta" => {
                let at = (index(frame, "index"), true);
                let Some(delta) = frame.get("delta") else { continue };
                match delta.get("type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        let text = delta.get("text").and_then(Value::as_str).unwrap_or("");
                        append(blocks.entry(at).or_insert_with(|| json!({"type": "text"})), "text", text);
                    }
                    Some("thinking_delta") => {
                        let text = delta.get("thinking").and_then(Value::as_str).unwrap_or("");
                        append(blocks.entry(at).or_insert_with(|| json!({"type": "thinking"})), "thinking", text);
                    }
                    Some("input_json_delta") => {
                        let piece = delta.get("partial_json").and_then(Value::as_str).unwrap_or("");
                        blocks.entry(at).or_insert_with(|| json!({"type": "tool_use"}));
                        partial_json.entry(at.0).or_default().push_str(piece);
                    }
                    _ => {}
                }
            }
            // The stream ended in an error: keep what had already arrived, it reached the client side of the gateway.
            "error" => break,
            _ => {}
        }
    }
    for (at, text) in partial_json {
        if text.trim().is_empty() {
            continue;
        }
        let block = blocks.entry((at, true)).or_insert_with(|| json!({"type": "tool_use"}));
        block["input"] = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));
    }
    if !message.is_object() {
        message = json!({});
    }
    message["content"] = Value::Array(blocks.into_values().collect());
    message
}

// ---- Gemini ---------------------------------------------------------------------------------------------------------

fn gemini(frames: &Frames) -> Value {
    let mut candidates: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    // Grounding, citation and URL-context metadata, per candidate: the newest frame's value of each field wins.
    let mut metadata: BTreeMap<u64, Map<String, Value>> = BTreeMap::new();
    let mut feedback: Option<Value> = None;
    for (_, frame) in frames {
        if frame.get("error").is_some() {
            break;
        }
        if let Some(pf) = frame.get("promptFeedback") {
            feedback = Some(pf.clone());
        }
        for candidate in frame.get("candidates").and_then(Value::as_array).into_iter().flatten() {
            let at = index(candidate, "index");
            let parts = candidates.entry(at).or_default();
            let new = candidate.get("content").and_then(|c| c.get("parts")).and_then(Value::as_array);
            for part in new.into_iter().flatten() {
                // A thought comes in pieces too, as a text does. The reader joins those of a text.
                let last = parts.last_mut().filter(|last| thought(last).is_some());
                match (last.and_then(|last| last.get_mut("text")), thought(part)) {
                    (Some(Value::String(text)), Some(piece)) => text.push_str(piece),
                    _ => parts.push(part.clone()),
                }
            }
            for (camel, snake) in crate::extract::response::GEMINI_METADATA {
                for key in [camel, snake] {
                    if let Some(meta) = candidate.get(key).filter(|v| !v.is_null()) {
                        metadata.entry(at).or_default().insert(key.to_string(), meta.clone());
                    }
                }
            }
        }
    }
    let list: Vec<Value> = candidates
        .into_iter()
        .map(|(i, parts)| {
            let mut candidate = json!({"index": i, "content": {"role": "model", "parts": parts}});
            for (key, meta) in metadata.remove(&i).unwrap_or_default() {
                candidate[key] = meta;
            }
            candidate
        })
        .collect();
    let mut out = json!({ "candidates": list });
    if let Some(pf) = feedback {
        out["promptFeedback"] = pf;
    }
    out
}

//! The response leg: which text of a reply is scanned.
//!
//! The reply's text (one entry per choice, candidate or text block, up to a part of another kind), every tool call the
//! model makes (its name and arguments), and its visible thinking (in a chat reply, under every name servers give it)
//! are all scanned, and so are an audio reply's transcript and the parts of a content list that are not text. A reply
//! that holds only a tool call is not empty: it is the case that matters most. A streamed reply is first rebuilt into
//! this same JSON shape (`crate::sse`), so streamed and non-streamed replies go through this one extractor.

use serde_json::{Map, Value};

use super::{
    assemble, noted, reasoning, says_something, without_binary, without_payload, ExtractError, Extracted, Piece, Slot,
};
use crate::format::Format;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub name: String,
    /// The arguments as the model wrote them: a JSON string as it is, a JSON object serialized.
    pub arguments: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseParts {
    /// Non-blank texts: one per choice (OpenAI), text block (Anthropic) or candidate (Gemini). A part of another kind
    /// ends a text, and what follows it is one of its own.
    pub texts: Vec<String>,
    pub tool_calls: Vec<ToolCall>,
    /// What is never masked: the model's visible thinking, and what an audio reply says aloud.
    pub thinking: Vec<String>,
    /// The JSON pointer of the text when exactly one string field holds all of the scanned text, so masked text can
    /// be written back. For a rebuilt stream it points into the rebuilt JSON, and is never used to write.
    pub pointer: Option<String>,
}

impl ResponseParts {
    pub fn is_empty(&self) -> bool {
        self.texts.iter().all(|t| t.trim().is_empty())
            && self.tool_calls.is_empty()
            && self.thinking.iter().all(|t| t.trim().is_empty())
    }
}

/// The text to scan: texts, then `tool <name>: <arguments>` lines, then thinking, joined with a blank line.
pub fn scan_text(parts: &ResponseParts, max_chars: usize) -> Extracted {
    let mut pieces: Vec<Piece> = Vec::new();
    // A pointer means that this text is all there is.
    pieces.extend(parts.texts.iter().map(|t| Piece::new(t.as_str(), parts.pointer.clone())));
    pieces.extend(parts.tool_calls.iter().map(|c| Piece::tool_call(&c.name, &c.arguments)));
    pieces.extend(parts.thinking.iter().map(|t| Piece::beside(t.as_str())));
    assemble(pieces, max_chars).unwrap_or(Extracted { text: String::new(), truncated: false, slot: Slot::Multi })
}

/// Reads a reply body (or a rebuilt stream) of `format`.
pub fn from_value(format: Format, body: &Value) -> Result<ResponseParts, ExtractError> {
    let obj = body.as_object().ok_or_else(|| unreadable("the reply is not a JSON object"))?;
    let mut c = Collect::default();
    match format {
        Format::OpenAiChat => openai_chat(obj, &mut c)?,
        Format::OpenAiResponses => openai_responses(obj, &mut c)?,
        Format::AnthropicMessages => anthropic(obj, &mut c)?,
        Format::Gemini => gemini(obj, &mut c)?,
    }
    Ok(c.finish())
}

fn unreadable(why: &str) -> ExtractError {
    ExtractError::Unreadable(why.to_string())
}

fn serialize(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// What a tool call is given: a JSON string as it is, anything else as its JSON.
pub(crate) fn arguments(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => serialize(other),
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// The text of a content part; a plain string is one too.
fn part_text(part: &Value) -> Option<&str> {
    part.as_str().or_else(|| str_of(part, "text"))
}

/// What a chat tool call can run, and the member that holds what it is given.
pub(crate) const CHAT_TOOLS: [(&str, &str); 2] = [("function", "arguments"), ("custom", "input")];

/// The name and the input of each call in a chat message's `tool_calls`.
pub(crate) fn chat_calls(tool_calls: Option<&Value>) -> Vec<(&str, String)> {
    let mut calls = Vec::new();
    for call in tool_calls.and_then(Value::as_array).into_iter().flatten() {
        let tools: Vec<_> = CHAT_TOOLS.into_iter().filter(|(kind, _)| !call[*kind].is_null()).collect();
        if tools.is_empty() {
            calls.push(("unknown", String::new()));
        }
        for (kind, given) in tools {
            calls.push((str_of(&call[kind], "name").unwrap_or("unknown"), arguments(call[kind].get(given))));
        }
    }
    calls
}

/// The text of a Gemini part that is the model's thought.
pub(crate) fn thought(part: &Value) -> Option<&str> {
    str_of(part, "text").filter(|_| part.get("thought").and_then(Value::as_bool).unwrap_or(false))
}

#[derive(Default)]
struct Collect {
    parts: ResponseParts,
    /// One entry per text field that contributed: its pointer, or `None` when the text was combined or serialized.
    fields: Vec<Option<String>>,
    /// Some of the thinking keeps masked text out of the reply.
    fixed: bool,
}

impl Collect {
    fn text(&mut self, text: &str, pointer: Option<String>) {
        if text.trim().is_empty() {
            return;
        }
        self.parts.texts.push(text.to_string());
        self.fields.push(pointer);
    }

    fn tool(&mut self, name: &str, args: String) {
        self.parts.tool_calls.push(ToolCall { name: name.to_string(), arguments: args });
    }

    fn thinking(&mut self, text: &str) {
        self.beside(text);
        self.fixed |= !text.trim().is_empty();
    }

    /// A text that is never rewritten and keeps no masked text out of the field beside it.
    fn beside(&mut self, text: &str) {
        if !text.trim().is_empty() {
            self.parts.thinking.push(text.to_string());
        }
    }

    fn finish(mut self) -> ResponseParts {
        let only_text = self.parts.tool_calls.is_empty() && !self.fixed;
        self.parts.pointer = match self.fields.as_slice() {
            [Some(pointer)] if only_text => Some(pointer.clone()),
            _ => None,
        };
        self.parts
    }
}

fn openai_chat(obj: &Map<String, Value>, c: &mut Collect) -> Result<(), ExtractError> {
    let choices = obj.get("choices").and_then(Value::as_array).ok_or_else(|| unreadable("the reply has no choices"))?;
    for (i, choice) in choices.iter().enumerate() {
        if let Some(message) = choice.get("message") {
            match message.get("content") {
                Some(Value::String(s)) => c.text(s, Some(format!("/choices/{i}/message/content"))),
                Some(Value::Array(parts)) => {
                    // A thinking part, an image and any other part that is not text: its JSON, the bytes left out. The
                    // texts around it are texts of their own.
                    let other = |part: &Value| part_text(part).is_none() && says_something(part);
                    for texts in parts.split(other) {
                        c.text(&texts.iter().filter_map(part_text).collect::<String>(), None);
                    }
                    for part in parts.iter().filter(|part| other(part)) {
                        c.text(&without_binary(&noted(part, false, &[])), None);
                    }
                }
                _ => {}
            }
            if let Some(refusal) = str_of(message, "refusal") {
                c.text(refusal, Some(format!("/choices/{i}/message/refusal")));
            }
            // The sound says it too, so no masked text is written back into a transcript.
            if let Some(transcript) = message.get("audio").and_then(|audio| str_of(audio, "transcript")) {
                c.beside(transcript);
            }
            for text in message.as_object().into_iter().flat_map(reasoning) {
                c.beside(&text);
            }
            for (name, given) in chat_calls(message.get("tool_calls")) {
                c.tool(name, given);
            }
            if let Some(call) = message.get("function_call") {
                c.tool(str_of(call, "name").unwrap_or("unknown"), arguments(call.get("arguments")));
            }
        } else if let Some(text) = str_of(choice, "text") {
            c.text(text, Some(format!("/choices/{i}/text")));
        }
    }
    Ok(())
}

fn openai_responses(obj: &Map<String, Value>, c: &mut Collect) -> Result<(), ExtractError> {
    let output = obj.get("output").and_then(Value::as_array).ok_or_else(|| unreadable("the reply has no output"))?;
    for (i, item) in output.iter().enumerate() {
        match str_of(item, "type").unwrap_or("message") {
            "message" => {
                for (j, part) in item.get("content").and_then(Value::as_array).into_iter().flatten().enumerate() {
                    if let Some(text) = str_of(part, "text") {
                        c.text(text, Some(format!("/output/{i}/content/{j}/text")));
                    } else if let Some(refusal) = str_of(part, "refusal") {
                        c.text(refusal, Some(format!("/output/{i}/content/{j}/refusal")));
                    } else {
                        c.text(&serialize(part), None);
                    }
                }
            }
            "function_call" => c.tool(str_of(item, "name").unwrap_or("unknown"), arguments(item.get("arguments"))),
            "custom_tool_call" => c.tool(str_of(item, "name").unwrap_or("unknown"), arguments(item.get("input"))),
            "reasoning" => {
                let texts = |list: &str| {
                    let parts = item.get(list).and_then(Value::as_array).into_iter().flatten();
                    parts.filter_map(|part| str_of(part, "text"))
                };
                texts("summary").for_each(|text| c.thinking(text));
                texts("content").for_each(|text| c.beside(text));
            }
            // Search results, MCP and other tool items carry content back to the caller: scanned, not dropped.
            _ => c.text(&serialize(item), None),
        }
    }
    Ok(())
}

fn anthropic(obj: &Map<String, Value>, c: &mut Collect) -> Result<(), ExtractError> {
    let content = obj.get("content").and_then(Value::as_array).ok_or_else(|| unreadable("the reply has no content"))?;
    for (j, block) in content.iter().enumerate() {
        match str_of(block, "type") {
            Some("text") => c.text(str_of(block, "text").unwrap_or(""), Some(format!("/content/{j}/text"))),
            Some("tool_use") | Some("server_tool_use") => {
                c.tool(str_of(block, "name").unwrap_or("unknown"), arguments(block.get("input")));
            }
            Some("thinking") => c.thinking(str_of(block, "thinking").unwrap_or("")),
            Some("redacted_thinking") => {}
            // Server tool results and other blocks carry content back to the caller: scanned, not dropped.
            _ => c.text(&serialize(block), None),
        }
    }
    Ok(())
}

fn gemini(obj: &Map<String, Value>, c: &mut Collect) -> Result<(), ExtractError> {
    let candidates = match obj.get("candidates") {
        Some(Value::Array(list)) => list,
        // A prompt Gemini blocked comes back with feedback and no candidates: nothing reached the caller.
        None if obj.contains_key("promptFeedback") => return Ok(()),
        _ => return Err(unreadable("the reply has no candidates")),
    };
    for (i, candidate) in candidates.iter().enumerate() {
        let parts = candidate.get("content").and_then(|content| content.get("parts")).and_then(Value::as_array);
        // A candidate's text parts form one text, up to a part of another kind that says something: a stream splits it
        // at arbitrary points ("Pari" + "s"). With each text go the fields it came from.
        let mut texts = vec![(String::new(), Vec::new())];
        for (j, part) in parts.into_iter().flatten().enumerate() {
            let field = |camel: &str, snake: &str| part.get(camel).or_else(|| part.get(snake)).filter(|v| !v.is_null());
            let mut ends = says_something(part);
            if let Some(text) = thought(part) {
                c.thinking(text);
                ends = !text.trim().is_empty();
            } else if let Some(text) = str_of(part, "text") {
                if let Some((joined, fields)) = texts.last_mut().filter(|_| !text.is_empty()) {
                    fields.push(format!("/candidates/{i}/content/parts/{j}/text"));
                    joined.push_str(text);
                }
                ends = false;
            } else if let Some(call) = field("functionCall", "function_call") {
                c.tool(str_of(call, "name").unwrap_or("unknown"), arguments(call.get("args")));
            } else if let Some(code) = field("executableCode", "executable_code") {
                c.text(&arguments(code.get("code")), None);
            } else if let Some(result) = field("codeExecutionResult", "code_execution_result") {
                c.text(&arguments(result.get("output")), None);
            } else {
                // Images, audio, files and part types this extractor does not know: scanned, not dropped, an
                // inline payload read as the bytes it declares.
                c.text(&without_payload(part), None);
            }
            if ends {
                texts.push(Default::default());
            }
        }
        for (joined, fields) in texts {
            let pointer = match fields.as_slice() {
                [only] => Some(only.clone()),
                _ => None,
            };
            c.text(&joined, pointer);
        }
        // Search grounding, citations and URL context carry sources back to the caller: scanned, not dropped.
        for (camel, snake) in GEMINI_METADATA {
            if let Some(meta) = candidate.get(camel).or_else(|| candidate.get(snake)).filter(|v| !v.is_null()) {
                c.text(&without_binary(meta), None);
            }
        }
    }
    Ok(())
}

/// The candidate fields that hold sources a Gemini reply passes to the caller.
pub const GEMINI_METADATA: [(&str, &str); 3] = [
    ("groundingMetadata", "grounding_metadata"),
    ("citationMetadata", "citation_metadata"),
    ("urlContextMetadata", "url_context_metadata"),
];

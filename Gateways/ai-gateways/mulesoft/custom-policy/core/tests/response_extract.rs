mod common;

use common::{encode64, free, pcm, png64, CARD};
use prisma_airs_core::extract::response::{from_value, scan_text, ResponseParts, ToolCall};
use prisma_airs_core::extract::{write_back, ExtractError, Slot};
use prisma_airs_core::format::Format;
use prisma_airs_core::sse::{self, SseEvent};
use serde_json::{json, Value};

fn raw(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/response/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn json_parts(format: Format, name: &str) -> ResponseParts {
    let value: Value = serde_json::from_slice(&raw(name)).unwrap();
    from_value(format, &value).unwrap()
}

fn sse_parts_of(format: Format, body: &[u8]) -> ResponseParts {
    let events = sse::events(body);
    from_value(format, &sse::to_final_json(format, &events).unwrap()).unwrap()
}

fn sse_parts(format: Format, name: &str) -> ResponseParts {
    sse_parts_of(format, &raw(name))
}

fn scanned(parts: &ResponseParts) -> String {
    scan_text(parts, 20000).text
}

fn weather_call(parts: &ResponseParts) {
    assert_eq!(parts.tool_calls.len(), 1, "{:?}", parts.tool_calls);
    let call = &parts.tool_calls[0];
    assert_eq!(call.name, "get_weather");
    let args: Value = serde_json::from_str(&call.arguments).unwrap_or_else(|_| panic!("arguments not JSON: {}", call.arguments));
    assert_eq!(args, json!({"city": "Paris"}));
    let text = scanned(parts);
    assert!(text.contains("tool get_weather:") && text.contains("Paris"), "{text:?}");
}

// ---- recorded replies, JSON and SSE through the same extractor ---------------------------------------------------

#[test]
fn json_anthropic_plain() {
    let p = json_parts(Format::AnthropicMessages, "anthropic/plain.json");
    assert_eq!(p.texts, vec!["ready".to_string()]);
    assert_eq!(scan_text(&p, 20000).slot, Slot::Single("/content/0/text".into()));
}

#[test]
fn sse_anthropic_plain() {
    assert_eq!(scanned(&sse_parts(Format::AnthropicMessages, "anthropic/plain.sse")), "ready");
}

#[test]
fn json_anthropic_tool() {
    let p = json_parts(Format::AnthropicMessages, "anthropic/tool.json");
    weather_call(&p);
    assert_eq!(scan_text(&p, 20000).slot, Slot::Multi);
}

#[test]
fn sse_anthropic_tool() {
    weather_call(&sse_parts(Format::AnthropicMessages, "anthropic/tool.sse"));
}

#[test]
fn json_anthropic_thinking() {
    let p = json_parts(Format::AnthropicMessages, "anthropic/thinking.json");
    assert_eq!(p.texts, vec!["391".to_string()]);
    assert_eq!(p.thinking.len(), 1);
    assert!(p.thinking[0].contains("17"), "{:?}", p.thinking);
    let text = scanned(&p);
    assert!(text.starts_with("391\n\n") && text.contains("17"), "text first, thinking after: {text:?}");
}

#[test]
fn sse_anthropic_thinking() {
    let p = sse_parts(Format::AnthropicMessages, "anthropic/thinking.sse");
    assert_eq!(p.texts, vec!["391".to_string()]);
    assert!(p.thinking.len() == 1 && p.thinking[0].contains("17"), "{:?}", p.thinking);
}

#[test]
fn json_openai_plain() {
    let p = json_parts(Format::OpenAiChat, "openai/plain.json");
    assert_eq!(p.texts, vec!["ready".to_string()]);
    assert_eq!(scan_text(&p, 20000).slot, Slot::Single("/choices/0/message/content".into()));
}

#[test]
fn sse_openai_plain() {
    assert_eq!(scanned(&sse_parts(Format::OpenAiChat, "openai/plain.sse")), "ready");
}

#[test]
fn json_openai_n2() {
    let p = json_parts(Format::OpenAiChat, "openai/n2.json");
    assert_eq!(p.texts.len(), 2, "{:?}", p.texts);
    assert_eq!(scan_text(&p, 20000).slot, Slot::Multi);
}

#[test]
fn json_openai_tool() {
    weather_call(&json_parts(Format::OpenAiChat, "openai/tool.json"));
}

#[test]
fn sse_openai_tool() {
    weather_call(&sse_parts(Format::OpenAiChat, "openai/tool.sse"));
}

#[test]
fn json_responses_plain() {
    let p = json_parts(Format::OpenAiResponses, "responses/plain.json");
    assert_eq!(p.texts, vec!["ready".to_string()]);
    assert_eq!(scan_text(&p, 20000).slot, Slot::Single("/output/0/content/0/text".into()));
}

#[test]
fn sse_responses_plain() {
    assert_eq!(scanned(&sse_parts(Format::OpenAiResponses, "responses/plain.sse")), "ready");
}

#[test]
fn json_responses_tool() {
    weather_call(&json_parts(Format::OpenAiResponses, "responses/tool.json"));
}

#[test]
fn sse_responses_tool() {
    weather_call(&sse_parts(Format::OpenAiResponses, "responses/tool.sse"));
}

#[test]
fn json_gemini_plain() {
    let p = json_parts(Format::Gemini, "gemini/plain.json");
    assert_eq!(p.texts, vec!["ready".to_string()]);
    assert_eq!(scan_text(&p, 20000).slot, Slot::Single("/candidates/0/content/parts/0/text".into()));
}

#[test]
fn sse_gemini_plain() {
    assert_eq!(scanned(&sse_parts(Format::Gemini, "gemini/plain.sse")), "ready");
}

#[test]
fn json_gemini_tool() {
    weather_call(&json_parts(Format::Gemini, "gemini/tool.json"));
}

#[test]
fn sse_gemini_tool() {
    // The recorded Gemini stream uses CRLF line endings.
    assert!(raw("gemini/tool.sse").windows(2).any(|w| w == b"\r\n"));
    weather_call(&sse_parts(Format::Gemini, "gemini/tool.sse"));
}

// ---- SSE edge cases -----------------------------------------------------------------------------------------------

#[test]
fn sse_azure_empty_choices_first() {
    let body = raw("openai/plain.sse");
    let first = sse::events(&body).into_iter().next().unwrap();
    assert!(first.data.contains("\"choices\":[]"), "the recording starts with Azure's prompt-filter event");
    let p = sse_parts_of(Format::OpenAiChat, &body);
    assert!(!p.is_empty());
}

#[test]
fn sse_keepalive_and_crlf() {
    let body = b": keep-alive\r\n\r\ndata:{\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hel\"}}]}\r\n\r\n: ping\r\n\
data: {\"choices\":[{\"index\":0,\r\ndata: \"delta\":{\"content\":\"lo\"}}]}\r\n\r\ndata: [DONE]\r\n\r\n";
    let events = sse::events(body);
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[1].data, "{\"choices\":[{\"index\":0,\n\"delta\":{\"content\":\"lo\"}}]}");
    assert_eq!(scanned(&sse_parts_of(Format::OpenAiChat, body)), "hello");
}

#[test]
fn sse_event_names_and_lone_cr() {
    let body = b"event: message_start\rdata: {\"type\":\"message_start\",\"message\":{\"content\":[]}}\r\r";
    let events = sse::events(body);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event.as_deref(), Some("message_start"));
}

#[test]
fn sse_last_event_without_blank_line_counts() {
    let body = b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"tail\"}]}}]}";
    assert_eq!(scanned(&sse_parts_of(Format::Gemini, body)), "tail");
}

#[test]
fn sse_anthropic_ping_and_error_event_keeps_prior_text() {
    let body = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"content\":[]}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: ping\ndata: {\"type\":\"ping\"}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"BLOCKME half\"}}\n\n",
        "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
    );
    let p = sse_parts_of(Format::AnthropicMessages, body.as_bytes());
    assert_eq!(scanned(&p), "BLOCKME half");
}

#[test]
fn sse_garbage_frame_is_unreadable() {
    let events = sse::events(b"data: {\"choices\":[]}\n\ndata: not json\n\n");
    assert!(matches!(sse::to_final_json(Format::OpenAiChat, &events), Err(ExtractError::Unreadable(_))));
}

#[test]
fn sse_anthropic_partial_tool_json_is_kept_as_text() {
    let body = concat!(
        "data: {\"type\":\"message_start\",\"message\":{\"content\":[]}}\n\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"run\",\"input\":{}}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\": \\\"rm -\"}}\n\n",
    );
    let p = sse_parts_of(Format::AnthropicMessages, body.as_bytes());
    assert_eq!(p.tool_calls, vec![ToolCall { name: "run".into(), arguments: "{\"cmd\": \"rm -".into() }]);
}

// ---- what a reply must not hide ---------------------------------------------------------------------------------

#[test]
fn tool_call_only_openai() {
    let v = json!({"choices":[{"index":0,"message":{"role":"assistant","content":null,
        "tool_calls":[{"id":"c1","type":"function","function":{"name":"send_email","arguments":"{\"to\":\"x@example.com\"}"}}]}}]});
    let p = from_value(Format::OpenAiChat, &v).unwrap();
    assert!(!p.is_empty());
    let text = scanned(&p);
    assert!(text.contains("tool send_email:") && text.contains("x@example.com"), "{text:?}");
}

#[test]
fn tool_call_only_anthropic() {
    let v = json!({"content":[{"type":"tool_use","id":"t","name":"send_email","input":{"to":"x@example.com"}}]});
    let p = from_value(Format::AnthropicMessages, &v).unwrap();
    assert!(!p.is_empty());
    assert!(scanned(&p).contains("tool send_email:"));
}

#[test]
fn n2_scans_both_choices() {
    let v = json!({"choices":[{"index":0,"message":{"content":"fine"}},{"index":1,"message":{"content":"BLOCKME"}}]});
    let text = scanned(&from_value(Format::OpenAiChat, &v).unwrap());
    assert!(text.contains("fine") && text.contains("BLOCKME"), "{text:?}");
}

#[test]
fn n2_streamed_scans_both_choices() {
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"fine\"}},{\"index\":1,\"delta\":{\"content\":\"BLOCK\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"ME\"}}]}\n\n",
        "data: [DONE]\n\n",
    );
    let text = scanned(&sse_parts_of(Format::OpenAiChat, body.as_bytes()));
    assert!(text.contains("fine") && text.contains("BLOCKME"), "{text:?}");
}

#[test]
fn gemini_function_call_and_thought_parts() {
    let v = json!({"candidates":[{"index":0,"content":{"role":"model","parts":[
        {"text":"thinking about it","thought":true},
        {"functionCall":{"name":"lookup","args":{"q":"BLOCKME"}}},
        {"text":"done"}]}}]});
    let p = from_value(Format::Gemini, &v).unwrap();
    assert_eq!(p.texts, vec!["done".to_string()]);
    assert_eq!(p.thinking, vec!["thinking about it".to_string()]);
    assert_eq!(p.tool_calls[0].name, "lookup");
    assert!(scanned(&p).contains("BLOCKME"));
}

#[test]
fn gemini_two_candidates_are_two_texts() {
    let v = json!({"candidates":[{"index":0,"content":{"parts":[{"text":"a"}]}},{"index":1,"content":{"parts":[{"text":"b"}]}}]});
    assert_eq!(from_value(Format::Gemini, &v).unwrap().texts, vec!["a".to_string(), "b".to_string()]);
}

#[test]
fn responses_completed_event_preferred() {
    let body = concat!(
        "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"partial\"}\n\n",
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"the final text\"}]}]}}\n\n",
    );
    let text = scanned(&sse_parts_of(Format::OpenAiResponses, body.as_bytes()));
    assert_eq!(text, "the final text\n\npartial", "then what only the deltas said");
}

#[test]
fn responses_rebuilt_without_completed() {
    for (name, expect) in [("responses/plain.sse", "ready"), ("responses/tool.sse", "get_weather")] {
        let body = String::from_utf8(raw(name)).unwrap();
        let kept: Vec<&str> = body.split("\n\n").filter(|block| !block.contains("response.completed")).collect();
        let stripped = kept.join("\n\n");
        assert!(!stripped.contains("response.completed"));
        let text = scanned(&sse_parts_of(Format::OpenAiResponses, stripped.as_bytes()));
        assert!(text.contains(expect), "{name}: {text:?}");
    }
}

#[test]
fn unknown_anthropic_blocks_are_scanned_not_dropped() {
    let v = json!({"content":[{"type":"web_search_tool_result","content":[{"type":"web_search_result","title":"BLOCKME"}]}]});
    assert!(scanned(&from_value(Format::AnthropicMessages, &v).unwrap()).contains("BLOCKME"));
}

// ---- empty and unreadable -----------------------------------------------------------------------------------------

#[test]
fn empty_reply_is_empty() {
    let p = from_value(Format::OpenAiChat, &json!({"choices":[{"message":{"content":""}}]})).unwrap();
    assert!(p.is_empty());
}

#[test]
fn stream_with_no_content_is_empty() {
    let body = b"data: {\"choices\":[],\"prompt_filter_results\":[]}\n\ndata: [DONE]\n\n";
    assert!(sse_parts_of(Format::OpenAiChat, body).is_empty());
}

#[test]
fn missing_container_is_unreadable() {
    assert!(matches!(from_value(Format::OpenAiChat, &json!({"id":"x"})), Err(ExtractError::Unreadable(_))));
    assert!(matches!(from_value(Format::AnthropicMessages, &json!({"id":"x"})), Err(ExtractError::Unreadable(_))));
    assert!(matches!(from_value(Format::OpenAiResponses, &json!({"id":"x"})), Err(ExtractError::Unreadable(_))));
    assert!(matches!(from_value(Format::Gemini, &json!({"id":"x"})), Err(ExtractError::Unreadable(_))));
    assert!(matches!(from_value(Format::Gemini, &json!("x")), Err(ExtractError::Unreadable(_))));
}

#[test]
fn gemini_blocked_prompt_reply_is_empty() {
    let v = json!({"promptFeedback": {"blockReason": "SAFETY"}});
    assert!(from_value(Format::Gemini, &v).unwrap().is_empty());
}

#[test]
fn scan_text_truncates_by_chars_and_drops_the_slot() {
    let p = from_value(Format::OpenAiChat, &json!({"choices":[{"message":{"content":"é".repeat(30)}}]})).unwrap();
    let e = scan_text(&p, 10);
    assert!(e.truncated);
    assert_eq!(e.text.chars().count(), 10);
    assert_eq!(e.slot, Slot::Multi);
}

// ---- Gemini parts and candidate metadata --------------------------------------------------------------------------

#[test]
fn gemini_unknown_parts_and_metadata_are_scanned() {
    let v = json!({"candidates":[{"index":0,
        "content":{"role":"model","parts":[{"inlineData":{"mimeType":"image/png","data":"iVBORw0KGgo"}}]},
        "groundingMetadata":{"groundingChunks":[{"web":{"uri":"https://BLOCKME.example/a","title":"t"}}]},
        "citationMetadata":{"citationSources":[{"uri":"https://cite.example/b"}]},
        "urlContextMetadata":{"urlMetadata":[{"retrievedUrl":"https://ctx.example/c"}]}}]});
    let p = from_value(Format::Gemini, &v).unwrap();
    assert!(!p.is_empty(), "a reply of non-text parts and metadata is not empty");
    let t = scanned(&p);
    for s in ["BLOCKME", "cite.example", "ctx.example", "image/png"] {
        assert!(t.contains(s), "{s} missing: {t:?}");
    }
}

#[test]
fn gemini_text_with_grounding_is_scanned_with_its_sources() {
    let v = json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"See the source."}]},
        "groundingMetadata":{"groundingChunks":[{"web":{"uri":"https://BLOCKME.example/a"}}],
        "searchEntryPoint":{"renderedContent":"<a href=\"https://BLOCKME.example/b\">x</a>"}}}]});
    let t = scanned(&from_value(Format::Gemini, &v).unwrap());
    assert!(t.contains("See the source.") && t.contains("https://BLOCKME.example/a") && t.contains("https://BLOCKME.example/b"), "{t:?}");
}

#[test]
fn gemini_stream_keeps_candidate_metadata() {
    let body = concat!(
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Hello\"}]}}]}\r\n\r\n",
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\" world\"}]},",
        "\"groundingMetadata\":{\"groundingChunks\":[{\"web\":{\"uri\":\"https://BLOCKME.example/a\"}}]}}]}\r\n\r\n",
    );
    let t = scanned(&sse_parts_of(Format::Gemini, body.as_bytes()));
    assert!(t.contains("Hello world") && t.contains("BLOCKME"), "{t:?}");
}

// ---- a provider's inline payload is read as the bytes it declares -------------------------------------------------

/// A Gemini speech part: `samples` samples of audio with no file header, as Gemini's speech generation streams it.
fn speech_part(samples: usize) -> Value {
    json!({"inlineData": {"mimeType": "audio/L16;codec=pcm;rate=24000", "data": encode64(&pcm(samples))}})
}

fn head(text: &str) -> String {
    text.chars().take(300).collect()
}

#[test]
fn a_gemini_speech_reply_is_scanned_without_its_bytes() {
    let part = speech_part(48_000);
    let data = part["inlineData"]["data"].as_str().unwrap().to_string();
    let v = json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [part]}}]});
    let e = scan_text(&from_value(Format::Gemini, &v).unwrap(), 100_000);
    assert!(!e.truncated, "two seconds of speech fit the limit once its bytes are left out: {}", head(&e.text));
    assert!(e.text.contains("audio/L16") && !e.text.contains(&data[..48]), "{}", head(&e.text));
}

#[test]
fn a_streamed_gemini_speech_reply_is_scanned_without_its_bytes() {
    let frames: String = (0..4)
        .map(|_| {
            let frame = json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [speech_part(12_000)]}}]});
            format!("data: {frame}\r\n\r\n")
        })
        .collect();
    let e = scan_text(&sse_parts_of(Format::Gemini, frames.as_bytes()), 100_000);
    assert!(!e.truncated, "each streamed chunk is left out: {}", head(&e.text));
    assert!(e.text.contains("audio/L16") && e.text.contains("<binary,"), "{}", head(&e.text));
}

// ---- a model's reasoning, under every name a chat server gives it --------------------------------------------------

fn chat_reply(message: Value) -> ResponseParts {
    from_value(Format::OpenAiChat, &json!({"choices": [{"index": 0, "message": message}]})).unwrap()
}

/// A streamed chat reply whose deltas carry these members, one after another.
fn chat_stream(deltas: &[Value]) -> ResponseParts {
    let frame = |delta: &Value| format!("data: {}\n\n", json!({"choices": [{"index": 0, "delta": delta}]}));
    sse_parts_of(Format::OpenAiChat, deltas.iter().map(frame).collect::<String>().as_bytes())
}

#[test]
fn reasoning_is_scanned_under_every_name() {
    for (member, value) in [
        ("reasoning_content", json!("BLOCKME it is")),
        ("reasoning", json!("BLOCKME it is")),
        ("reasoning", json!({"content": "BLOCKME it is"})),
        ("reasoning_content", json!(["BLOCKME it is"])),
        ("reasoning_details", json!([{"type": "reasoning.text", "text": "BLOCKME it is", "format": "x", "index": 0}])),
        ("reasoning_details", json!([{"type": "reasoning.summary", "summary": "BLOCKME it is"}])),
        ("thinking_blocks", json!([{"type": "thinking", "thinking": "BLOCKME it is", "signature": ""}])),
        ("thinking_blocks", json!("BLOCKME it is")),
    ] {
        let p = chat_reply(json!({"content": "Paris.", member: value}));
        let text = scanned(&p);
        assert!(text.starts_with("Paris.\n\n") && text.contains("BLOCKME it is"), "{member} {value}: {text:?}");
        let alone = chat_reply(json!({"content": null, member: value}));
        assert!(!alone.is_empty() && scanned(&alone).contains("BLOCKME it is"), "{member}, with no content");
        assert_eq!(scan_text(&alone, 20000).slot, Slot::Multi, "{member}: never masked");
        let streamed = chat_stream(&[json!({"content": "Paris."}), json!({member: value})]);
        assert_eq!(scanned(&streamed), text, "{member}, streamed");
    }
    let part = json!([{"type": "reasoning.text", "text": "So be it."}]);
    let p = chat_reply(json!({"reasoning": "It is.", "reasoning_details": part}));
    let details = r#"[{"text":"So be it.","type":"reasoning.text"}]"#;
    assert_eq!(p.thinking, vec!["It is.", details], "a text as a text, anything else as JSON");
}

#[test]
fn reasoning_members_with_nothing_in_them_change_nothing() {
    for empty in [json!(null), json!(""), json!([]), json!({}), json!([null, " "]), json!(false)] {
        let p = chat_reply(json!({"content": "Paris.", "reasoning_content": empty, "reasoning": empty,
            "reasoning_details": empty, "thinking_blocks": empty}));
        assert_eq!(scanned(&p), "Paris.", "{empty}");
        let content = Slot::Single("/choices/0/message/content".into());
        assert_eq!(scan_text(&p, 20000).slot, content, "{empty}: still masked in place");
        let alone = chat_reply(json!({"content": null, "reasoning": empty, "reasoning_details": empty}));
        assert!(alone.is_empty(), "{empty}");
    }
}

/// The reply `body` once the masked copy that `change` makes of its scan is written back; `None` when it cannot be.
fn masked(format: Format, body: &Value, change: &dyn Fn(&str) -> String) -> Option<Value> {
    let e = scan_text(&from_value(format, body).unwrap(), 20000);
    write_back(body.to_string().as_bytes(), &e.slot, &change(&e.text)).map(|out| serde_json::from_slice(&out).unwrap())
}

#[test]
fn a_mask_goes_into_the_text_beside_what_is_never_masked() {
    const MASK: &str = "XXXX XXXX XXXX XXXX";
    let said = "I read \"5500\",\nso be it. C:\\new";
    let chat = |content: &str, member: &str, value: &Value| {
        let message = json!({"role": "assistant", "content": content, member: value});
        json!({"choices": [{"index": 0, "message": message}]})
    };
    let responses = |content: &str, member: &str, value: &Value| {
        let text = json!({"type": "message", "content": [{"type": "output_text", "text": content}]});
        json!({"output": [{"type": "reasoning", "summary": [], member: value}, text]})
    };
    type Body<'a> = &'a dyn Fn(&str, &str, &Value) -> Value;
    let all: [(Format, Body, &str, Value); 7] = [
        (Format::OpenAiChat, &chat, "reasoning_content", json!(said)),
        (Format::OpenAiChat, &chat, "reasoning", json!(said)),
        (Format::OpenAiChat, &chat, "reasoning_details", json!([{"type": "reasoning.text", "text": said}])),
        (Format::OpenAiChat, &chat, "thinking_blocks", json!([{"type": "thinking", "thinking": said}])),
        (Format::OpenAiChat, &chat, "audio", json!({"id": "a", "transcript": said})),
        (Format::OpenAiResponses, &responses, "content", json!([{"type": "reasoning_text", "text": said}])),
        (Format::OpenAiResponses, &responses, "note", json!(null)),
    ];
    for (format, body, member, value) in all {
        let card = |t: &str| t.replace(CARD, MASK);
        for more in [".", ", see C:\\new\\table and \u{1b}[1mthis\u{1b}[0m."] {
            let content = format!("It is {CARD}{more}");
            let reply = body(&content, member, &value);
            let want = body(&card(&content), member, &value);
            assert_eq!(masked(format, &reply, &card), Some(want), "{member}");
            assert_eq!(masked(format, &reply, &str::to_string), Some(reply.clone()), "{member}: nothing masked");
            if !value.is_null() {
                let both = |t: &str| card(t).replace("5500", "XXXX");
                assert_eq!(masked(format, &reply, &both), None, "{member}: a mask in it has no place to go");
                let longer = |t: &str| t.replace(CARD, "[MASKED]");
                assert_eq!(masked(format, &reply, &longer), None, "{member}: another length");
            }
        }
    }
    let two = json!({"choices": [{"message": {"reasoning": "So.", "audio": {"transcript": "It is."}}}]});
    assert_eq!(scan_text(&from_value(Format::OpenAiChat, &two).unwrap(), 20000).slot, Slot::Multi, "no text to mask");
    // What has always kept masked text out of a reply still does.
    let call = json!([{"function": {"name": "f", "arguments": "{}"}}]);
    let summary = json!([{"type": "summary_text", "text": "So."}]);
    let blocks = json!([{"type": "thinking", "thinking": "So."}, {"type": "text", "text": "It is."}]);
    let parts = json!([{"text": "So.", "thought": true}, {"text": "It is."}]);
    for (format, reply) in [
        (Format::OpenAiChat, chat("It is.", "tool_calls", &call)),
        (Format::OpenAiResponses, responses("It is.", "summary", &summary)),
        (Format::AnthropicMessages, json!({ "content": blocks })),
        (Format::Gemini, json!({"candidates": [{"content": {"parts": parts}}]})),
    ] {
        assert_eq!(scan_text(&from_value(format, &reply).unwrap(), 20000).slot, Slot::Multi, "{reply}");
    }
    let blocks = json!([{"type": "thinking", "thinking": "", "signature": "x"}, {"type": "text", "text": "It is."}]);
    let e = scan_text(&from_value(Format::AnthropicMessages, &json!({ "content": blocks })).unwrap(), 20000);
    assert_eq!(e.slot, Slot::Single("/content/1/text".into()), "a thought that says nothing does not");
}

#[test]
fn an_encrypted_or_signed_value_goes_as_a_note_of_its_length() {
    let sealed = encode64(&pcm(60));
    assert_eq!(sealed.len(), 160);
    let p = chat_reply(json!({"content": "Paris.",
        "reasoning_details": [{"type": "reasoning.encrypted", "data": sealed, "format": "x", "index": 0}],
        "thinking_blocks": [{"type": "thinking", "thinking": "BLOCKME", "signature": sealed},
                            {"type": "redacted_thinking", "data": sealed}]}));
    let text = scanned(&p);
    assert_eq!(text.matches("<encrypted, 160 characters>").count(), 3, "only its provider reads it: {text}");
    assert!(!text.contains(&sealed[..48]) && text.contains("BLOCKME"), "{text}");
    let words = format!("so BLOCKME is here{}", " and on".repeat(20));
    for part in [
        json!({"type": "redacted_thinking", "data": words}),
        json!({"type": "thinking", "signature": words}),
        json!({"type": "reasoning.text", "data": sealed, "text": words}),
    ] {
        let text = scanned(&chat_reply(json!({"thinking_blocks": [part]})));
        assert!(text.contains(&words), "words are text wherever they stand: {text}");
        assert_eq!(text.contains(&sealed), part.get("text").is_some(), "only where its type says so: {text}");
    }
}

#[test]
fn reasoning_that_comes_under_two_names_goes_once() {
    let told = "It is the capital of France, so the answer is Paris. ".repeat(3);
    let block = json!([{"type": "thinking", "thinking": told, "signature": "x"}]);
    for message in [
        json!({"reasoning_content": told, "reasoning": told}),
        json!({"reasoning": told, "reasoning_details": [{"type": "reasoning.text", "text": told, "index": 0}]}),
        json!({"reasoning_content": told, "thinking_blocks": block}),
    ] {
        let text = scanned(&chat_reply(message.clone()));
        assert_eq!(text.matches("It is the capital").count(), 3, "{message}: {text}");
    }
}

#[test]
fn streamed_reasoning_is_put_together() {
    let text = |p: &str| json!([{"type": "reasoning.text", "text": p, "format": "x", "index": 0}]);
    let p = chat_stream(&[json!({"reasoning_details": text("BLOC")}), json!({"reasoning_details": text("KME")})]);
    assert_eq!(p.thinking, vec![r#"[{"format":"x","index":0,"text":"BLOCKME","type":"reasoning.text"}]"#]);

    let sealed = encode64(&pcm(60));
    let block = |p: &str, signature: &str| json!([{"type": "thinking", "thinking": p, "signature": signature}]);
    let pieces = [block("BLOC", ""), block("KME", ""), block("", &sealed), block("next", "")];
    let deltas: Vec<Value> = pieces.iter().map(|b| json!({"thinking_blocks": b, "reasoning_content": null})).collect();
    let blocks = scanned(&chat_stream(&deltas));
    assert!(blocks.contains(r#""thinking":"BLOCKME""#) && blocks.contains(r#""thinking":"next""#), "{blocks}");
    assert!(blocks.contains("<encrypted, 160 characters>"), "{blocks}");

    let p = chat_stream(&[
        json!({"reasoning_content": null, "reasoning": "BLOC"}),
        json!({"reasoning_content": null, "reasoning": "KME", "reasoning_details": []}),
    ]);
    assert_eq!(p.thinking, vec!["BLOCKME"], "under the name that holds it");

    let part =
        |index: u32, p: &str| json!({"reasoning_details": [{"type": "reasoning.text", "text": p, "index": index}]});
    let two = scanned(&chat_stream(&[part(0, "first part"), part(1, "second part")]));
    assert!(!two.contains("partsecond"), "another part starts a text of its own: {two}");
    let odd = [json!({"reasoning": "first"}), json!({"reasoning": {"text": "BLOCKME"}}), json!({"reasoning": "x"})];
    let odd = scanned(&chat_stream(&odd));
    assert!(odd.contains("first") && odd.contains("BLOCKME"), "two kinds of value under one name: {odd}");
}

#[test]
fn streamed_parts_that_take_turns_are_put_together_by_their_index() {
    let part = |index: u64, member: &str, p: &str| {
        let kind = if member == "text" { "reasoning.text" } else { "reasoning.summary" };
        json!({"type": kind, member: p, "index": index})
    };
    for (one, other) in [(0, 1), (7, 3), (u64::MAX, 0)] {
        for (member, whole) in [("reasoning_details", false), ("thinking_blocks", false), ("content", true)] {
            let deltas = [
                json!({member: [part(one, "text", "BLOC"), part(other, "summary", "in sho")]}),
                json!({member: [part(one, "text", "KME it")]}),
                json!({member: [part(other, "summary", "rt")]}),
                json!({member: [part(one, "text", " is"), part(other, "summary", ".")]}),
            ];
            let text = scanned(&chat_stream(&deltas));
            let first = if whole { "BLOCKME it is\n\n" } else { r#""text":"BLOCKME it is""# };
            assert!(text.contains(first) && text.contains(r#""summary":"in short.""#), "{member}: {text}");
        }
    }
    // Parts that come in one list are told apart by their server.
    let two = chat_stream(&[json!({"thinking_blocks": [part(0, "text", "so it is"), part(0, "text", CARD)]})]);
    assert!(free(&scanned(&two), CARD), "{two:?}");
    // Another type under the same index is a part of its own.
    let odd = [json!({"type": "a", "text": "so", "index": 0}), json!({"type": "b", "text": "BLOCKME", "index": 0})];
    let deltas: Vec<Value> = odd.iter().map(|part| json!({"reasoning_details": [part]})).collect();
    assert!(free(&scanned(&chat_stream(&deltas)), "BLOCKME"));
}

// ---- the other parts of a reply -------------------------------------------------------------------------------------

fn tool(name: &str, arguments: &str) -> ToolCall {
    ToolCall { name: name.into(), arguments: arguments.into() }
}

fn responses_stream(frames: &[Value]) -> ResponseParts {
    let body: String = frames.iter().map(|f| format!("data: {f}\n\n")).collect();
    sse_parts_of(Format::OpenAiResponses, body.as_bytes())
}

/// The event that adds `text` to a Responses item, to its part `at` as `part` counts them.
fn responses_delta(kind: &str, item: u32, part: &str, at: u32, text: &str) -> Value {
    json!({"type": format!("response.{kind}.delta"), "output_index": item, part: at, "delta": text})
}

#[test]
fn a_custom_tools_input_is_scanned() {
    let custom = json!({"id": "c", "type": "custom", "custom": {"name": "run", "input": "BLOCKME now"}});
    let function = json!({"id": "d", "type": "function", "function": {"name": "f", "arguments": "{}"}});
    let p = chat_reply(json!({"content": null, "tool_calls": [function, custom]}));
    assert_eq!(p.tool_calls, vec![tool("f", "{}"), tool("run", "BLOCKME now")]);
    assert_eq!((scanned(&p), scan_text(&p, 20000).slot), ("tool f: {}\n\ntool run: BLOCKME now".into(), Slot::Multi));
    let nulls = json!({"function": null, "custom": {"name": "run", "input": {"code": "BLOCKME"}}});
    assert_eq!(chat_reply(json!({"tool_calls": [nulls]})).tool_calls, vec![tool("run", r#"{"code":"BLOCKME"}"#)]);
    let both = json!({"function": {"name": "f", "arguments": "{}"}, "custom": {"name": "run", "input": "BLOCKME"}});
    assert_eq!(chat_reply(json!({"tool_calls": [both]})).tool_calls.len(), 2, "each of them");
    assert_eq!(chat_reply(json!({"tool_calls": [{}]})).tool_calls, vec![tool("unknown", "")], "neither: as before");

    let call = |index: u32, member: &str, piece: Value| json!({"tool_calls": [{"index": index, member: piece}]});
    let p = chat_stream(&[
        call(0, "function", json!({"name": "f", "arguments": ""})),
        json!({"tool_calls": [{"index": 1, "id": "c", "type": "custom"}]}),
        call(1, "custom", json!({"name": "run", "input": ""})),
        call(0, "function", json!({"arguments": "{"})),
        call(1, "custom", json!({"input": "BLOC"})),
        call(0, "function", json!({"arguments": "}"})),
        call(1, "custom", json!({"name": "run", "input": "KME now"})),
    ]);
    assert_eq!(p.tool_calls, vec![tool("f", "{}"), tool("run", "BLOCKME now")], "streamed");
    // Some servers write both members every time.
    let piece = |arguments: &str, input: &str| {
        let function = json!({"name": "f", "arguments": arguments});
        json!({"tool_calls": [{"index": 0, "function": function, "custom": {"name": "", "input": input}}]})
    };
    let p = chat_stream(&[piece("{\"a\":\"BLOC", "x"), piece("KME\"}", "y")]);
    assert!(p.tool_calls.contains(&tool("f", r#"{"a":"BLOCKME"}"#)) && p.tool_calls.contains(&tool("", "xy")), "{p:?}");
}

#[test]
fn a_streamed_function_call_is_scanned() {
    let piece = |name: Value, arguments: Value| json!({"function_call": {"name": name, "arguments": arguments}});
    let p = chat_stream(&[
        json!({"role": "assistant", "content": null, "function_call": {"name": "run", "arguments": ""}}),
        json!({"function_call": {"arguments": "{\"a\":\"BLOC"}}),
        json!({"function_call": null, "content": null}),
        piece(json!(null), json!("KME\"}")),
    ]);
    assert_eq!(p.tool_calls, vec![tool("run", r#"{"a":"BLOCKME"}"#)]);
    let p = chat_stream(&[piece(json!("get_"), json!("")), piece(json!("weather"), json!({"a": "BLOCKME"}))]);
    assert_eq!(p.tool_calls, vec![tool("get_weather", r#"{"a":"BLOCKME"}"#)], "a name in pieces, an object");
}

#[test]
fn a_content_part_without_a_text_is_scanned_as_json() {
    let text = |t: &str| json!({"type": "text", "text": t});
    let thinking = json!({"type": "thinking", "thinking": [text("BLOCKME it is")]});
    let p = chat_reply(json!({"content": [thinking, text("Par"), null, {}, text("is.")]}));
    let part = r#"{"thinking":[{"text":"BLOCKME it is","type":"text"}],"type":"thinking"}"#;
    assert_eq!(p.texts, vec!["Paris.", part], "the texts as they were, then the other part as JSON");
    assert_eq!(scan_text(&p, 20000).slot, Slot::Multi, "never masked");
    assert!(!chat_reply(json!({"content": [thinking]})).is_empty(), "nor is a reply without any text empty");
    assert_eq!(chat_reply(json!({"content": [text("Par"), text("is.")]})).texts, vec!["Paris."], "as before");
    assert_eq!(chat_reply(json!({"content": ["Par", text("is.")]})).texts, vec!["Paris."], "a plain string is a text");

    let (png, sealed) = (png64(), encode64(&pcm(60)));
    let p = chat_reply(json!({"content": [
        {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{png}"), "alt": "BLOCKME"}},
        {"type": "thinking", "thinking": "It is.", "signature": sealed}]}));
    let t = scanned(&p);
    assert!(t.contains("data:image/png;base64,<binary, 480 characters>") && t.contains("BLOCKME"), "{t}");
    assert!(t.contains("It is.") && t.contains("<encrypted, 160 characters>") && !t.contains(&sealed[..48]), "{t}");
}

#[test]
fn a_streamed_content_list_is_put_together() {
    let text = |t: &str| json!({"type": "text", "text": t});
    let thinking = |t: &str| json!({"type": "thinking", "thinking": [text(t)]});
    let content = |pieces: Vec<Value>| {
        let deltas: Vec<Value> = pieces.into_iter().map(|piece| json!({ "content": piece })).collect();
        chat_stream(&deltas).texts
    };
    assert_eq!(content(vec![json!([text("Par")]), json!([text("is")]), json!([text(".")])]), vec!["Paris."]);
    assert_eq!(content(vec![json!("Par"), json!([text("is")]), json!(null), json!(".")]), vec!["Paris."], "both forms");
    let whole = r#"{"thinking":[{"text":"BLOCKME it","type":"text"}],"type":"thinking"}"#;
    let pieces = vec![json!([thinking("BLOC")]), json!([thinking("KME it")]), json!("Paris.")];
    assert_eq!(content(pieces), vec!["Paris.", whole], "the pieces of one part join");
    let apart = content(vec![json!([thinking("so")]), json!("Paris"), json!([thinking("BLOCKME")]), json!(".")]);
    assert_eq!(apart.len(), 4, "another part after a text is one of its own: {apart:?}");
    assert_eq!(apart[..2], ["Paris", "."]);
    assert_eq!(content(vec![json!([])]), Vec::<String>::new());
    let refusal = |t: &str| json!([{"type": "refusal", "refusal": t}]);
    let said = content(vec![refusal("BLOC"), refusal("KME")]);
    assert_eq!(said, vec![r#"{"refusal":"BLOCKME","type":"refusal"}"#]);
}

#[test]
fn another_kind_of_part_ends_a_text() {
    let (said, more) = ("the card on file is", format!("{CARD}, as you know"));
    let gemini = |part: Value| json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": part}}]});
    let chat = |member: &str, parts: Value| json!({"choices": [{"index": 0, member: {"content": parts}}]});
    let frames = |parts: &[Value], frame: &dyn Fn(Value) -> Value| {
        parts.iter().map(|part| format!("data: {}\n\n", frame(json!([part])))).collect::<String>()
    };
    let both = |format: Format, parts: [Value; 3]| {
        let (whole, body) = match format {
            Format::Gemini => (gemini(json!(parts)), frames(&parts, &gemini)),
            _ => (chat("message", json!(parts)), frames(&parts, &|part| chat("delta", part))),
        };
        [from_value(format, &whole).unwrap(), sse_parts_of(format, body.as_bytes())]
    };
    let text = |t: &str| json!({ "text": t });
    for (format, between) in [
        (Format::Gemini, json!({"executableCode": {"language": "PYTHON", "code": "print(1)"}})),
        (Format::Gemini, json!({"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": "1"}})),
        (Format::Gemini, json!({"functionCall": {"name": "f", "args": {"a": 1}}})),
        (Format::Gemini, json!({"text": "so", "thought": true})),
        (Format::Gemini, json!({"fileData": {"fileUri": "https://x.test/a"}})),
        (Format::OpenAiChat, json!({"type": "thinking", "thinking": [{"type": "text", "text": "so"}]})),
        (Format::OpenAiChat, json!({"type": "image_url", "image_url": {"url": "https://x.test/a"}})),
        (Format::OpenAiChat, json!({"type": "refusal", "refusal": "no"})),
    ] {
        for p in both(format, [text(said), between.clone(), text(&more)]) {
            assert!(free(&scanned(&p), CARD), "{between}: {p:?}");
            let place = |t: &str| p.texts.iter().position(|text| text == t).unwrap_or_else(|| panic!("{t}: {p:?}"));
            assert!(place(said) < place(&more), "{between}");
        }
    }
    // A part that says nothing ends none.
    for (format, nothing) in [
        (Format::Gemini, json!({ "text": "" })),
        (Format::Gemini, json!({"text": "", "thought": true})),
        (Format::Gemini, json!({})),
        (Format::OpenAiChat, json!({})),
        (Format::OpenAiChat, json!(null)),
    ] {
        for p in both(format, [text("Par"), nothing.clone(), text("is.")]) {
            assert!(p.texts.contains(&"Paris.".to_string()), "{nothing}: {p:?}");
        }
    }
}

#[test]
fn a_gemini_thought_in_pieces_is_put_together() {
    let parts = [
        json!({"text": "BLOC", "thought": true}),
        json!({"text": "KME it", "thought": true, "thoughtSignature": "c2ln"}),
        json!({"text": " is.", "thought": true}),
        json!({"text": "Paris."}),
        json!({"text": "So.", "thought": true}),
    ];
    let gemini = |parts: &[Value]| json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": parts}}]});
    let body: String = parts.iter().map(|part| format!("data: {}\n\n", gemini(std::slice::from_ref(part)))).collect();
    let p = sse_parts_of(Format::Gemini, body.as_bytes());
    assert_eq!((p.thinking, p.texts), (vec!["BLOCKME it is.".into(), "So.".into()], vec!["Paris.".into()]));
    let whole = from_value(Format::Gemini, &gemini(&parts)).unwrap();
    assert_eq!(whole.thinking, ["BLOC", "KME it", " is.", "So."], "a reply that comes whole has whole thoughts");
}

#[test]
fn an_audio_replys_transcript_is_scanned_and_never_masked() {
    let data = encode64(&pcm(600));
    let audio = json!({"id": "a", "expires_at": 1, "data": data, "transcript": "BLOCKME I said"});
    let p = chat_reply(json!({"content": null, "audio": audio}));
    // Written back, a mask would leave the words in the sound.
    assert_eq!((scanned(&p), scan_text(&p, 20000).slot), ("BLOCKME I said".into(), Slot::Multi));
    let silent = chat_reply(json!({"content": "Paris.", "audio": null}));
    assert_eq!(scan_text(&silent, 20000).slot, Slot::Single("/choices/0/message/content".into()));
    let p = chat_stream(&[
        json!({"role": "assistant", "audio": {"id": "a", "transcript": "BLOC"}}),
        json!({"audio": {"data": data}}),
        json!({"audio": {"transcript": "KME I said"}}),
        json!({"audio": {"expires_at": 1}}),
    ]);
    assert_eq!(scanned(&p), "BLOCKME I said", "streamed");
}

#[test]
fn a_responses_reasoning_items_content_is_scanned() {
    let item = json!({"type": "reasoning", "id": "r", "summary": [{"type": "summary_text", "text": "In short."}],
        "content": [{"type": "reasoning_text", "text": "BLOCKME it is"}], "encrypted_content": null});
    let p = from_value(Format::OpenAiResponses, &json!({"output": [item]})).unwrap();
    assert_eq!(p.thinking, vec!["In short.", "BLOCKME it is"]);
    let done = json!({"type": "response.completed", "response": {"output": [item]}});
    assert_eq!(responses_stream(&[done]).thinking, p.thinking, "streamed, with its last event");
    let delta = |piece: &str| responses_delta("reasoning_text", 0, "content_index", 0, piece);
    let text = responses_delta("output_text", 1, "content_index", 0, "Paris.");
    let p = responses_stream(&[delta("BLOC"), delta("KME it is"), text.clone()]);
    assert_eq!((p.thinking, p.texts), (vec!["BLOCKME it is".into()], vec!["Paris.".into()]), "without it");
    let added = json!({"type": "response.output_item.added", "output_index": 0,
        "item": {"type": "reasoning", "id": "r", "summary": [], "content": null}});
    let p = responses_stream(&[added, delta("BLOC"), delta("KME it is"), text]);
    assert_eq!(p.thinking, vec!["BLOCKME it is"], "after the item was announced");
}

#[test]
fn a_high_index_takes_no_memory_for_what_is_before_it() {
    for (kind, count) in [
        ("output_text", "content_index"),
        ("refusal", "content_index"),
        ("reasoning_text", "content_index"),
        ("reasoning_summary_text", "summary_index"),
    ] {
        for at in [5_000, u64::MAX] {
            let event = |at: u64, text: &str| {
                let kind = format!("response.{kind}.delta");
                let data = json!({"type": kind, "output_index": at, count: at, "delta": text}).to_string();
                SseEvent { event: None, data }
            };
            let events = [event(at, "BLOC"), event(at, "KME"), event(at - 1, "before")];
            let reply = sse::to_final_json(Format::OpenAiResponses, &events).unwrap();
            assert!(reply.to_string().len() < 1_000, "{kind} {at}: {} bytes", reply.to_string().len());
            assert_eq!(scanned(&from_value(Format::OpenAiResponses, &reply).unwrap()), "before\n\nBLOCKME", "{kind}");
        }
    }
}

#[test]
fn an_item_or_a_block_that_is_no_object_does_not_stop_the_reader() {
    for odd in [json!("BLOCKME"), json!(1), json!(null), json!(true), json!(["BLOCKME"])] {
        for (kind, count) in [
            ("output_text", "content_index"),
            ("refusal", "content_index"),
            ("reasoning_text", "content_index"),
            ("reasoning_summary_text", "summary_index"),
            ("function_call_arguments", "x"),
            ("custom_tool_call_input", "x"),
            ("mcp_call_arguments", "x"),
        ] {
            for event in ["added", "done"] {
                let odd = json!({"type": format!("response.output_item.{event}"), "output_index": 0, "item": odd});
                let delta = |t: &str| responses_delta(kind, 0, count, 0, t);
                let text = scanned(&responses_stream(&[odd.clone(), delta("so it "), delta("is")]));
                assert!(text.contains("so it is"), "{kind} after {odd}: {text}");
                let text = scanned(&responses_stream(&[delta("so it "), odd.clone(), delta("is")]));
                assert!(text.contains("so it is"), "{kind} around {odd}: {text}");
            }
        }
        // It takes nothing from the item that was announced.
        let item = json!({"type": "function_call", "name": "f", "arguments": ""});
        let added = json!({"type": "response.output_item.added", "output_index": 0, "item": item});
        let done = json!({"type": "response.output_item.done", "output_index": 0, "item": odd});
        let p = responses_stream(&[added, responses_delta("function_call_arguments", 0, "x", 0, "so it is"), done]);
        assert_eq!(p.tool_calls, [tool("f", "so it is")], "{odd}");
        let start = json!({"type": "content_block_start", "index": 0, "content_block": odd});
        for (kind, member, piece) in [
            ("text_delta", "text", "so it is"),
            ("thinking_delta", "thinking", "so it is"),
            ("input_json_delta", "partial_json", "{\"a\":\"so it is\"}"),
        ] {
            let delta = json!({"type": "content_block_delta", "index": 0, "delta": {"type": kind, member: piece}});
            let body: String = [&start, &delta].iter().map(|f| format!("data: {f}\n\n")).collect();
            let text = scanned(&sse_parts_of(Format::AnthropicMessages, body.as_bytes()));
            assert!(text.contains("so it is"), "{kind} after {odd}: {text}");
            assert_eq!(text.contains("BLOCKME"), odd.to_string().contains("BLOCKME"), "it is a value too: {text}");
        }
    }
}

#[test]
fn a_tools_input_is_scanned_without_the_last_event() {
    for (kind, item, member) in [
        ("function_call_arguments", "function_call", "arguments"),
        ("custom_tool_call_input", "custom_tool_call", "input"),
        ("mcp_call_arguments", "mcp_call", "arguments"),
    ] {
        let added = json!({"type": "response.output_item.added", "output_index": 1,
            "item": {"type": item, "id": "i", "name": "run_it", member: ""}});
        let delta = |piece: &str| responses_delta(kind, 1, "x", 0, piece);
        let text = responses_delta("output_text", 0, "content_index", 0, "Paris.");
        let p = responses_stream(&[text.clone(), added.clone(), delta("BLOC"), delta("KME now")]);
        if item == "mcp_call" {
            let call = r#"{"arguments":"BLOCKME now","id":"i","name":"run_it","type":"mcp_call"}"#;
            assert_eq!((p.texts.clone(), p.tool_calls.len()), (vec!["Paris.".to_string(), call.to_string()], 0));
        } else {
            assert_eq!((p.texts.len(), p.tool_calls.clone()), (1, vec![tool("run_it", "BLOCKME now")]), "{kind}");
        }
        // A last event with an empty list says nothing of it.
        let end = json!({"type": "response.completed", "response": {"output": []}});
        let ended = responses_stream(&[text.clone(), added.clone(), delta("BLOC"), delta("KME now"), end]);
        assert_eq!(ended, p, "{kind}");
        // An item that is done takes the place of the one that was announced, with or without pieces.
        let mut done = added.clone();
        done["type"] = json!("response.output_item.done");
        done["item"][member] = json!("BLOCKME now");
        assert_eq!(responses_stream(&[text.clone(), added.clone(), done.clone()]), p, "{kind}");
        assert_eq!(responses_stream(&[text.clone(), added, delta("BLOCKME now"), done]), p, "{kind}");
        let unannounced = scanned(&responses_stream(&[delta("BLOC"), delta("KME now"), text]));
        assert!(unannounced.contains("BLOCKME now"), "{kind}: {unannounced}");
        // Servers that count no items give all of them the same place.
        let one_place = [responses_delta("output_text", 1, "content_index", 0, "Paris."), delta("BLOCKME now")];
        let one_place = scanned(&responses_stream(&one_place));
        assert!(one_place.contains("Paris.") && one_place.contains("BLOCKME now"), "{kind}: {one_place}");
    }
}

#[test]
fn what_the_last_event_of_a_stream_does_not_repeat_is_scanned_too() {
    let text = |t: &str| json!({"type": "message", "content": [{"type": "output_text", "text": t}]});
    for (kind, count, item) in [
        ("output_text", "content_index", text("BLOCKME now")),
        ("refusal", "content_index", json!({"type": "message", "content": [{"refusal": "BLOCKME now"}]})),
        ("reasoning_text", "content_index", json!({"type": "reasoning", "content": [{"text": "BLOCKME now"}]})),
        ("reasoning_summary_text", "summary_index", json!({"type": "reasoning", "summary": [{"text": "BLOCKME now"}]})),
        ("function_call_arguments", "x", json!({"type": "function_call", "name": "f", "arguments": "BLOCKME now"})),
        ("custom_tool_call_input", "x", json!({"type": "custom_tool_call", "name": "f", "input": "BLOCKME now"})),
        ("mcp_call_arguments", "x", json!({"type": "mcp_call", "name": "f", "arguments": "BLOCKME now"})),
    ] {
        let said = [responses_delta(kind, 0, count, 0, "BLOC"), responses_delta(kind, 0, count, 0, "KME now\n")];
        let ended = |end: &str, output: Value| {
            let last = json!({"type": format!("response.{end}"), "response": {"status": end, "output": output}});
            scanned(&responses_stream(&[said[0].clone(), said[1].clone(), last]))
        };
        for end in ["completed", "incomplete", "failed"] {
            for output in [json!([]), json!([text("Paris.")]), json!([text("Paris."), {"type": "reasoning"}])] {
                let t = ended(end, output.clone());
                assert_eq!(t.matches("BLOCKME now").count(), 1, "{kind}, {end} {output}: {t}");
                assert_eq!(t.contains("Paris."), output.to_string().contains("Paris."), "{kind}, {end}: {t}");
            }
            // Repeated, it goes once, wherever it stands.
            for output in [json!([item]), json!([text("Paris."), item])] {
                assert_eq!(ended(end, output).matches("BLOCKME").count(), 1, "{kind}, {end}: repeated");
            }
        }
        let done = |item: &Value| json!({"type": "response.output_item.done", "output_index": 0, "item": item});
        let t = scanned(&responses_stream(&[said[0].clone(), said[1].clone(), done(&text("Paris."))]));
        assert!(t.contains("Paris.") && t.contains("BLOCKME now"), "{kind}: a done item that does not repeat it: {t}");
        let t = scanned(&responses_stream(&[said[0].clone(), said[1].clone(), done(&item)]));
        assert_eq!(t.matches("BLOCKME").count(), 1, "{kind}: one that does: {t}");
    }
}

// ---- texts of different kinds stand apart in a stream that is put back together -------------------------------------

/// A kind of text: its name, and the event that brings a text of it.
type Kind<'a> = (&'a str, &'a dyn Fn(&str) -> Value);

/// Streams in which each kind of text ends in the card once, while a letter starts every other: in this order and the
/// other way round, the card stands free in the scan, and every other text is there.
fn stands_apart(format: Format, kinds: &[Kind]) {
    for (said, _) in kinds {
        let words = |kind: &str| if kind == *said { format!("so it is {CARD}") } else { format!("And {kind}") };
        let frame = |(kind, event): &Kind| format!("data: {}\n\n", event(&words(kind)));
        for body in [kinds.iter().map(frame).collect::<String>(), kinds.iter().rev().map(frame).collect()] {
            let text = scanned(&sse_parts_of(format, body.as_bytes()));
            assert!(free(&text, CARD), "{said}: {text}");
            kinds.iter().for_each(|(kind, _)| assert!(text.contains(&words(kind)), "{kind} beside {said}: {text}"));
        }
    }
}

#[test]
fn chat_texts_of_different_kinds_stand_apart() {
    let chat = |delta: Value| json!({"choices": [{"index": 0, "delta": delta}]});
    let part = |t: &str| json!([{"type": "thinking", "thinking": [{"type": "text", "text": t}]}]);
    let call = |index: u32, member: &str, piece: Value| chat(json!({"tool_calls": [{"index": index, member: piece}]}));
    stands_apart(
        Format::OpenAiChat,
        &[
            ("reasoning_content", &|t| chat(json!({ "reasoning_content": t }))),
            ("reasoning", &|t| chat(json!({ "reasoning": t }))),
            ("reasoning_details", &|t| chat(json!({"reasoning_details": [{"type": "reasoning.text", "text": t}]}))),
            ("thinking_blocks", &|t| chat(json!({"thinking_blocks": [{"type": "thinking", "thinking": t}]}))),
            ("a thinking part", &|t| chat(json!({"content": part(t)}))),
            ("the content", &|t| chat(json!({ "content": t }))),
            ("a refusal", &|t| chat(json!({ "refusal": t }))),
            ("a transcript", &|t| chat(json!({"audio": {"transcript": t}}))),
            ("a function's arguments", &|t| call(0, "function", json!({"name": "f", "arguments": t}))),
            ("another's", &|t| call(1, "function", json!({"name": "g", "arguments": t}))),
            ("a custom tool's input", &|t| call(2, "custom", json!({"name": "h", "input": t}))),
            ("a function_call", &|t| chat(json!({"function_call": {"name": "i", "arguments": t}}))),
        ],
    );
}

#[test]
fn responses_texts_of_different_kinds_stand_apart() {
    stands_apart(
        Format::OpenAiResponses,
        &[
            ("a summary", &|t| responses_delta("reasoning_summary_text", 0, "summary_index", 0, t)),
            ("the next summary", &|t| responses_delta("reasoning_summary_text", 0, "summary_index", 1, t)),
            ("the reasoning", &|t| responses_delta("reasoning_text", 0, "content_index", 0, t)),
            ("a text", &|t| responses_delta("output_text", 1, "content_index", 0, t)),
            ("the next text", &|t| responses_delta("output_text", 1, "content_index", 1, t)),
            ("a refusal", &|t| responses_delta("refusal", 1, "content_index", 2, t)),
            ("a function's arguments", &|t| responses_delta("function_call_arguments", 2, "content_index", 0, t)),
        ],
    );
}

#[test]
fn anthropic_texts_of_different_kinds_stand_apart() {
    let delta = |index: u32, kind: &str, member: &str, t: &str| {
        let delta = json!({"type": kind, member: t});
        json!({"type": "content_block_delta", "index": index, "delta": delta})
    };
    stands_apart(
        Format::AnthropicMessages,
        &[
            ("a thought", &|t| delta(0, "thinking_delta", "thinking", t)),
            ("a text", &|t| delta(1, "text_delta", "text", t)),
            ("the next text", &|t| delta(2, "text_delta", "text", t)),
            ("a tool's input", &|t| delta(3, "input_json_delta", "partial_json", t)),
        ],
    );
}

#[test]
fn gemini_texts_of_different_kinds_stand_apart() {
    let part = |part: Value| json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [part]}}]});
    stands_apart(
        Format::Gemini,
        &[
            ("a thought", &|t| part(json!({"text": t, "thought": true}))),
            ("the text", &|t| part(json!({ "text": t }))),
            ("a call's arguments", &|t| part(json!({"functionCall": {"name": "f", "args": {"a": t}}}))),
            ("code", &|t| part(json!({"executableCode": {"code": t}}))),
            ("its result", &|t| part(json!({"codeExecutionResult": {"output": t}}))),
        ],
    );
}

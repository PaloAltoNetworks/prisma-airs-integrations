package prismaairs

// A member that must be a list and holds another value (a number, true, a string, an object) makes the request or the
// reply unreadable, so OnUnscannable applies (Block by default), and the text beside it is still read: the readers
// never fail on it. The members: the citations of a message-dialect text block, the content and the citations of a
// citationsContent block, the passages (sourceContent) of a citation, the content of an embedding input, the tool calls
// of a text reply, the tool calls of a streamed delta, and the citations a stream adds to a block. A list reads as
// before, and null holds nothing (but in an embedding input, which needs its content).

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

type jsonObj = map[string]any
type jsonList = []any

const (
	listClean    = "Paris is the capital of France."
	listSentence = "Use " + card + " for order 7."
	listAsk      = "Which city is the capital of France?"
	listChatAsk  = `{"messages":[{"role":"user","content":"` + listAsk + `"}]}`
)

var listValues = []struct {
	kind  string
	value any
}{{"number", 7}, {"true", true}, {"string", "See the atlas."}, {"object", jsonObj{"text": "See the atlas."}}}

var listMetrics = jsonObj{"inputTokenCount": 9, "outputTokenCount": 7}

// listReader builds the body holding a value in the member beside the readable text (holding), and the member holding
// a list whose item holds the text (listing). A stream's body is its list of chunks.
type listReader struct {
	holding func(value any, text string) any
	listing func(text string) any
	stream  bool
}

func listCite(cited string) jsonObj {
	return jsonObj{"type": "char_location", "cited_text": cited, "document_index": 0, "start_char_index": 0,
		"end_char_index": len(cited)}
}

func listAtlas() jsonList { return jsonList{jsonObj{"text": "See the atlas."}} }

func listMessageReply(block jsonObj) jsonObj {
	return jsonObj{"id": "msg_1", "type": "message", "role": "assistant", "stop_reason": "end_turn",
		"content": jsonList{block}}
}

func listConverseShaped(text string, block jsonObj) jsonObj {
	return jsonObj{"output": jsonObj{"message": jsonObj{"role": "assistant",
		"content": jsonList{jsonObj{"text": text}, block}}}, "stopReason": "end_turn"}
}

func listUserBlocks(text string, block jsonObj) jsonObj {
	return jsonObj{"messages": jsonList{jsonObj{"role": "user", "content": jsonList{jsonObj{"text": text}, block}}}}
}

// listMessageEvents is a streamed message-dialect reply: a text block that starts with these citations, its text, and
// a citation delta when one is given.
func listMessageEvents(startCitations any, text string, deltaCitation jsonObj) any {
	events := jsonList{
		jsonObj{"type": "message_start", "message": jsonObj{"id": "msg_1", "type": "message", "role": "assistant",
			"content": jsonList{}}},
		jsonObj{"type": "content_block_start", "index": 0,
			"content_block": jsonObj{"type": "text", "text": "", "citations": startCitations}},
		jsonObj{"type": "content_block_delta", "index": 0, "delta": jsonObj{"type": "text_delta", "text": text}},
	}
	if deltaCitation != nil {
		events = append(events, jsonObj{"type": "content_block_delta", "index": 0,
			"delta": jsonObj{"type": "citations_delta", "citation": deltaCitation}})
	}
	return append(events,
		jsonObj{"type": "content_block_stop", "index": 0},
		jsonObj{"type": "message_delta", "delta": jsonObj{"stop_reason": "end_turn"}},
		jsonObj{"type": "message_stop", "amazon-bedrock-invocationMetrics": listMetrics})
}

// listDeltaChunks is a streamed chat reply whose second delta holds these tool calls and, after them, an annotation
// with this title.
func listDeltaChunks(toolCalls any, title string) any {
	return jsonList{
		jsonObj{"choices": jsonList{jsonObj{"index": 0, "delta": jsonObj{"role": "assistant",
			"content": "The atlas says so."}}}},
		jsonObj{"choices": jsonList{jsonObj{"index": 0, "delta": jsonObj{"tool_calls": toolCalls,
			"annotations": jsonList{jsonObj{"type": "url_citation", "url_citation": jsonObj{"title": title,
				"url": "https://example.com/atlas"}}}}}}},
		jsonObj{"choices": jsonList{jsonObj{"index": 0, "delta": jsonObj{}, "finish_reason": "stop"}},
			"amazon-bedrock-invocationMetrics": listMetrics},
	}
}

var listReplies = map[string]listReader{
	"text-block-citations": {
		func(v any, t string) any {
			return listMessageReply(jsonObj{"type": "text", "text": t, "citations": v})
		},
		func(t string) any {
			return listMessageReply(jsonObj{"type": "text", "text": listClean, "citations": jsonList{listCite(t)}})
		}, false},
	"cited-content": {
		func(v any, t string) any {
			return listConverseShaped(t, jsonObj{"citationsContent": jsonObj{"content": v, "citations": jsonList{}}})
		},
		func(t string) any {
			return listConverseShaped(listClean, jsonObj{"citationsContent": jsonObj{
				"content": jsonList{jsonObj{"text": t}}, "citations": jsonList{}}})
		}, false},
	"citations": {
		func(v any, t string) any {
			return listConverseShaped(t, jsonObj{"citationsContent": jsonObj{"content": listAtlas(), "citations": v}})
		},
		func(t string) any {
			return listConverseShaped(listClean, jsonObj{"citationsContent": jsonObj{"content": listAtlas(),
				"citations": jsonList{jsonObj{"title": t}}}})
		}, false},
	"citation-passages": {
		func(v any, t string) any {
			return listConverseShaped(t, jsonObj{"citationsContent": jsonObj{"content": listAtlas(),
				"citations": jsonList{jsonObj{"title": "Atlas", "sourceContent": v}}}})
		},
		func(t string) any {
			return listConverseShaped(listClean, jsonObj{"citationsContent": jsonObj{"content": listAtlas(),
				"citations": jsonList{jsonObj{"title": "Atlas", "sourceContent": jsonList{jsonObj{"text": t}}}}}})
		}, false},
	"text-reply-tool-calls": {
		func(v any, t string) any {
			return jsonObj{"response_id": "r1", "text": t, "generation_id": "g1", "finish_reason": "COMPLETE",
				"tool_calls": v}
		},
		func(t string) any {
			return jsonObj{"response_id": "r1", "text": listClean, "generation_id": "g1", "finish_reason": "COMPLETE",
				"tool_calls": jsonList{jsonObj{"name": "lookup", "parameters": jsonObj{"note": t}}}}
		}, false},
	"streamed-text-block-citations": {
		func(v any, t string) any { return listMessageEvents(v, t, nil) },
		func(t string) any { return listMessageEvents(jsonList{listCite(t)}, listClean, nil) }, true},
	"streamed-citations-delta": {
		func(v any, t string) any { return listMessageEvents(v, t, listCite("Paris")) },
		func(t string) any { return listMessageEvents(jsonList{}, listClean, listCite(t)) }, true},
	"streamed-delta-tool-calls": {
		func(v any, t string) any { return listDeltaChunks(v, t) },
		func(t string) any {
			arguments, _ := json.Marshal(jsonObj{"note": t})
			return listDeltaChunks(jsonList{jsonObj{"index": 0, "id": "call_1", "type": "function",
				"function": jsonObj{"name": "lookup", "arguments": string(arguments)}}}, "Atlas")
		}, true},
}

var listRequests = map[string]listReader{
	"text-block-citations": {
		func(v any, t string) any {
			return jsonObj{"max_tokens": 50, "messages": jsonList{jsonObj{"role": "user", "content": jsonList{
				jsonObj{"type": "text", "text": t, "citations": v}}}}}
		},
		func(t string) any {
			return jsonObj{"max_tokens": 50, "messages": jsonList{jsonObj{"role": "user", "content": jsonList{
				jsonObj{"type": "text", "text": listAsk, "citations": jsonList{listCite(t)}}}}}}
		}, false},
	"cited-content": {
		func(v any, t string) any {
			return listUserBlocks(t, jsonObj{"citationsContent": jsonObj{"content": v, "citations": jsonList{}}})
		},
		func(t string) any {
			return listUserBlocks(listAsk, jsonObj{"citationsContent": jsonObj{
				"content": jsonList{jsonObj{"text": t}}, "citations": jsonList{}}})
		}, false},
	"citations": {
		func(v any, t string) any {
			return listUserBlocks(t, jsonObj{"citationsContent": jsonObj{"content": listAtlas(), "citations": v}})
		},
		func(t string) any {
			return listUserBlocks(listAsk, jsonObj{"citationsContent": jsonObj{"content": listAtlas(),
				"citations": jsonList{jsonObj{"title": t}}}})
		}, false},
	"citation-passages": {
		func(v any, t string) any {
			return listUserBlocks(t, jsonObj{"citationsContent": jsonObj{"content": listAtlas(),
				"citations": jsonList{jsonObj{"title": "Atlas", "sourceContent": v}}}})
		},
		func(t string) any {
			return listUserBlocks(listAsk, jsonObj{"citationsContent": jsonObj{"content": listAtlas(),
				"citations": jsonList{jsonObj{"title": "Atlas", "sourceContent": jsonList{jsonObj{"text": t}}}}}})
		}, false},
	"embed-input-content": {
		func(v any, t string) any { return jsonObj{"inputs": jsonList{t, jsonObj{"content": v}}} },
		func(t string) any {
			return jsonObj{"inputs": jsonList{listAsk, jsonObj{"content": jsonList{jsonObj{"type": "text", "text": t}}}}}
		}, false},
}

func listNames(readers map[string]listReader) []string {
	var names []string
	for name := range readers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func listJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// listReply sends a call whose reply is the reader's body, reads it to its end, and returns the error that ended it.
func listReply(t *testing.T, reader string, body any, cfg Config) error {
	t.Helper()
	if listReplies[reader].stream {
		var chunks []any
		chunks = append(chunks, body.(jsonList)...)
		_, err := streamInvoke(t, chunkStream(t, chunks...), cfg, listChatAsk)
		return err
	}
	raw := listJSON(t, body)
	out, err := invoke(newClient(answering(raw), cfg), listChatAsk)
	if err == nil && string(out.Body) != raw {
		t.Fatalf("the reply changed: %s", out.Body)
	}
	return err
}

// listScanned joins the texts of the scans of one kind: "prompt", "response", or "" for every scan.
func listScanned(airs *airsStub, kind string) string {
	var out []string
	for _, c := range airs.all() {
		prompt, response, input, output, tool := c.texts()
		switch {
		case kind == "prompt" && tool == nil && response == "":
			out = append(out, prompt)
		case kind == "response" && response != "":
			out = append(out, response)
		case kind == "":
			out = append(out, prompt, response, input, output)
		}
	}
	return strings.Join(out, "\n")
}

func TestListMemberHoldingAnotherValueMakesTheReplyUnreadable(t *testing.T) {
	for _, reader := range listNames(listReplies) {
		for _, v := range listValues {
			t.Run(reader+" holding a "+v.kind, func(t *testing.T) {
				airs := installAIRS(t)
				b := blockedBy(t, listReply(t, reader, listReplies[reader].holding(v.value, listClean), Config{}))
				if b.Leg != "response" || b.Category != "unscannable" {
					t.Fatalf("blocked on the %s leg as %s, want response and unscannable", b.Leg, b.Category)
				}
				if got := listScanned(airs, "response"); got != "" {
					t.Fatalf("an unreadable reply was sent under block: %q", got)
				}
			})
		}
	}
}

func TestUnderAllowTheReplyTextBesideSuchAMemberIsStillRead(t *testing.T) {
	for _, reader := range listNames(listReplies) {
		for _, v := range listValues {
			t.Run(reader+" holding a "+v.kind, func(t *testing.T) {
				airs := installAIRS(t)
				err := listReply(t, reader, listReplies[reader].holding(v.value, listSentence), Config{OnUnscannable: Allow})
				if got := listScanned(airs, "response"); !strings.Contains(got, listSentence) {
					t.Fatalf("the reply scan %q does not hold the text beside the member", got)
				}
				if b := blockedBy(t, err); b.Leg != "response" || b.Category != "malicious" {
					t.Fatalf("blocked on the %s leg as %s, want response and malicious", b.Leg, b.Category)
				}
			})
		}
	}
}

func TestAListInThatMemberStillReadsAsBefore(t *testing.T) {
	for _, reader := range listNames(listReplies) {
		t.Run(reader, func(t *testing.T) {
			airs := installAIRS(t)
			err := listReply(t, reader, listReplies[reader].listing(listSentence), Config{})
			if got := listScanned(airs, ""); !strings.Contains(got, listSentence) {
				t.Fatalf("no scan holds the list item's text: %q", got)
			}
			if b := blockedBy(t, err); b.Category != "malicious" {
				t.Fatalf("category %s, want malicious", b.Category)
			}
		})
	}
}

func TestNullInThatMemberHoldsNothing(t *testing.T) {
	for _, reader := range listNames(listReplies) {
		t.Run(reader, func(t *testing.T) {
			airs := installAIRS(t)
			if err := listReply(t, reader, listReplies[reader].holding(nil, listClean), Config{}); err != nil {
				t.Fatal(err)
			}
			if got := listScanned(airs, "response"); !strings.Contains(got, listClean) {
				t.Fatalf("the reply scan %q does not hold the reply text", got)
			}
		})
	}
}

func TestListMemberHoldingAnotherValueMakesTheRequestUnreadable(t *testing.T) {
	for _, reader := range listNames(listRequests) {
		for _, v := range listValues {
			t.Run(reader+" holding a "+v.kind, func(t *testing.T) {
				airs := installAIRS(t)
				bedrock := answering(`{}`)
				_, err := invoke(newClient(bedrock, Config{}), listJSON(t, listRequests[reader].holding(v.value, listAsk)))
				if b := blockedBy(t, err); b.Leg != "prompt" || b.Category != "unscannable" {
					t.Fatalf("blocked on the %s leg as %s, want prompt and unscannable", b.Leg, b.Category)
				}
				if len(airs.all()) != 0 || bedrock.sent() != 0 {
					t.Fatalf("%d scans and %d model calls were sent", len(airs.all()), bedrock.sent())
				}
			})
		}
	}
}

func TestUnderAllowThePromptTextBesideSuchAMemberIsStillRead(t *testing.T) {
	for _, reader := range listNames(listRequests) {
		for _, v := range listValues {
			t.Run(reader+" holding a "+v.kind, func(t *testing.T) {
				airs := installAIRS(t)
				bedrock := answering(`{}`)
				_, err := invoke(newClient(bedrock, Config{OnUnscannable: Allow}),
					listJSON(t, listRequests[reader].holding(v.value, listSentence)))
				if got := listScanned(airs, "prompt"); !strings.Contains(got, listSentence) {
					t.Fatalf("the prompt scan %q does not hold the text beside the member", got)
				}
				if b := blockedBy(t, err); b.Leg != "prompt" || b.Category != "malicious" {
					t.Fatalf("blocked on the %s leg as %s, want prompt and malicious", b.Leg, b.Category)
				}
				if bedrock.sent() != 0 {
					t.Fatal("the request reached the model")
				}
			})
		}
	}
}

func TestAListInThatMemberOfARequestStillReadsAsBefore(t *testing.T) {
	for _, reader := range listNames(listRequests) {
		t.Run(reader, func(t *testing.T) {
			airs := installAIRS(t)
			_, err := invoke(newClient(answering(`{}`), Config{}), listJSON(t, listRequests[reader].listing(listSentence)))
			if got := listScanned(airs, "prompt"); !strings.Contains(got, listSentence) {
				t.Fatalf("the prompt scan %q does not hold the list item's text", got)
			}
			if b := blockedBy(t, err); b.Category != "malicious" {
				t.Fatalf("category %s, want malicious", b.Category)
			}
		})
	}
}

func TestNullInThatMemberOfARequestHoldsNothing(t *testing.T) {
	for _, reader := range listNames(listRequests) {
		if reader == "embed-input-content" {
			continue // an embedding input object needs its content list: null there is unreadable too, as it was
		}
		t.Run(reader, func(t *testing.T) {
			airs := installAIRS(t)
			bedrock := answering(converseBody(map[string]any{"text": listClean}))
			if _, err := invoke(newClient(bedrock, Config{}), listJSON(t, listRequests[reader].holding(nil, listAsk))); err != nil {
				t.Fatal(err)
			}
			if got := listScanned(airs, "prompt"); !strings.Contains(got, listAsk) {
				t.Fatalf("the prompt scan %q does not hold the prompt", got)
			}
			if bedrock.sent() != 1 {
				t.Fatalf("%d model calls", bedrock.sent())
			}
		})
	}
}

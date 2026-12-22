package prismaairs

// A streamed reply whose member holds a value of another type than the member takes makes the reply unreadable, so
// OnUnscannable applies (Block by default), and the rest of the stream is still read: the stream assemblers never fail
// on such a value and never drop it unseen. The members: the text or the thinking a block starts with when deltas
// follow, a Converse-shaped reasoning delta's text, a streamed tool call's or function call's name, a delta's
// annotations, a text stream's tool calls, a delta's function call, a tool call's function, and a text stream's
// outputs. A proper value reads as before, and null holds nothing. Tool-call arguments streamed as a JSON value are read
// as the reply not streamed reads them; a block whose index is not a number makes the reply unreadable, and the other
// blocks are still read; a choice, tool call or output whose index is a list or an object is read under its position.

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

const (
	valuesClean    = "Paris is the capital of France."
	valuesSentence = "Use " + card + " for order 7."
	valuesChatAsk  = `{"messages":[{"role":"user","content":"Which city is the capital of France?"}]}`
)

type namedValue struct {
	kind  string
	value any
}

// A member that takes a string holds a number, true, a list or an object; one that takes a list holds a number, true,
// a string or an object; one that takes an object holds a number, true, a string or a list.
var (
	stringValues = []namedValue{{"number", 7}, {"true", true}, {"list", jsonList{"See the atlas."}},
		{"object", jsonObj{"text": "See the atlas."}}}
	valuesOfLists = []namedValue{{"number", 7}, {"true", true}, {"string", "See the atlas."},
		{"object", jsonObj{"text": "See the atlas."}}}
	objectValues = []namedValue{{"number", 7}, {"true", true}, {"string", "See the atlas."},
		{"list", jsonList{"See the atlas."}}}
)

func valuesMetrics(chunk jsonObj) jsonObj {
	chunk["amazon-bedrock-invocationMetrics"] = listMetrics
	return chunk
}

func valuesMessageStart() jsonObj {
	return jsonObj{"type": "message_start", "message": jsonObj{"id": "msg_1", "type": "message", "role": "assistant",
		"content": jsonList{}}}
}

func valuesMessageEnd() jsonList {
	return jsonList{jsonObj{"type": "message_delta", "delta": jsonObj{"stop_reason": "end_turn"}},
		valuesMetrics(jsonObj{"type": "message_stop"})}
}

// valuesStarted is a streamed message-dialect reply of one block: its start, its deltas, its stop.
func valuesStarted(block jsonObj, deltas ...jsonObj) jsonList {
	chunks := jsonList{valuesMessageStart(), jsonObj{"type": "content_block_start", "index": 0, "content_block": block}}
	for _, d := range deltas {
		chunks = append(chunks, jsonObj{"type": "content_block_delta", "index": 0, "delta": d})
	}
	chunks = append(chunks, jsonObj{"type": "content_block_stop", "index": 0})
	return append(chunks, valuesMessageEnd()...)
}

// valuesReasoned is Converse-shaped chunks: a reasoning delta, then a text block.
func valuesReasoned(reasoning jsonObj, text string) jsonList {
	return jsonList{
		jsonObj{"messageStart": jsonObj{"role": "assistant"}},
		jsonObj{"contentBlockDelta": jsonObj{"contentBlockIndex": 0, "delta": jsonObj{"reasoningContent": reasoning}}},
		jsonObj{"contentBlockStop": jsonObj{"contentBlockIndex": 0}},
		jsonObj{"contentBlockDelta": jsonObj{"contentBlockIndex": 1, "delta": jsonObj{"text": text}}},
		jsonObj{"contentBlockStop": jsonObj{"contentBlockIndex": 1}},
		valuesMetrics(jsonObj{"messageStop": jsonObj{"stopReason": "end_turn"}}),
	}
}

// valuesChat is chat-completions chunks: each delta given, then the finish.
func valuesChat(finish string, deltas ...jsonObj) jsonList {
	var chunks jsonList
	for _, d := range deltas {
		chunks = append(chunks, jsonObj{"choices": jsonList{jsonObj{"index": 0, "delta": d}}})
	}
	return append(chunks, valuesMetrics(jsonObj{"choices": jsonList{jsonObj{"index": 0, "delta": jsonObj{},
		"finish_reason": finish}}}))
}

func valuesSaid(text string) jsonObj { return jsonObj{"role": "assistant", "content": text} }

func valuesToolCall(function any) jsonObj {
	return jsonObj{"tool_calls": jsonList{jsonObj{"index": 0, "id": "call_1", "type": "function", "function": function}}}
}

func valuesNote(text string) string {
	raw, _ := json.Marshal(jsonObj{"note": text})
	return string(raw)
}

// valuesTextTools is a text stream: a text event, then a tool-calls event that holds these tool calls, then the end.
func valuesTextTools(toolCalls any, text string) jsonList {
	return jsonList{
		jsonObj{"is_finished": false, "event_type": "text-generation", "text": text},
		jsonObj{"is_finished": false, "event_type": "tool-calls-generation", "text": "", "tool_calls": toolCalls},
		valuesMetrics(jsonObj{"is_finished": true, "event_type": "stream-end", "finish_reason": "COMPLETE"}),
	}
}

func valuesOutputs(items ...any) jsonList {
	var chunks jsonList
	for _, item := range items {
		chunks = append(chunks, jsonObj{"outputs": jsonList{item}})
	}
	return append(chunks, valuesMetrics(jsonObj{"outputs": jsonList{jsonObj{"text": "", "stop_reason": "stop"}}}))
}

// valuesReader builds the stream holding a value in the member beside the readable text (holding), the same member
// holding a proper value that carries the text (proper), and says whether null holds nothing there.
type valuesReader struct {
	values           []namedValue
	holding          func(v any, text string) jsonList
	proper           func(text string) jsonList
	nullHoldsNothing bool
}

var valuesReaders = map[string]valuesReader{
	"start-text": {stringValues,
		func(v any, t string) jsonList {
			return valuesStarted(jsonObj{"type": "text", "text": v}, jsonObj{"type": "text_delta", "text": t})
		},
		func(t string) jsonList {
			return valuesStarted(jsonObj{"type": "text", "text": "Here: "}, jsonObj{"type": "text_delta", "text": t})
		}, true},
	"start-thinking": {stringValues,
		func(v any, t string) jsonList {
			return valuesStarted(jsonObj{"type": "thinking", "thinking": v},
				jsonObj{"type": "thinking_delta", "thinking": t},
				jsonObj{"type": "signature_delta", "signature": "c2lnbmF0dXJl"})
		},
		func(t string) jsonList {
			return valuesStarted(jsonObj{"type": "thinking", "thinking": "Let me see. "},
				jsonObj{"type": "thinking_delta", "thinking": t})
		}, true},
	"converse-reasoning-text": {stringValues,
		func(v any, t string) jsonList { return valuesReasoned(jsonObj{"text": v}, t) },
		func(t string) jsonList { return valuesReasoned(jsonObj{"text": t}, valuesClean) }, true},
	"tool-call-name": {stringValues,
		func(v any, t string) jsonList {
			return valuesChat("tool_calls", valuesSaid(t),
				valuesToolCall(jsonObj{"name": v, "arguments": valuesNote("atlas")}))
		},
		func(t string) jsonList {
			return valuesChat("tool_calls", valuesSaid(valuesClean),
				valuesToolCall(jsonObj{"name": "lookup", "arguments": valuesNote(t)}))
		}, true},
	"function-call-name": {stringValues,
		func(v any, t string) jsonList {
			return valuesChat("function_call", valuesSaid(t),
				jsonObj{"function_call": jsonObj{"name": v, "arguments": valuesNote("atlas")}})
		},
		func(t string) jsonList {
			return valuesChat("function_call", valuesSaid(valuesClean),
				jsonObj{"function_call": jsonObj{"name": "lookup", "arguments": valuesNote(t)}})
		}, true},
	"delta-annotations": {valuesOfLists,
		func(v any, t string) jsonList { return valuesChat("stop", valuesSaid(t), jsonObj{"annotations": v}) },
		func(t string) jsonList {
			return valuesChat("stop", valuesSaid(valuesClean), jsonObj{"annotations": jsonList{jsonObj{
				"type": "url_citation", "url_citation": jsonObj{"title": t, "url": "https://example.com/atlas"}}}})
		}, true},
	"text-stream-tool-calls": {valuesOfLists,
		func(v any, t string) jsonList { return valuesTextTools(v, t) },
		func(t string) jsonList {
			return valuesTextTools(jsonList{jsonObj{"name": "lookup", "parameters": jsonObj{"note": t}}}, valuesClean)
		}, true},
	"delta-function-call": {objectValues,
		func(v any, t string) jsonList {
			return valuesChat("function_call", valuesSaid(t), jsonObj{"function_call": v})
		},
		func(t string) jsonList {
			return valuesChat("function_call", valuesSaid(valuesClean),
				jsonObj{"function_call": jsonObj{"name": "lookup", "arguments": valuesNote(t)}})
		}, true},
	// A tool call's function that is absent or null is unreadable in some of the hooks, as it was: no null case.
	"tool-call-function": {objectValues,
		func(v any, t string) jsonList { return valuesChat("tool_calls", valuesSaid(t), valuesToolCall(v)) },
		func(t string) jsonList {
			return valuesChat("tool_calls", valuesSaid(valuesClean),
				valuesToolCall(jsonObj{"name": "lookup", "arguments": valuesNote(t)}))
		}, false},
	"streamed-output-text": {stringValues,
		func(v any, t string) jsonList {
			return valuesOutputs(jsonObj{"text": t, "stop_reason": nil}, jsonObj{"text": v, "stop_reason": nil})
		},
		func(t string) jsonList {
			return valuesOutputs(jsonObj{"text": "Here: ", "stop_reason": nil}, jsonObj{"text": t, "stop_reason": nil})
		}, false},
	"streamed-output-item": {objectValues,
		func(v any, t string) jsonList { return valuesOutputs(jsonObj{"text": t, "stop_reason": nil}, v) },
		func(t string) jsonList {
			return valuesOutputs(jsonObj{"text": "Here: ", "stop_reason": nil}, jsonObj{"text": t})
		}, false},
}

func valuesReaderNames() []string {
	var names []string
	for name := range valuesReaders {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func valuesStream(t *testing.T, chunks jsonList, cfg Config) error {
	t.Helper()
	_, err := streamInvoke(t, chunkStream(t, chunks...), cfg, valuesChatAsk)
	return err
}

func TestStreamedMemberHoldingAValueOfAnotherTypeMakesTheReplyUnreadable(t *testing.T) {
	for _, reader := range valuesReaderNames() {
		for _, v := range valuesReaders[reader].values {
			t.Run(reader+" holding a "+v.kind, func(t *testing.T) {
				airs := installAIRS(t)
				b := blockedBy(t, valuesStream(t, valuesReaders[reader].holding(v.value, valuesClean), Config{}))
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

func TestUnderAllowTheRestOfSuchAStreamIsStillRead(t *testing.T) {
	for _, reader := range valuesReaderNames() {
		for _, v := range valuesReaders[reader].values {
			t.Run(reader+" holding a "+v.kind, func(t *testing.T) {
				airs := installAIRS(t)
				err := valuesStream(t, valuesReaders[reader].holding(v.value, valuesSentence), Config{OnUnscannable: Allow})
				if got := listScanned(airs, "response"); !strings.Contains(got, valuesSentence) {
					t.Fatalf("the reply scan %q does not hold the rest of the stream", got)
				}
				if b := blockedBy(t, err); b.Category != "malicious" {
					t.Fatalf("category %s, want malicious", b.Category)
				}
			})
		}
	}
}

func TestAProperValueInThatStreamedMemberStillReadsAsBefore(t *testing.T) {
	for _, reader := range valuesReaderNames() {
		t.Run(reader, func(t *testing.T) {
			airs := installAIRS(t)
			err := valuesStream(t, valuesReaders[reader].proper(valuesSentence), Config{})
			if got := listScanned(airs, "response"); !strings.Contains(got, valuesSentence) {
				t.Fatalf("the reply scan %q does not hold the text", got)
			}
			if b := blockedBy(t, err); b.Category != "malicious" {
				t.Fatalf("category %s, want malicious", b.Category)
			}
		})
	}
}

func TestNullInThatStreamedMemberHoldsNothing(t *testing.T) {
	for _, reader := range valuesReaderNames() {
		if !valuesReaders[reader].nullHoldsNothing {
			continue
		}
		t.Run(reader, func(t *testing.T) {
			airs := installAIRS(t)
			if err := valuesStream(t, valuesReaders[reader].holding(nil, valuesClean), Config{}); err != nil {
				t.Fatal(err)
			}
			if got := listScanned(airs, "response"); !strings.Contains(got, valuesClean) {
				t.Fatalf("the reply scan %q does not hold the reply text", got)
			}
		})
	}
}

func TestAReasoningDeltaMemberTheHookDoesNotKnowMakesTheReplyUnreadableAndTheRestIsRead(t *testing.T) {
	airs := installAIRS(t)
	reasoning := jsonObj{"text": "Thinking.", "summary": "See the atlas."}
	if b := blockedBy(t, valuesStream(t, valuesReasoned(reasoning, valuesClean), Config{})); b.Category != "unscannable" {
		t.Fatalf("category %s, want unscannable", b.Category)
	}
	err := valuesStream(t, valuesReasoned(reasoning, valuesSentence), Config{OnUnscannable: Allow})
	if got := listScanned(airs, "response"); !strings.Contains(got, valuesSentence) {
		t.Fatalf("the reply scan %q does not hold the text block", got)
	}
	if b := blockedBy(t, err); b.Category != "malicious" {
		t.Fatalf("category %s, want malicious", b.Category)
	}
}

func TestAReasoningDeltaWithASignatureOrRedactedContentStaysReadable(t *testing.T) {
	airs := installAIRS(t)
	chunks := valuesReasoned(jsonObj{"text": "Thinking.", "signature": "c2lnbmF0dXJl"}, valuesClean)
	chunks = append(chunks[:2], append(jsonList{jsonObj{"contentBlockDelta": jsonObj{"contentBlockIndex": 0,
		"delta": jsonObj{"reasoningContent": jsonObj{"redactedContent": "cmVkYWN0ZWQ="}}}}}, chunks[2:]...)...)
	if err := valuesStream(t, chunks, Config{}); err != nil {
		t.Fatal(err)
	}
	if got := listScanned(airs, "response"); got != "Thinking.\n"+valuesClean {
		t.Fatalf("the reply scan is %q", got)
	}
}

// valuesArgumentChunks is a chat stream whose tool call (or function call) streams these argument pieces, one delta
// each; the first delta names the tool.
func valuesArgumentChunks(where string, pieces ...any) jsonList {
	deltas := []jsonObj{valuesSaid(valuesClean)}
	for i, piece := range pieces {
		fn := jsonObj{"arguments": piece}
		if i == 0 {
			fn["name"] = "lookup"
		}
		if where == "tool call" {
			deltas = append(deltas, valuesToolCall(fn))
		} else {
			deltas = append(deltas, jsonObj{"function_call": fn})
		}
	}
	if where == "tool call" {
		return valuesChat("tool_calls", deltas...)
	}
	return valuesChat("function_call", deltas...)
}

func TestStreamedArgumentsThatAreAJSONValueAreReadAsTheReplyNotStreamedReadsThem(t *testing.T) {
	arguments := map[string][]any{
		"object":            {jsonObj{"note": valuesSentence}},
		"list":              {jsonList{valuesSentence}},
		"text then a value": {valuesNote(valuesSentence), jsonObj{"more": 1}},
		"a value then text": {jsonObj{"note": valuesSentence}, "and the rest"},
	}
	for _, where := range []string{"tool call", "function call"} {
		for name, pieces := range arguments {
			t.Run(where+" "+name, func(t *testing.T) {
				airs := installAIRS(t)
				err := valuesStream(t, valuesArgumentChunks(where, pieces...), Config{})
				if got := listScanned(airs, "response"); !strings.Contains(got, valuesSentence) {
					t.Fatalf("the reply scan %q does not hold the arguments", got)
				}
				if b := blockedBy(t, err); b.Category != "malicious" {
					t.Fatalf("category %s, want malicious", b.Category)
				}
			})
		}
	}
}

func TestArgumentsStreamedAsOneJSONValueScanTheToolCallLikeTheSameReplyNotStreamed(t *testing.T) {
	airs := installAIRS(t)
	whole := listJSON(t, jsonObj{"choices": jsonList{jsonObj{"index": 0, "message": jsonObj{"role": "assistant",
		"content": valuesClean, "tool_calls": jsonList{jsonObj{"id": "call_1", "type": "function",
			"function": jsonObj{"name": "lookup", "arguments": jsonObj{"note": "atlas"}}}}},
		"finish_reason": "tool_calls"}}})
	if _, err := invoke(newClient(answering(whole), Config{}), valuesChatAsk); err != nil {
		t.Fatal(err)
	}
	reply, tools := listScanned(airs, "response"), valuesToolInputs(airs)
	airs = installAIRS(t)
	if err := valuesStream(t, valuesArgumentChunks("tool call", jsonObj{"note": "atlas"}), Config{}); err != nil {
		t.Fatal(err)
	}
	if got := listScanned(airs, "response"); got != reply {
		t.Fatalf("the streamed reply scan %q, the reply not streamed %q", got, reply)
	}
	if got := valuesToolInputs(airs); strings.Join(got, "\n") != strings.Join(tools, "\n") {
		t.Fatalf("the streamed tool events %q, the reply not streamed %q", got, tools)
	}
}

func valuesToolInputs(airs *airsStub) []string {
	var out []string
	for _, c := range airs.all() {
		if _, _, input, _, tool := c.texts(); tool != nil {
			out = append(out, input)
		}
	}
	return out
}

// valuesTwoBlocks is two text blocks of a message-dialect stream, the second under this index.
func valuesTwoBlocks(index any) jsonList {
	chunks := jsonList{valuesMessageStart(),
		jsonObj{"type": "content_block_start", "index": 0, "content_block": jsonObj{"type": "text", "text": ""}},
		jsonObj{"type": "content_block_delta", "index": 0, "delta": jsonObj{"type": "text_delta", "text": valuesSentence}},
		jsonObj{"type": "content_block_stop", "index": 0},
		jsonObj{"type": "content_block_start", "index": index, "content_block": jsonObj{"type": "text", "text": ""}},
		jsonObj{"type": "content_block_delta", "index": index, "delta": jsonObj{"type": "text_delta",
			"text": "See the atlas."}},
		jsonObj{"type": "content_block_stop", "index": index},
	}
	return append(chunks, valuesMessageEnd()...)
}

func TestABlockWhoseIndexIsNotANumberMakesTheReplyUnreadableAndTheOtherBlocksAreRead(t *testing.T) {
	for _, v := range []namedValue{{"string", "1"}, {"object", jsonObj{"valueOf": 1, "toString": 1}}, {"list", jsonList{1}},
		{"true", true}} {
		t.Run(v.kind, func(t *testing.T) {
			airs := installAIRS(t)
			if b := blockedBy(t, valuesStream(t, valuesTwoBlocks(v.value), Config{})); b.Category != "unscannable" {
				t.Fatalf("category %s, want unscannable", b.Category)
			}
			err := valuesStream(t, valuesTwoBlocks(v.value), Config{OnUnscannable: Allow})
			if got := listScanned(airs, "response"); !strings.Contains(got, valuesSentence) {
				t.Fatalf("the reply scan %q does not hold the first block", got)
			}
			if b := blockedBy(t, err); b.Category != "malicious" {
				t.Fatalf("category %s, want malicious", b.Category)
			}
		})
	}
}

func TestAStreamedItemWhoseIndexIsAListOrAnObjectIsReadUnderItsPosition(t *testing.T) {
	for _, where := range []string{"choice", "tool call", "output"} {
		for _, v := range []namedValue{{"list", jsonList{0}}, {"object", jsonObj{"at": 0}}} {
			t.Run(where+" "+v.kind, func(t *testing.T) {
				airs := installAIRS(t)
				var chunks jsonList
				switch where {
				case "choice":
					chunks = jsonList{jsonObj{"choices": jsonList{jsonObj{"index": v.value, "delta": valuesSaid(valuesSentence)}}},
						valuesMetrics(jsonObj{"choices": jsonList{jsonObj{"index": 0, "delta": jsonObj{}, "finish_reason": "stop"}}})}
				case "tool call":
					chunks = valuesChat("tool_calls", valuesSaid("Looking it up."), jsonObj{"tool_calls": jsonList{jsonObj{
						"index": v.value, "id": "call_1", "type": "function",
						"function": jsonObj{"name": "lookup", "arguments": valuesNote(valuesSentence)}}}})
				default:
					chunks = valuesOutputs(jsonObj{"index": v.value, "text": valuesSentence, "stop_reason": nil})
				}
				err := valuesStream(t, chunks, Config{OnUnscannable: Allow})
				if got := listScanned(airs, "response"); !strings.Contains(got, valuesSentence) {
					t.Fatalf("the reply scan %q does not hold the item", got)
				}
				if b := blockedBy(t, err); b.Category != "malicious" {
					t.Fatalf("category %s, want malicious", b.Category)
				}
			})
		}
	}
}

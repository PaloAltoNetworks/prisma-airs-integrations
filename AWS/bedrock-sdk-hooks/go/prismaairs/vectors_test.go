package prismaairs

// Every language-neutral vector in testdata/vectors.json (copied unchanged) runs here: the five reading functions,
// the fitting of metadata values to their limits, and the seat-level rules this hook implements (walkers, history and
// size, verdict combination, the verdict cache, masking). The gateway-only vectors (airs_contents, mask_json,
// tool_decision) belong to another seat; a vector of any other function that has no adapter here fails the test.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

type vector struct {
	ID       string `json:"id"`
	Rule     string `json:"rule"`
	Function string `json:"function"`
	Input    any    `json:"input"`
	Expected any    `json:"expected"`
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out []vector
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// valueOf applies the vectors' one convention: {"$bytes": "<base64>"} is a byte string.
func valueOf(v any) any {
	if m, ok := v.(map[string]any); ok && len(m) == 1 {
		if s, ok := m["$bytes"].(string); ok {
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				panic(err)
			}
			return b
		}
	}
	return v
}

func canonical(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Sprintf("unencodable %T: %v", v, err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func nullable(text string, ok bool) any {
	if !ok {
		return nil
	}
	return text
}

func intIn(m map[string]any, key string, fallback int) int {
	if n, ok := m[key].(json.Number); ok {
		i, err := n.Int64()
		if err == nil {
			return int(i)
		}
	}
	return fallback
}

func strings_(v any) []string {
	var out []string
	for _, s := range v.([]any) {
		out = append(out, s.(string))
	}
	return out
}

// ---------------------------------------------------------------- the reading functions

func runHelper(v vector) (any, bool) {
	switch v.Function {
	case "decode_json_text":
		return decodeJSONText(v.Input.(string)), true
	case "json_text_for_airs":
		text, err := jsonTextForAIRS(v.Input)
		if err != nil {
			return map[string]any{"error": "unreadable"}, true
		}
		return text, true
	case "text_for_airs":
		return nullable(textForAIRS(valueOf(v.Input))), true
	case "read_for_airs":
		in := v.Input.(map[string]any)
		asJSON, _ := in["as_json"].(bool)
		text, ok, unreadable := readForAIRS(valueOf(in["value"]), asJSON)
		return map[string]any{"text": nullable(text, ok), "unreadable": unreadable}, true
	case "chunks":
		in := v.Input.(map[string]any)
		out, err := chunks(in["text"].(string), intIn(in, "limit", chunkChars), intIn(in, "max_urls", maxURLs))
		if err != nil {
			return map[string]any{"error": "invalid"}, true
		}
		list := make([]any, len(out))
		for i, c := range out {
			list[i] = c
		}
		return list, true
	case "fit_field":
		in := v.Input.(map[string]any)
		return fitField(in["value"].(string), intIn(in, "limit", 100)), true
	}
	return nil, false
}

// ---------------------------------------------------------------- the seat rules

// dialects maps this package's dialect names to the vectors' names. The vectors name some dialects after the model
// families that speak them; this package names each dialect after the member that identifies it. The mapping must be
// one to one: the test checks that every name of ours always meets the same vector name, and the other way round.
type dialects struct {
	ours, theirs map[string]string
}

func (d *dialects) agree(t *testing.T, id string, ours, theirs any) {
	o, _ := ours.(string)
	th, _ := theirs.(string)
	os, ts := strings.Split(o, "+"), strings.Split(th, "+")
	if len(os) != len(ts) {
		t.Errorf("%s: dialect %q against %q", id, o, th)
		return
	}
	for i := range os {
		if prev, seen := d.ours[os[i]]; seen && prev != ts[i] {
			t.Errorf("%s: our dialect %q met %q and %q", id, os[i], prev, ts[i])
		}
		if prev, seen := d.theirs[ts[i]]; seen && prev != os[i] {
			t.Errorf("%s: vector dialect %q met %q and %q", id, ts[i], prev, os[i])
		}
		d.ours[os[i]], d.theirs[ts[i]] = ts[i], os[i]
	}
}

func segmentsOut(w walkResult) any {
	if w.skip != "" {
		return map[string]any{"skip": w.skip}
	}
	segs := make([]any, len(w.segments))
	for i, s := range w.segments {
		segs[i] = s.text()
	}
	return map[string]any{"dialect": w.dialect, "segments": segs, "unreadable": w.unreadable}
}

func piecesOut(r replyResult) any {
	if r.skip != "" {
		return map[string]any{"skip": r.skip}
	}
	ps := make([]any, len(r.pieces))
	for i, p := range r.pieces {
		ps[i] = map[string]any{"text": p.text, "maskable": p.maskable}
	}
	return map[string]any{"dialect": r.dialect, "pieces": ps, "unreadable": r.unreadable}
}

func promptSegmentsOf(in map[string]any) walkResult {
	op := in["operation"].(string)
	switch op {
	case "Converse", "ConverseStream":
		return converseRequest(in["body"].(map[string]any))
	case "InvokeModel", "InvokeModelWithResponseStream":
		return invokeRequest([]byte(in["raw"].(string)))
	case "StartAsyncInvoke":
		return asyncRequest(in["body"].(map[string]any)["modelInput"])
	case "InvokeModelWithBidirectionalStream":
		return walkResult{skip: "operation"}
	}
	return walkResult{skip: "untouched"}
}

func responsePiecesOf(in map[string]any) replyResult {
	switch in["operation"].(string) {
	case "ConverseStream", "InvokeModelWithResponseStream":
		return replyResult{skip: "stream"}
	case "StartAsyncInvoke":
		return replyResult{skip: "no-response"}
	case "InvokeModelWithBidirectionalStream":
		return replyResult{skip: "operation"}
	case "Converse":
		return converseReply(in["body"].(map[string]any))
	}
	return invokeReply([]byte(in["raw"].(string)))
}

func runSeat(t *testing.T, v vector, names *dialects) (any, bool) {
	in, _ := v.Input.(map[string]any)
	switch v.Function {
	case "prompt_segments":
		got := promptSegmentsOf(in)
		if exp, ok := v.Expected.(map[string]any); ok && got.skip == "" {
			names.agree(t, v.ID, got.dialect, exp["dialect"])
			got.dialect, _ = exp["dialect"].(string)
		}
		return segmentsOut(got), true
	case "response_pieces":
		got := responsePiecesOf(in)
		if exp, ok := v.Expected.(map[string]any); ok && got.skip == "" {
			names.agree(t, v.ID, got.dialect, exp["dialect"])
			got.dialect, _ = exp["dialect"].(string)
		}
		return piecesOut(got), true
	case "scan_plan":
		var segs []segment
		for _, s := range in["segments"].([]any) {
			segs = append(segs, textSegment(s.(string)))
		}
		if sent, ok := in["sent"].([]any); ok {
			for i, n := range sent {
				k, _ := n.(json.Number).Int64()
				segs[i].sentLen = int(k)
			}
		}
		var cached []bool
		for _, c := range in["cached"].([]any) {
			cached = append(cached, c.(bool))
		}
		p := scanPlan(segs, cached, intIn(in, "limit", chunkChars), maxURLs)
		ch := make([]any, len(p.chunks))
		for i, c := range p.chunks {
			ch[i] = c
		}
		return map[string]any{"chunks": ch, "too_large": p.tooLarge, "context": p.context, "unscannable": p.unscannable}, true
	case "combine":
		var outcomes []scanOutcome
		for _, a := range in["answers"].([]any) {
			m := a.(map[string]any)
			if action, ok := m["action"].(string); ok {
				outcomes = append(outcomes, scanOutcome{verdict: map[string]any{"action": action}, action: action})
			} else {
				outcomes = append(outcomes, scanOutcome{class: m["error"].(string)})
			}
		}
		posture := Block
		if in["on_error"] == "allow" {
			posture = Allow
		}
		decision := "allow"
		if combine(outcomes, posture).block {
			decision = "block"
		}
		return map[string]any{"decision": decision}, true
	case "cache_key":
		return cacheKey(in["api_key"].(string), in["endpoint"].(string), in["profile_name"].(string),
			in["profile_id"].(string), in["kind"].(string), in["text"].(string)), true
	case "cacheable":
		return cacheable(in), true
	case "dlp_only":
		return dlpOnly(in["verdict"].(map[string]any), in["scope"] == "output"), true
	case "mask_text":
		var pieces []maskPiece
		for _, p := range in["pieces"].([]any) {
			m := p.(map[string]any)
			mp := maskPiece{text: m["text"].(string)}
			if src, ok := m["source"].(string); ok {
				mp.source, mp.maskable = src, true
			}
			pieces = append(pieces, mp)
		}
		sources, ok := maskText(pieces, in["masked"].(string))
		if !ok {
			return map[string]any{"outcome": "withhold"}, true
		}
		out := make([]any, len(sources))
		for i, s := range sources {
			if pieces[i].maskable {
				out[i] = s
			}
		}
		return map[string]any{"outcome": "masked", "sources": out}, true
	}
	return nil, false
}

// gatewayOnly names the vector functions of the AgentCore Gateway seat, which this package does not implement.
var gatewayOnly = map[string]bool{"airs_contents": true, "mask_json": true, "tool_decision": true}

func TestVectors(t *testing.T) {
	vectors := loadVectors(t)
	names := map[string]*dialects{}
	ran := map[string]int{}
	for _, v := range vectors {
		if names[v.Function] == nil {
			names[v.Function] = &dialects{ours: map[string]string{}, theirs: map[string]string{}}
		}
		got, ok := runHelper(v)
		if !ok {
			got, ok = runSeat(t, v, names[v.Function])
		}
		if !ok {
			if !gatewayOnly[v.Function] {
				t.Errorf("%s (%s): no adapter for %s", v.ID, v.Rule, v.Function)
			}
			continue
		}
		ran[v.Function]++
		if g, e := canonical(got), canonical(v.Expected); g != e {
			if len(g) > 600 {
				g = g[:600] + "..."
			}
			if len(e) > 600 {
				e = e[:600] + "..."
			}
			t.Errorf("%s (%s, %s)\n got: %s\nwant: %s", v.ID, v.Rule, v.Function, g, e)
		}
	}
	for _, f := range []string{"decode_json_text", "json_text_for_airs", "text_for_airs", "chunks", "read_for_airs",
		"fit_field", "prompt_segments", "response_pieces", "scan_plan", "combine", "cache_key", "cacheable", "dlp_only",
		"mask_text"} {
		if ran[f] == 0 {
			t.Errorf("no %s vector ran", f)
		}
	}
	t.Logf("vectors run: %v", ran)
}

// ---------------------------------------------------------------- the same walkers over the SDK's own types

// The Converse vectors are in the wire shape. Those the SDK's types can hold run again through the real middleware
// stack: the request is built as SDK values, the reply is served to the SDK as JSON. With the unscannable posture on
// Block, an unreadable leg must block as unscannable; otherwise Prisma AIRS must receive exactly the vector's text.
func TestConverseVectorsThroughTheSDK(t *testing.T) {
	names := &dialects{ours: map[string]string{}, theirs: map[string]string{}}
	checked := 0
	for _, v := range loadVectors(t) {
		in, _ := v.Input.(map[string]any)
		exp, _ := v.Expected.(map[string]any)
		if in == nil || exp == nil || in["operation"] != "Converse" || exp["skip"] != nil {
			continue
		}
		body, _ := in["body"].(map[string]any)
		var want string
		var parts []string
		switch v.Function {
		case "prompt_segments":
			typed, ok := typedConverseInput(body)
			if !ok {
				t.Logf("%s: a wire shape the SDK's types cannot hold", v.ID)
				continue
			}
			got := converseRequest(converseRequestTree(typed.System, typed.PromptVariables, typed.Messages))
			names.agree(t, v.ID, got.dialect, exp["dialect"])
			got.dialect = exp["dialect"].(string)
			if g, e := canonical(segmentsOut(got)), canonical(v.Expected); g != e {
				t.Errorf("%s through SDK types\n got: %s\nwant: %s", v.ID, g, e)
			}
			parts = strings_(exp["segments"])
			want = "prompt"
			airs := installAIRS(t)
			bedrock := answering(converseBody(map[string]any{"text": "ok"}))
			typed.ModelId = nil
			_, err := converse(t, newClient(bedrock, Config{ScanResponse: Off, ScanToolCalls: Off}), typed)
			checked += checkThroughSDK(t, v.ID, err, airs, want, parts, exp["unreadable"] == true)
		case "response_pieces":
			for _, p := range exp["pieces"].([]any) {
				parts = append(parts, p.(map[string]any)["text"].(string))
			}
			raw, _ := json.Marshal(body)
			airs := installAIRS(t)
			bedrock := answering(string(raw))
			_, err := converse(t, newClient(bedrock, Config{ScanToolCalls: Off}), &bedrockruntime.ConverseInput{
				Messages: []types.Message{userText("x")}})
			var opErr interface{ Unwrap() error }
			if err != nil && !errors.As(err, new(*BlockedError)) && errors.As(err, &opErr) {
				t.Logf("%s: the SDK itself cannot read this reply: %v", v.ID, err)
				continue
			}
			checked += checkThroughSDK(t, v.ID, err, airs, "response", parts, exp["unreadable"] == true)
		}
	}
	if checked < 20 {
		t.Fatalf("only %d Converse vectors went through the SDK", checked)
	}
	t.Logf("%d Converse vectors went through the SDK", checked)
}

func checkThroughSDK(t *testing.T, id string, err error, airs *airsStub, field string, parts []string, unreadable bool) int {
	t.Helper()
	var blocked *BlockedError
	isBlocked := errors.As(err, &blocked)
	switch {
	case unreadable || len(parts) == 0:
		if !isBlocked || blocked.Category != "unscannable" {
			t.Errorf("%s: want an unscannable block, got %v", id, err)
		}
	case err != nil:
		t.Errorf("%s: %v", id, err)
	default:
		var sent []string
		for _, c := range airs.callsWith(field) {
			if field == "prompt" {
				if _, r, _, _, _ := c.texts(); r != "" {
					continue
				}
			}
			text, _ := c.Contents[0][field].(string)
			sent = append(sent, text)
		}
		if g, w := strings.Join(sent, "|"), strings.Join(parts, "\n"); g != w {
			t.Errorf("%s: AIRS got %q, want %q", id, g, w)
		}
	}
	return 1
}

// ---------------------------------------------------------------- properties of the reading functions

func TestJSONTextForAIRSIsJSONWithTheShapeOfTheValue(t *testing.T) {
	rng := rand.New(rand.NewSource(8))
	for i := 0; i < 400; i++ {
		value := randomValue(rng, 0)
		text, err := jsonTextForAIRS(value)
		if err != nil {
			t.Fatalf("%v: %v", value, err)
		}
		var back any
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if err := dec.Decode(&back); err != nil {
			t.Fatalf("not JSON: %q", text)
		}
		if !sameShape(value, back) {
			t.Fatalf("shape differs: %v / %q", value, text)
		}
	}
}

func randomText(rng *rand.Rand, n int) string {
	alphabet := []string{"a", "b", " ", "\n", "\t", "\"", "\\", "/", "n", "u", "0", "4", "é", "中", "\U0001F600",
		"\x01", "{", "}", "[", "]", ":", ",", "h", "t", "p", "s"}
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(alphabet[rng.Intn(len(alphabet))])
	}
	return b.String()
}

func randomValue(rng *rand.Rand, depth int) any {
	r := rng.Float64()
	switch {
	case depth > 3 || r < 0.4:
		return randomText(rng, rng.Intn(30))
	case r < 0.5:
		return []any{nil, true, false, json.Number("0"), json.Number("-7"), json.Number("4111111111111111")}[rng.Intn(6)]
	case r < 0.75:
		out := []any{}
		for i := rng.Intn(4); i > 0; i-- {
			out = append(out, randomValue(rng, depth+1))
		}
		return out
	}
	out := map[string]any{}
	for i := rng.Intn(4); i > 0; i-- {
		out[randomText(rng, rng.Intn(6))] = randomValue(rng, depth+1)
	}
	return out
}

func sameShape(value, parsed any) bool {
	switch v := value.(type) {
	case map[string]any:
		p, ok := parsed.(map[string]any)
		return ok && len(p) == len(v)
	case []any:
		p, ok := parsed.([]any)
		if !ok || len(p) != len(v) {
			return false
		}
		for i := range v {
			if !sameShape(v[i], p[i]) {
				return false
			}
		}
		return true
	case nil:
		return parsed == nil
	}
	return reflect.TypeOf(value) == reflect.TypeOf(parsed)
}

func TestDecodeJSONTextKeepsJSONInPlace(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	for i := 0; i < 300; i++ {
		raw, _ := json.Marshal(randomValue(rng, 0))
		out := decodeJSONText(string(raw))
		head := out
		if strings.Contains(string(raw), `\`) {
			head = strings.SplitN(out, "\n", 2)[0]
		}
		if !json.Valid([]byte(head)) {
			t.Fatalf("read in place, %q is no longer JSON: %q", raw, head)
		}
	}
}

func TestReadingNeverPanics(t *testing.T) {
	loop := map[string]any{}
	loop["self"] = loop
	deep := any("x")
	for i := 0; i < 2000; i++ {
		deep = []any{deep}
	}
	for name, value := range map[string]any{"holds itself": loop, "2000 deep": deep, "func": func() {}, "chan": make(chan int),
		"not utf-8": []byte{0xff, 0xfe}, "nan": 0.0 / zero(), "map of ints": map[int]string{1: "a"}, "typed slice": []string{"a\nb"}} {
		text, ok, unreadable := readForAIRS(value, true)
		_, _, _ = readForAIRS(value, false)
		if name == "holds itself" || name == "2000 deep" {
			if ok || !unreadable {
				t.Errorf("%s: (%q, %v, %v)", name, text, ok, unreadable)
			}
		}
	}
	if got, _ := textForAIRS([]string{"a\nb"}); got != `["a\n b"]` {
		t.Errorf("typed slice: %q", got)
	}
	if got, _ := textForAIRS(0.0 / zero()); got != "null" {
		t.Errorf("nan: %q", got)
	}
}

func zero() float64 { return 0 }

func TestChunksCoverTheTextWithinTheirLimits(t *testing.T) {
	rng := rand.New(rand.NewSource(10))
	for i := 0; i < 300; i++ {
		text := randomText(rng, 1+rng.Intn(400)) + strings.Repeat(" http://x", rng.Intn(6))
		limit, urls := 1+rng.Intn(59), 1+rng.Intn(3)
		parts, err := chunks(text, limit, urls)
		if err != nil {
			t.Fatal(err)
		}
		covered := strings.Join(parts, "")
		for _, p := range parts {
			if len([]rune(p)) > limit || countURLs([]rune(p)) > urls {
				t.Fatalf("chunk %q over its limits (%d, %d)", p, limit, urls)
			}
		}
		for _, c := range text {
			if !isWhite(c) && !strings.ContainsRune(covered, c) {
				t.Fatalf("%q lost from %q", c, text)
			}
		}
	}
}

// ---------------------------------------------------------------- metadata values and their limits

var hashSuffix = regexp.MustCompile(`~[0-9a-f]{16}$`)

// fitted states on its own how a UTF-8 value longer than limit bytes is sent: its first limit-17 bytes less any
// partial character at their end, "~", and the first 16 hex digits of the SHA-256 of the whole value.
func fitted(value string, limit int) string {
	sum := sha256.Sum256([]byte(value))
	return strings.ToValidUTF8(value[:limit-17], "") + "~" + hex.EncodeToString(sum[:])[:16]
}

func TestFieldLimitsAreTheOnesAIRSAccepts(t *testing.T) {
	if !reflect.DeepEqual(fieldLimits, airsLimits) {
		t.Fatalf("fieldLimits = %v, want %v", fieldLimits, airsLimits)
	}
}

func TestFitFieldKeepsValuesReadableAndDistinct(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	shortened := 0
	for i := 0; i < 3000; i++ {
		value := randomText(rng, rng.Intn(120))
		limit := []int{18, 50, 100, 256}[rng.Intn(4)]
		got := fitField(value, limit)
		if len(value) <= limit {
			if got != value {
				t.Fatalf("%q within %d bytes became %q", value, limit, got)
			}
			continue
		}
		shortened++
		if got != fitted(value, limit) || len(got) > limit || len(got) < limit-3 || !utf8.ValidString(got) {
			t.Fatalf("%q at %d bytes became %q", value, limit, got)
		}
		if fitField(value+"x", limit) == got {
			t.Fatalf("%q and the same with one more character both became %q", value, got)
		}
	}
	if shortened < 500 {
		t.Fatalf("only %d values were long enough to be shortened", shortened)
	}
}

func TestFitFieldCountsBytesThatAreNotUTF8AsTheReplacementCharacterSent(t *testing.T) {
	// The JSON encoder sends each byte that is not UTF-8 as U+FFFD, three bytes long: the limit counts what is sent.
	if got := fitField("a\xffb", 100); got != "a\uFFFDb" {
		t.Fatalf("%q", got)
	}
	if got, want := fitField(strings.Repeat("\xff", 40), 100), fitted(strings.Repeat("\uFFFD", 40), 100); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFitFieldRefusesALimitWithNoRoomForTheSuffix(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a limit of 17 bytes was accepted")
		}
	}()
	fitField("value", 17)
}

// ---------------------------------------------------------------- time grows in step with length

func TestReadingTakesTimeInProportionToTheText(t *testing.T) {
	units := []string{`A`, `\n4`, `\/`, `\`, `\`, `\\n`, `\n\`, `\"`, `\n\u0034`, `\ud800`,
		strings.Repeat(`\`, 300) + "n4", `\n4` + strings.Repeat("a", 510), "AAAA", "AAA ", `AAAA\/`, "data:", "http://a ",
		"\U0001F600"}
	for _, unit := range units {
		n := 1000000 / len(unit)
		for _, wrap := range [][2]string{{"", ""}, {`{"a":"`, `"}`}, {`["`, `"]`}} {
			text := wrap[0] + strings.Repeat(unit, n) + wrap[1]
			start := time.Now()
			decodeJSONText(text)
			textForAIRS(text)
			_, _ = chunks(text, chunkChars, maxURLs)
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("%q x %d in %q: %v", unit[:min(len(unit), 12)], n, wrap[0], d)
			}
		}
		start := time.Now()
		list := make([]any, 2000)
		for i := range list {
			list[i] = unit
		}
		_, _ = jsonTextForAIRS(map[string]any{"a": strings.Repeat(unit, n/2), "b": list})
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("json text of %q: %v", unit[:min(len(unit), 12)], d)
		}
	}
}

// ---------------------------------------------------------------- the verdict cache

func TestVerdictCacheKeepsOnlyCleanAllowsForTenMinutes(t *testing.T) {
	c := newVerdictCache()
	clock := time.Unix(1000, 0)
	c.now = func() time.Time { return clock }
	c.store([]string{"k1"})
	if !c.has("k1") {
		t.Fatal("a stored key is missing")
	}
	clock = clock.Add(599 * time.Second)
	if !c.has("k1") {
		t.Fatal("expired too early")
	}
	clock = clock.Add(2 * time.Second)
	if c.has("k1") {
		t.Fatal("kept past 600 s")
	}
	for i := 0; i < cacheSize+10; i++ {
		c.store([]string{fmt.Sprint(i)})
	}
	if c.has("0") || !c.has(fmt.Sprint(cacheSize+9)) || c.len() != cacheSize {
		t.Fatalf("least recently used not evicted: len=%d", c.len())
	}
}

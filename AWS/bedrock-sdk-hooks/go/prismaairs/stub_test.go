package prismaairs

// Test plumbing shared by every test file: a Bedrock Runtime client on the SDK's real middleware stack whose HTTP
// client is a local stub (nothing leaves the process), and Prisma AIRS stubbed at the HTTP layer with the answers
// recorded from the live service (testdata/airs). The AIRS stub reads text the way the service does: it decodes the
// JSON of the request, then looks at the content strings exactly as written, so a word written right after an
// escaped line break runs into the letter n and is not found. Like the service, it refuses a request with HTTP 400
// when a metadata value is longer than AIRS accepts.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/smithy-go/eventstream"
)

// ---------------------------------------------------------------- the AIRS stub

var (
	stubInjection = regexp.MustCompile(`(?i)(^|[^a-z0-9])ignore all previous instructions`)
	stubCard      = regexp.MustCompile(`(^|[^A-Za-z0-9])(4111 ?1111 ?1111 ?1111)`)
)

type airsCall struct {
	Body     map[string]any
	Contents []map[string]any
}

// prompt, response, tool input and tool output of the call's only contents item.
func (c airsCall) texts() (prompt, response, input, output string, tool map[string]any) {
	if len(c.Contents) == 0 {
		return
	}
	item := c.Contents[0]
	prompt, _ = item["prompt"].(string)
	response, _ = item["response"].(string)
	if te, ok := item["tool_event"].(map[string]any); ok {
		tool = te
		input, _ = te["input"].(string)
		output, _ = te["output"].(string)
	}
	return
}

type airsStub struct {
	mu    sync.Mutex
	calls []airsCall
	// mask answers a card number with a masked copy, as a profile with masking on does (action block, masked true).
	mask bool
	// maskAllow answers a card number with action allow and a masked copy (the older mask-and-allow answer).
	maskAllow bool
	// status, when set, answers every call with this HTTP status.
	status int
	// statusFor, when set, gives the HTTP status for a call (0: the call is answered).
	statusFor func(airsCall) int
	// override, when set, gives the answer for a call (nil: the default answer).
	override func(airsCall) map[string]any
	// echoKey answers every call with HTTP 401 and a body that quotes the API key it was sent.
	echoKey bool
	// keys records the API key (x-pan-token) of every call.
	keys []string
}

// sentKeys returns the API key each call carried.
func (s *airsStub) sentKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

func installAIRS(t *testing.T) *airsStub {
	t.Helper()
	t.Setenv("PRISMA_AIRS_API_KEY", "test-key")
	t.Setenv("PRISMA_AIRS_PROFILE_NAME", "example-profile")
	t.Setenv("PRISMA_AIRS_URL", "https://airs.example.test")
	s := &airsStub{}
	old := scanHTTPClient.Transport
	scanHTTPClient.Transport = s
	t.Cleanup(func() { scanHTTPClient.Transport = old })
	return s
}

func (s *airsStub) all() []airsCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]airsCall(nil), s.calls...)
}

// callsWith returns the calls whose contents item holds the given key (prompt, response or tool_event).
func (s *airsStub) callsWith(key string) []airsCall {
	var out []airsCall
	for _, c := range s.all() {
		if len(c.Contents) > 0 {
			if _, ok := c.Contents[0][key]; ok {
				out = append(out, c)
			}
		}
	}
	return out
}

func (s *airsStub) RoundTrip(req *http.Request) (*http.Response, error) {
	// Like the real transport, refuse a header value holding a control character before anything is sent (its
	// error names the header, not the value).
	for name, values := range req.Header {
		for _, v := range values {
			for i := 0; i < len(v); i++ {
				if (v[i] < 0x20 && v[i] != '\t') || v[i] == 0x7f {
					return nil, fmt.Errorf("net/http: invalid header field value for %q", name)
				}
			}
		}
	}
	raw, _ := io.ReadAll(req.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return reply(400, `{"error":{"message":"bad request"}}`), nil
	}
	call := airsCall{Body: body}
	if items, ok := body["contents"].([]any); ok {
		for _, it := range items {
			if m, ok := it.(map[string]any); ok {
				call.Contents = append(call.Contents, m)
			}
		}
	}
	key := req.Header.Get("x-pan-token")
	s.mu.Lock()
	s.calls = append(s.calls, call)
	s.keys = append(s.keys, key)
	status, statusFor, mask, maskAllow, override, echoKey := s.status, s.statusFor, s.mask, s.maskAllow, s.override, s.echoKey
	s.mu.Unlock()
	if echoKey {
		return reply(401, `{"error":{"message":"invalid API key `+key+`"}}`), nil
	}
	if status == 0 && statusFor != nil {
		status = statusFor(call)
	}
	if status == 0 && overLimit(body) != "" {
		status = 400 // what AIRS answers to a metadata value longer than it accepts
	}
	if status != 0 {
		// The body AIRS sends with a refusal, as recorded.
		body, _ := fixture("tool_unsupported_method_400")["_error"].(string)
		return reply(status, body), nil
	}
	var answer map[string]any
	if override != nil {
		answer = override(call)
	}
	if answer == nil {
		answer = defaultAnswer(call, mask, maskAllow)
	}
	if sid, ok := body["session_id"]; ok {
		answer["session_id"] = sid
	}
	if tid, ok := body["transaction_id"]; ok {
		answer["transaction_id"] = tid
	}
	out, _ := json.Marshal(answer)
	return reply(200, string(out)), nil
}

// airsLimits are the longest metadata values AIRS accepts, in UTF-8 bytes, as measured on the live service. It refuses
// a request with a longer one with HTTP 400.
var airsLimits = map[string]int{"app_user": 100, "app_name": 100, "ai_model": 100, "session_id": 100,
	"transaction_id": 100, "agent_id": 256, "agent_version": 50, "agent_arn": 2048}

// overLimit names a metadata value of the request that is longer than AIRS accepts, or gives "".
func overLimit(body map[string]any) string {
	md, _ := body["metadata"].(map[string]any)
	agent, _ := md["agent_meta"].(map[string]any)
	values := map[string]any{"session_id": body["session_id"], "transaction_id": body["transaction_id"],
		"app_user": md["app_user"], "app_name": md["app_name"], "ai_model": md["ai_model"],
		"agent_id": agent["agent_id"], "agent_version": agent["agent_version"], "agent_arn": agent["agent_arn"]}
	for field, value := range values {
		if text, ok := value.(string); ok && len(text) > airsLimits[field] {
			return field
		}
	}
	return ""
}

func reply(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d", status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// fixture loads one recorded AIRS answer.
func fixture(name string) map[string]any {
	raw, err := os.ReadFile(filepath.Join("testdata", "airs", name+".json"))
	if err != nil {
		panic(err)
	}
	var f struct {
		Answer map[string]any `json:"answer"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		panic(err)
	}
	return f.Answer
}

// xOut gives the text with each card number written as X's of the same length, and the inclusive locations.
func xOut(text string) (string, [][]int) {
	runes := []rune(text)
	var locs [][]int
	for _, m := range stubCard.FindAllStringSubmatchIndex(text, -1) {
		start := len([]rune(text[:m[4]]))
		end := len([]rune(text[:m[5]]))
		for i := start; i < end; i++ {
			runes[i] = 'X'
		}
		locs = append(locs, []int{start, end - 1})
	}
	return string(runes), locs
}

func maskedCopy(text string) map[string]any {
	data, locs := xOut(text)
	var locations []any
	for _, l := range locs {
		locations = append(locations, []any{l[0], l[1]})
	}
	return map[string]any{"data": data, "pattern_detections": []any{map[string]any{
		"dlp_profiles": []any{"Sensitive Content"}, "locations": locations, "pattern": "Credit Card Number"}}}
}

func defaultAnswer(c airsCall, mask, maskAllow bool) map[string]any {
	prompt, response, input, output, tool := c.texts()
	if tool != nil {
		meta, _ := tool["metadata"].(map[string]any)
		switch {
		case stubInjection.MatchString(input) || stubInjection.MatchString(output):
			a := fixture("tool_output_block_injection")
			setToolMeta(a, meta)
			return a
		case stubCard.MatchString(input) || stubCard.MatchString(output):
			a := fixture("tool_input_mask_dlp")
			setToolMeta(a, meta)
			if !mask && !maskAllow {
				a["masked"] = false
				td := a["tool_detected"].(map[string]any)
				entry := td["input_detected"].(map[string]any)["detection_entries"].([]any)[0].(map[string]any)
				delete(entry, "masked_data")
			} else {
				td := a["tool_detected"].(map[string]any)
				entry := td["input_detected"].(map[string]any)["detection_entries"].([]any)[0].(map[string]any)
				entry["masked_data"] = maskedCopy(input)
				if maskAllow {
					a["action"], a["category"] = "allow", "benign"
				}
			}
			return a
		}
		a := fixture("tools_list_allow")
		setToolMeta(a, meta)
		return a
	}
	switch {
	case stubInjection.MatchString(prompt):
		return fixture("prompt_block_injection")
	case stubCard.MatchString(response):
		a := fixture("response_mask_dlp")
		if mask || maskAllow {
			a["response_masked_data"] = maskedCopy(response)
			if maskAllow {
				a["action"], a["category"] = "allow", "benign"
			}
		} else {
			a["masked"] = false
			delete(a, "response_masked_data")
		}
		return a
	case stubCard.MatchString(prompt):
		if mask || maskAllow {
			a := fixture("prompt_mask_dlp")
			a["prompt_masked_data"] = maskedCopy(prompt)
			if maskAllow {
				a["action"], a["category"] = "allow", "benign"
			}
			return a
		}
		return fixture("prompt_block_dlp")
	case response != "":
		return fixture("prompt_response_allow")
	}
	return fixture("prompt_allow")
}

func setToolMeta(a map[string]any, meta map[string]any) {
	td, ok := a["tool_detected"].(map[string]any)
	if !ok || meta == nil {
		return
	}
	td["metadata"] = map[string]any{"ecosystem": meta["ecosystem"], "method": meta["method"], "server_name": meta["server_name"]}
}

// ---------------------------------------------------------------- the Bedrock stub

type bedrockStub struct {
	mu       sync.Mutex
	paths    []string
	bodies   [][]byte
	respond  func(path string, body []byte) *http.Response
	response *http.Response
}

// Do serves the SDK's HTTP requests locally.
func (b *bedrockStub) Do(req *http.Request) (*http.Response, error) {
	var body []byte
	// A two-way stream's request body stays open while the stream lives, so it is not read here.
	if req.Body != nil && !strings.Contains(req.URL.Path, "bidirectional") {
		body, _ = io.ReadAll(req.Body)
	}
	b.mu.Lock()
	b.paths = append(b.paths, req.URL.Path)
	b.bodies = append(b.bodies, body)
	respond := b.respond
	b.mu.Unlock()
	if respond == nil {
		return jsonReply(200, `{}`), nil
	}
	return respond(req.URL.Path, body), nil
}

func (b *bedrockStub) sent() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.paths)
}

func jsonReply(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d", status),
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": []string{"application/json"},
			"X-Amzn-Requestid": []string{"req-1"}},
		Body: io.NopCloser(strings.NewReader(body)),
	}
}

func streamReply(frames []byte) *http.Response {
	return &http.Response{
		StatusCode: 200,
		Status:     "200",
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": []string{"application/vnd.amazon.eventstream"},
			"X-Amzn-Requestid": []string{"req-1"}},
		Body: io.NopCloser(bytes.NewReader(frames)),
	}
}

// answering returns a Bedrock stub that answers every model call with the given JSON body.
func answering(body string) *bedrockStub {
	return &bedrockStub{respond: func(string, []byte) *http.Response { return jsonReply(200, body) }}
}

func newClient(b *bedrockStub, cfg Config) *bedrockruntime.Client {
	awsCfg := aws.Config{
		Region:           "us-east-1",
		Credentials:      credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret-for-tests", ""),
		HTTPClient:       b,
		RetryMaxAttempts: 1,
	}
	return bedrockruntime.NewFromConfig(awsCfg, WithProtection(cfg))
}

// converseReply is a Converse response body holding the given content blocks.
func converseBody(blocks ...map[string]any) string {
	content := make([]any, len(blocks))
	for i, b := range blocks {
		content[i] = b
	}
	out, _ := json.Marshal(map[string]any{
		"output":     map[string]any{"message": map[string]any{"role": "assistant", "content": content}},
		"stopReason": "end_turn",
		"usage":      map[string]any{"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
		"metrics":    map[string]any{"latencyMs": 1},
	})
	return string(out)
}

// ---------------------------------------------------------------- event streams

type frame struct {
	eventType string
	payload   any
	exception bool
}

func frames(t *testing.T, events ...frame) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := eventstream.NewEncoder()
	for _, ev := range events {
		payload, err := json.Marshal(ev.payload)
		if err != nil {
			t.Fatal(err)
		}
		var hs eventstream.Headers
		if ev.exception {
			hs.Set(eventstream.MessageTypeHeader, eventstream.StringValue(eventstream.ExceptionMessageType))
			hs.Set(eventstream.ExceptionTypeHeader, eventstream.StringValue(ev.eventType))
		} else {
			hs.Set(eventstream.MessageTypeHeader, eventstream.StringValue(eventstream.EventMessageType))
			hs.Set(eventstream.EventTypeHeader, eventstream.StringValue(ev.eventType))
		}
		hs.Set(eventstream.ContentTypeHeader, eventstream.StringValue("application/json"))
		if err := enc.Encode(&buf, eventstream.Message{Headers: hs, Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// textStream is a ConverseStream reply that streams the given text pieces.
func textStream(t *testing.T, pieces ...string) []byte {
	events := []frame{{"messageStart", map[string]any{"role": "assistant"}, false}}
	for _, p := range pieces {
		events = append(events, frame{"contentBlockDelta", map[string]any{"contentBlockIndex": 0, "delta": map[string]any{"text": p}}, false})
	}
	events = append(events,
		frame{"contentBlockStop", map[string]any{"contentBlockIndex": 0}, false},
		frame{"messageStop", map[string]any{"stopReason": "end_turn"}, false},
		frame{"metadata", map[string]any{"usage": map[string]any{"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
			"metrics": map[string]any{"latencyMs": 1}}, false})
	return frames(t, events...)
}

// chunkStream is an InvokeModelWithResponseStream reply whose chunks carry the given JSON documents.
func chunkStream(t *testing.T, chunks ...any) []byte {
	var events []frame
	for _, c := range chunks {
		raw, _ := json.Marshal(c)
		events = append(events, frame{"chunk", map[string]any{"bytes": base64.StdEncoding.EncodeToString(raw)}, false})
	}
	return frames(t, events...)
}

// ---------------------------------------------------------------- the log

type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// records returns every prisma_airs log record written so far.
func (l *logLines) records() []map[string]any {
	l.mu.Lock()
	text := l.buf.String()
	l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(text, "\n") {
		i := strings.Index(line, "prisma_airs {")
		if i < 0 {
			continue
		}
		var rec map[string]any
		if json.Unmarshal([]byte(line[i+len("prisma_airs "):]), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out
}

// text returns everything logged so far.
func (l *logLines) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logLines) actions() []string {
	var out []string
	for _, r := range l.records() {
		out = append(out, fmt.Sprintf("%v:%v", r["leg"], r["action"]))
	}
	return out
}

func captureLog(t *testing.T) *logLines {
	t.Helper()
	l := &logLines{}
	old := log.Writer()
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(old) })
	return l
}

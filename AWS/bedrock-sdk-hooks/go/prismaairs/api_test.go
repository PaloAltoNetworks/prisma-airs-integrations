package prismaairs

// Tests of the settings this package adds: per-call session and user (and how values longer than AIRS accepts go out),
// the switch for tool-call scans, the server name sent with them, and the two ways a streamed reply is scanned.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

func TestPerCallSessionAndUser(t *testing.T) {
	airs := installAIRS(t)
	client := newClient(answering(converseBody(map[string]any{"text": "ok"})), Config{SessionID: "client-session", AppUser: "client-user"})
	call := WithAppUser(WithSessionID(ctx, "conversation-42"), "user-7")
	if _, err := client.Converse(call, &bedrockruntime.ConverseInput{ModelId: aws.String(model),
		Messages: []types.Message{userText("hello")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Converse(ctx, &bedrockruntime.ConverseInput{ModelId: aws.String(model),
		Messages: []types.Message{userText("hello again")}}); err != nil {
		t.Fatal(err)
	}
	calls := airs.all()
	if len(calls) != 4 {
		t.Fatalf("%d scans", len(calls))
	}
	for i, c := range calls {
		session, user := "conversation-42", "user-7"
		if i >= 2 {
			session, user = "client-session", "client-user"
		}
		md, _ := c.Body["metadata"].(map[string]any)
		if c.Body["session_id"] != session || md["app_user"] != user {
			t.Fatalf("scan %d: session_id=%v app_user=%v", i, c.Body["session_id"], md["app_user"])
		}
	}
}

// AIRS refuses a request whose metadata value is longer than it accepts, and a refusal blocks: a long user id or
// session id would block every call. Such values go out shortened, with a hash suffix that keeps them distinct, and the
// call is scanned and sent.
func TestLongMetadataValuesAreShortenedAndTheCallIsScanned(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"text": "ok"}))
	user, session, app := strings.Repeat("u", 150), strings.Repeat("s", 150), strings.Repeat("a", 150)
	modelID := "arn:aws:bedrock:us-east-1:111122223333:custom-model/" + strings.Repeat("m", 60)
	client := newClient(bedrock, Config{AppName: app})
	call := WithAppUser(WithSessionID(ctx, session), user)
	if _, err := client.Converse(call, &bedrockruntime.ConverseInput{ModelId: aws.String(modelID),
		Messages: []types.Message{userText("hello")}}); err != nil {
		t.Fatalf("the call was refused instead of scanned: %v", err)
	}
	if bedrock.sent() != 1 {
		t.Fatalf("the model call was not sent")
	}
	calls := airs.all()
	if len(calls) != 2 {
		t.Fatalf("%d scans, want the prompt and the reply", len(calls))
	}
	want := map[string]string{"app_user": user, "session_id": session, "app_name": "AWS-Bedrock-" + app, "ai_model": modelID}
	for i, c := range calls {
		md, _ := c.Body["metadata"].(map[string]any)
		sent := map[string]any{"app_user": md["app_user"], "session_id": c.Body["session_id"],
			"app_name": md["app_name"], "ai_model": md["ai_model"]}
		for field, value := range want {
			got, _ := sent[field].(string)
			if got != fitted(value, 100) || len(got) > 100 || !hashSuffix.MatchString(got) {
				t.Errorf("scan %d: %s went out as %q", i, field, got)
			}
		}
		if id, _ := c.Body["transaction_id"].(string); len(id) != 36 {
			t.Errorf("scan %d: transaction_id went out as %q", i, id)
		}
	}
}

// The limits count UTF-8 bytes, not characters: 51 two-byte characters are 102 bytes.
func TestMetadataLimitsCountBytes(t *testing.T) {
	airs := installAIRS(t)
	client := newClient(answering(converseBody(map[string]any{"text": "ok"})), Config{ScanResponse: Off, ScanToolCalls: Off})
	if _, err := client.Converse(WithAppUser(ctx, strings.Repeat("é", 51)), &bedrockruntime.ConverseInput{
		ModelId: aws.String(model), Messages: []types.Message{userText("hello")}}); err != nil {
		t.Fatalf("the call was refused instead of scanned: %v", err)
	}
	calls := airs.all()
	if len(calls) != 1 {
		t.Fatalf("%d scans", len(calls))
	}
	md, _ := calls[0].Body["metadata"].(map[string]any)
	if got, want := md["app_user"], strings.Repeat("é", 41)+"~b9835a81d28099a0"; got != want {
		t.Fatalf("app_user went out as %q, want %q", got, want)
	}
}

func TestToolCallScanCanBeTurnedOff(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"toolUse": map[string]any{"toolUseId": "t1", "name": "send_email",
		"input": map[string]any{"body": "Hello"}}}))
	if _, err := converse(t, newClient(bedrock, Config{ScanToolCalls: Off}),
		&bedrockruntime.ConverseInput{Messages: []types.Message{userText("Email Ana.")}}); err != nil {
		t.Fatal(err)
	}
	if n := len(airs.callsWith("tool_event")); n != 0 {
		t.Fatalf("%d tool events with the switch off", n)
	}
}

func TestToolServerNameAndBlockedTool(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"toolUse": map[string]any{"toolUseId": "t1", "name": "send_email",
		"input": map[string]any{"body": injection}}}))
	_, err := converse(t, newClient(bedrock, Config{ToolServerName: "billing-agent"}),
		&bedrockruntime.ConverseInput{Messages: []types.Message{userText("Email Ana.")}})
	b := blockedBy(t, err)
	if b.ToolName != "send_email" || b.Leg != "response" {
		t.Fatalf("tool=%q leg=%s", b.ToolName, b.Leg)
	}
	events := airs.callsWith("tool_event")
	if len(events) != 1 {
		t.Fatalf("%d tool events", len(events))
	}
	_, _, _, _, tool := events[0].texts()
	if meta, _ := tool["metadata"].(map[string]any); meta["server_name"] != "billing-agent" {
		t.Fatalf("server_name=%v", meta["server_name"])
	}
}

func TestDefaultToolServerName(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"toolUse": map[string]any{"toolUseId": "t1", "name": "f", "input": map[string]any{}}}))
	if _, err := converse(t, newClient(bedrock, Config{}), &bedrockruntime.ConverseInput{Messages: []types.Message{userText("go")}}); err != nil {
		t.Fatal(err)
	}
	_, _, input, _, tool := airs.callsWith("tool_event")[0].texts()
	if meta, _ := tool["metadata"].(map[string]any); meta["server_name"] != DefaultToolServerName || input != "{}" {
		t.Fatalf("server_name=%v input=%q", meta["server_name"], input)
	}
}

func TestStreamHoldDeliversNothingBeforeTheVerdict(t *testing.T) {
	installAIRS(t)
	bedrock := &bedrockStub{respond: func(string, []byte) *http.Response {
		return streamReply(textStream(t, "Order 7 was paid ", "with card "+card+"."))
	}}
	out, err := newClient(bedrock, Config{StreamMode: StreamHold}).ConverseStream(ctx, &bedrockruntime.ConverseStreamInput{
		ModelId: aws.String(model), Messages: []types.Message{userText("Which card paid order 7?")}})
	if err != nil {
		t.Fatal(err)
	}
	texts, stopped, err := readStream(out.GetStream())
	if len(texts) != 0 || stopped {
		t.Fatalf("hold mode delivered texts=%v stopped=%v", texts, stopped)
	}
	if b := blockedBy(t, err); b.Leg != "response" {
		t.Fatalf("leg=%s", b.Leg)
	}

	bedrock = &bedrockStub{respond: func(string, []byte) *http.Response { return streamReply(textStream(t, "Paris ", "is the capital.")) }}
	out, err = newClient(bedrock, Config{StreamMode: StreamHold}).ConverseStream(ctx, &bedrockruntime.ConverseStreamInput{
		ModelId: aws.String(model), Messages: []types.Message{userText("Capital of France?")}})
	if err != nil {
		t.Fatal(err)
	}
	texts, stopped, err = readStream(out.GetStream())
	if err != nil || !stopped || strings.Join(texts, "") != "Paris is the capital." {
		t.Fatalf("texts=%v stopped=%v err=%v", texts, stopped, err)
	}
}

func TestStreamedResponseLegCanBeTurnedOff(t *testing.T) {
	airs := installAIRS(t)
	bedrock := &bedrockStub{respond: func(string, []byte) *http.Response {
		return streamReply(textStream(t, "card "+card))
	}}
	out, err := newClient(bedrock, Config{ScanResponse: Off}).ConverseStream(ctx, &bedrockruntime.ConverseStreamInput{
		ModelId: aws.String(model), Messages: []types.Message{userText("hi")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, stopped, err := readStream(out.GetStream()); err != nil || !stopped {
		t.Fatalf("stopped=%v err=%v", stopped, err)
	}
	if n := len(airs.callsWith("response")); n != 0 {
		t.Fatalf("%d response scans", n)
	}
}

func TestStreamClosedEarlyReleasesTheReader(t *testing.T) {
	installAIRS(t)
	bedrock := &bedrockStub{respond: func(string, []byte) *http.Response {
		return streamReply(textStream(t, "one ", "two ", "three"))
	}}
	out, err := newClient(bedrock, Config{}).ConverseStream(ctx, &bedrockruntime.ConverseStreamInput{
		ModelId: aws.String(model), Messages: []types.Message{userText("count")}})
	if err != nil {
		t.Fatal(err)
	}
	stream := out.GetStream()
	<-stream.Events()
	if err := stream.Close(); err != nil {
		t.Logf("close: %v", err)
	}
	for range stream.Events() {
	}
}

func TestRedirectIsARefusalAndRateLimitAnOutage(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"text": "ok"}))
	airs.status = 302
	_, err := converse(t, newClient(bedrock, Config{OnError: Allow}), &bedrockruntime.ConverseInput{Messages: []types.Message{userText("hello")}})
	if b := blockedBy(t, err); b.Category != "airs_error" || bedrock.sent() != 0 {
		t.Fatalf("a redirect: category=%s sent=%d", b.Category, bedrock.sent())
	}
	airs.status = 429
	if _, err := converse(t, newClient(bedrock, Config{OnError: Allow}), &bedrockruntime.ConverseInput{Messages: []types.Message{userText("hello")}}); err != nil {
		t.Fatalf("a rate limit follows OnError=Allow: %v", err)
	}
	_, err = converse(t, newClient(bedrock, Config{}), &bedrockruntime.ConverseInput{Messages: []types.Message{userText("hello")}})
	if b := blockedBy(t, err); b.Category != "airs_error" {
		t.Fatalf("a rate limit under OnError=Block: category=%s", b.Category)
	}
}

func TestStreamsSurviveADoubleRegistration(t *testing.T) {
	installAIRS(t)
	bedrock := &bedrockStub{respond: func(string, []byte) *http.Response { return streamReply(textStream(t, "Paris ", "is the capital.")) }}
	awsCfg := newClient(bedrock, Config{}).Options()
	client := bedrockruntime.New(awsCfg, WithProtection(Config{}))
	out, err := client.ConverseStream(ctx, &bedrockruntime.ConverseStreamInput{
		ModelId: aws.String(model), Messages: []types.Message{userText("Capital of France?")}})
	if err != nil {
		t.Fatal(err)
	}
	texts, stopped, err := readStream(out.GetStream())
	if err != nil || !stopped || strings.Join(texts, "") != "Paris is the capital." {
		t.Fatalf("texts=%v stopped=%v err=%v", texts, stopped, err)
	}
}

func TestPromptLegOffSendsNothingFromTheRequest(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"text": "Paris."}))
	if _, err := converse(t, newClient(bedrock, Config{ScanPrompt: Off}), &bedrockruntime.ConverseInput{
		Messages: []types.Message{userText("What is the capital of France?")}}); err != nil {
		t.Fatal(err)
	}
	calls := airs.all()
	if len(calls) != 1 {
		t.Fatalf("%d scans", len(calls))
	}
	if p, r, _, _, _ := calls[0].texts(); p != "" || r != "Paris." {
		t.Fatalf("prompt=%q response=%q", p, r)
	}
}

func TestMalformedStreamEventsNeverBreakTheReader(t *testing.T) {
	installAIRS(t)
	payloads := []frame{
		{"contentBlockDelta", "not an object", false},
		{"contentBlockDelta", map[string]any{"contentBlockIndex": "x", "delta": 5}, false},
		{"contentBlockDelta", map[string]any{"delta": map[string]any{"newDelta": map[string]any{}}}, false},
		{"contentBlockStart", map[string]any{"start": "x"}, false},
		{"somethingNew", map[string]any{"a": 1}, false},
		{"chunk", map[string]any{"bytes": "%%%"}, false},
		{"chunk", map[string]any{"bytes": "bm90IGpzb24="}, false},
		{"chunk", map[string]any{"bytes": "WzEsMl0="}, false},
		{"chunk", 7, false},
	}
	for _, op := range []string{"ConverseStream", "InvokeModelWithResponseStream"} {
		for _, posture := range []FailureMode{Block, Allow} {
			events := frames(t, payloads...)
			bedrock := &bedrockStub{respond: func(string, []byte) *http.Response { return streamReply(events) }}
			client := newClient(bedrock, Config{OnUnscannable: posture})
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("%s: panic %v", op, r)
					}
				}()
				if op == "ConverseStream" {
					out, err := client.ConverseStream(ctx, &bedrockruntime.ConverseStreamInput{ModelId: aws.String(model),
						Messages: []types.Message{userText("hi")}})
					if err == nil {
						_, _, _ = readStream(out.GetStream())
					}
					return
				}
				out, err := client.InvokeModelWithResponseStream(ctx, &bedrockruntime.InvokeModelWithResponseStreamInput{
					ModelId: aws.String(model), ContentType: aws.String("application/json"), Body: []byte(`{"prompt":"hi"}`)})
				if err == nil {
					for range out.GetStream().Events() {
					}
					if posture == Block && out.GetStream().Err() == nil {
						t.Errorf("unreadable chunks passed under OnUnscannable=Block")
					}
				}
			}()
		}
	}
}

func TestStreamRespondModeEndsWithANotice(t *testing.T) {
	installAIRS(t)
	for _, mode := range []StreamMode{StreamObserve, StreamHold} {
		bedrock := &bedrockStub{respond: func(string, []byte) *http.Response {
			return streamReply(textStream(t, "Order 7 was paid ", "with card "+card+"."))
		}}
		out, err := newClient(bedrock, Config{OnBlock: BlockRespond, StreamMode: mode}).ConverseStream(ctx,
			&bedrockruntime.ConverseStreamInput{ModelId: aws.String(model), Messages: []types.Message{userText("Which card?")}})
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		var stop types.StopReason
		for ev := range out.GetStream().Events() {
			switch v := ev.(type) {
			case *types.ConverseStreamOutputMemberContentBlockDelta:
				if d, ok := v.Value.Delta.(*types.ContentBlockDeltaMemberText); ok {
					texts = append(texts, d.Value)
				}
			case *types.ConverseStreamOutputMemberMessageStop:
				stop = v.Value.StopReason
			}
		}
		if err := out.GetStream().Err(); err != nil || stop != types.StopReasonContentFiltered {
			t.Fatalf("mode %d: err=%v stop=%q", mode, err, stop)
		}
		last := texts[len(texts)-1]
		if !strings.Contains(last, "withheld by Prisma AIRS") || (mode == StreamHold && len(texts) != 1) {
			t.Fatalf("mode %d: texts=%q", mode, texts)
		}
	}
	chunks := chunkStream(t, map[string]any{"outputText": "card " + card, "index": 0, "completionReason": "FINISH"})
	bedrock := &bedrockStub{respond: func(string, []byte) *http.Response { return streamReply(chunks) }}
	out, err := newClient(bedrock, Config{OnBlock: BlockRespond}).InvokeModelWithResponseStream(ctx,
		&bedrockruntime.InvokeModelWithResponseStreamInput{ModelId: aws.String(model), ContentType: aws.String("application/json"),
			Body: []byte(`{"inputText":"Which card?"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var last []byte
	for ev := range out.GetStream().Events() {
		if c, ok := ev.(*types.ResponseStreamMemberChunk); ok {
			last = c.Value.Bytes
		}
	}
	if err := out.GetStream().Err(); err != nil || !strings.Contains(string(last), `"prisma_airs_blocked":true`) {
		t.Fatalf("err=%v last=%s", err, last)
	}
}

func TestRegisteringTwiceScansOnce(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"text": "Paris."}))
	client := bedrockruntime.New(newClient(bedrock, Config{AppName: "first"}).Options(), WithProtection(Config{AppName: "second"}))
	if _, err := converse(t, client, &bedrockruntime.ConverseInput{Messages: []types.Message{userText("Capital of France?")}}); err != nil {
		t.Fatal(err)
	}
	calls := airs.all()
	if len(calls) != 2 {
		t.Fatalf("%d scans, want one per leg", len(calls))
	}
	if md, _ := calls[0].Body["metadata"].(map[string]any); md["app_name"] != "AWS-Bedrock-first" {
		t.Fatalf("app_name=%v: the first registration must be the one that scans", md["app_name"])
	}
}

func TestChunkCharsIsConfigurable(t *testing.T) {
	airs := installAIRS(t)
	bedrock := answering(converseBody(map[string]any{"text": "ok"}))
	_, err := converse(t, newClient(bedrock, Config{ChunkChars: 500}), &bedrockruntime.ConverseInput{Messages: []types.Message{userText("hi")}})
	if err == nil || !strings.Contains(err.Error(), "ChunkChars") || !strings.Contains(err.Error(), "0 (20,000)") {
		t.Fatalf("an out-of-range ChunkChars must be refused, naming the default: %v", err)
	}
	if _, err := converse(t, newClient(bedrock, Config{ChunkChars: 1000}), &bedrockruntime.ConverseInput{
		Messages: []types.Message{userText(words(3000))}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range promptsSent(airs) {
		if n := len([]rune(p)); n > 1000 {
			t.Fatalf("a scan of %d characters", n)
		}
	}
	if n := len(promptsSent(airs)); n < 3 {
		t.Fatalf("%d prompt scans", n)
	}
}

// A call the SDK makes inside an operation (a credential refresh through another client, say) must not take the
// operation's stream tap: it starts with the operation's stack values cleared.
func TestACallInsideAStreamDoesNotTakeItsTap(t *testing.T) {
	airs := installAIRS(t)
	inner := newClient(answering(`{"generation":"ok"}`), Config{})
	var innerErr error
	provider := aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
		_, innerErr = inner.InvokeModel(ctx, &bedrockruntime.InvokeModelInput{ModelId: aws.String(model),
			ContentType: aws.String("application/json"), Body: []byte(`{"prompt":"refresh"}`)})
		return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret-for-tests", Source: "test"}, nil
	})
	bedrock := &bedrockStub{respond: func(string, []byte) *http.Response {
		return streamReply(textStream(t, "Order 7 was paid ", "with card "+card+"."))
	}}
	client := bedrockruntime.NewFromConfig(aws.Config{Region: "us-east-1", Credentials: provider, HTTPClient: bedrock,
		RetryMaxAttempts: 1}, WithProtection(Config{}))
	out, err := client.ConverseStream(ctx, &bedrockruntime.ConverseStreamInput{ModelId: aws.String(model),
		Messages: []types.Message{userText("Which card paid order 7?")}})
	if err != nil {
		t.Fatal(err)
	}
	if innerErr != nil {
		t.Fatalf("the inner call failed: %v", innerErr)
	}
	_, stopped, err := readStream(out.GetStream())
	if b := blockedBy(t, err); b.Leg != "response" || stopped {
		t.Fatalf("the stream was not scanned: leg=%s stopped=%v", b.Leg, stopped)
	}
	_ = airs
}

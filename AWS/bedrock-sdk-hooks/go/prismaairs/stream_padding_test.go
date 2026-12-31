package prismaairs

// The choices of a chat-completions stream may carry an obfuscation member: random letters and digits some model
// services add to every chunk to even out chunk sizes. It is padding, not reply text: a piece of it that holds no free
// text (a string of at most 256 characters without white space or "://") is not read, so a legitimate reply is never
// labelled unreadable because the pieces, joined, read as one binary run, and the padding is never sent as reply text.
// What is not padding stays a member of the choice and is read as before. The recorded stream is
// testdata/bedrock/chat_stream_obfuscation.json (16 chunks; the padding of its choice, joined, is 1,256 characters).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const paddingAsk = `{"messages":[{"role":"user","content":"One sentence: what is Amazon S3?"}]}`

var (
	paddingSentence = "Use " + card + " for order 7."
	padding256      = strings.Repeat("Ab1", 85) + "C"
	padding257      = strings.Repeat("Ab1", 85) + "Cd"
)

// paddingRecorded gives the 16 recorded chunks, a fresh copy each time.
func paddingRecorded(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "bedrock", "chat_stream_obfuscation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Chunks []map[string]any `json:"chunks"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Chunks
}

func paddingChoice(chunk map[string]any) map[string]any {
	return chunk["choices"].([]any)[0].(map[string]any)
}

// paddingWithText gives the chunks that carry text: 8 of the 16, whose padding joined is 641 characters.
func paddingWithText(t *testing.T) []map[string]any {
	var out []map[string]any
	for _, c := range paddingRecorded(t) {
		if _, ok := paddingChoice(c)["delta"].(map[string]any)["content"]; ok {
			out = append(out, c)
		}
	}
	return out
}

func paddingTextOf(chunks []map[string]any) string {
	var b strings.Builder
	for _, c := range chunks {
		if s, ok := paddingChoice(c)["delta"].(map[string]any)["content"].(string); ok {
			b.WriteString(s)
		}
	}
	return b.String()
}

// paddingStream streams the chunks as an InvokeModelWithResponseStream reply and reads it to its end.
func paddingStream(t *testing.T, chunks []map[string]any) (int, error) {
	t.Helper()
	items := make([]any, len(chunks))
	for i, c := range chunks {
		items[i] = c
	}
	return streamInvoke(t, chunkStream(t, items...), Config{}, paddingAsk)
}

func paddingReplies(airs *airsStub) []string {
	var out []string
	for _, c := range airs.callsWith("response") {
		_, response, _, _, _ := c.texts()
		out = append(out, response)
	}
	return out
}

func paddingContents(calls []airsCall) [][]map[string]any {
	var out [][]map[string]any
	for _, c := range calls {
		out = append(out, c.Contents)
	}
	return out
}

func TestRecordedStreamWhoseChoicesCarryObfuscationPaddingIsScannedLikeTheSameStreamWithoutIt(t *testing.T) {
	airs := installAIRS(t)
	chunks := paddingRecorded(t)
	n, err := paddingStream(t, chunks)
	if err != nil {
		t.Fatalf("the recorded stream ended with %v", err)
	}
	if n != 16 {
		t.Fatalf("%d events delivered, want 16", n)
	}
	if got, want := paddingReplies(airs), []string{paddingTextOf(chunks)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reply scans %q, want %q", got, want)
	}
	first := len(airs.all())
	without := paddingRecorded(t)
	for _, c := range without {
		delete(paddingChoice(c), "obfuscation")
	}
	if _, err := paddingStream(t, without); err != nil {
		t.Fatalf("the stream without padding ended with %v", err)
	}
	all := airs.all()
	if got, want := paddingContents(all[:first]), paddingContents(all[first:]); !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %v with the padding, %v without it", got, want)
	}
}

func TestThePaddingOfAShorterStreamIsNotSentWithTheReplyText(t *testing.T) {
	airs := installAIRS(t)
	chunks := paddingWithText(t)
	if _, err := paddingStream(t, chunks); err != nil {
		t.Fatalf("the stream ended with %v", err)
	}
	if got, want := paddingReplies(airs), []string{paddingTextOf(chunks)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reply scans %q, want %q", got, want)
	}
}

func TestPaddingOf256CharactersWithoutWhiteSpaceIsNotSent(t *testing.T) {
	airs := installAIRS(t)
	chunks := paddingWithText(t)
	paddingChoice(chunks[1])["obfuscation"] = padding256
	if _, err := paddingStream(t, chunks); err != nil {
		t.Fatalf("the stream ended with %v", err)
	}
	if got, want := paddingReplies(airs), []string{paddingTextOf(chunks)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reply scans %q, want %q", got, want)
	}
}

// What is not padding stays a member of the choice and is read as before: free text, a URL, a string longer than 256
// characters, any other value. The stub blocks a reply scan that holds the card.
func TestAnObfuscationMemberHoldingAnythingElseIsStillRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		mark  string
	}{
		{"free text", paddingSentence, card},
		{"a URL", "https://pay.example/r/7Qx2", "https://pay.example/r/7Qx2"},
		{"257 characters", padding257, padding257},
		{"an object", map[string]any{"note": paddingSentence}, card},
		{"a list", []any{paddingSentence}, card},
	} {
		t.Run(tc.name, func(t *testing.T) {
			airs := installAIRS(t)
			chunks := paddingWithText(t)
			paddingChoice(chunks[1])["obfuscation"] = tc.value
			_, err := paddingStream(t, chunks)
			if scanned := strings.Join(paddingReplies(airs), "\n"); !strings.Contains(scanned, tc.mark) {
				t.Fatalf("the reply scan %q does not hold %q", scanned, tc.mark)
			}
			if tc.mark != card {
				if err != nil {
					t.Fatalf("the stream ended with %v", err)
				}
				return
			}
			if b := blockedBy(t, err); b.Leg != "response" || b.Category != "malicious" {
				t.Fatalf("blocked on the %s leg as %s, want response and malicious", b.Leg, b.Category)
			}
		})
	}
}

func TestADeltaThatIsNotAnObjectBesideThePaddingStillMakesTheReplyUnreadable(t *testing.T) {
	airs := installAIRS(t)
	chunks := paddingWithText(t)
	paddingChoice(chunks[1])["delta"] = "the rest of the reply."
	_, err := paddingStream(t, chunks)
	if b := blockedBy(t, err); b.Category != "unscannable" {
		t.Fatalf("category %s, want unscannable", b.Category)
	}
	if got := paddingReplies(airs); len(got) != 0 {
		t.Fatalf("an unreadable reply was sent under block: %q", got)
	}
}

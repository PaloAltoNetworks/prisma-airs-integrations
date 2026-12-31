package prismaairs

// Checks on the package's own documents: the module floor, the README's claims and the example settings.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func readDoc(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestModuleFloorIsGo125(t *testing.T) {
	mod := readDoc(t, "go.mod")
	if !regexp.MustCompile(`(?m)^go 1\.25(\.\d+)?$`).MatchString(mod) {
		t.Fatalf("go directive is not 1.25:\n%s", mod)
	}
	m := regexp.MustCompile(`service/bedrockruntime v1\.(\d+)\.`).FindStringSubmatch(mod)
	if minor, err := strconv.Atoi(valueAt(m, 1)); err != nil || minor < 66 {
		t.Fatalf("bedrockruntime is older than v1.66: %v", m)
	}
}

func valueAt(m []string, i int) string {
	if len(m) > i {
		return m[i]
	}
	return ""
}

func TestReadmeStatesWhatTheSeatAdds(t *testing.T) {
	readme := readDoc(t, "README.md")
	for _, stale := range []string{"silently unguarded", "is a **request parameter**", "network-layer inspection"} {
		if strings.Contains(readme, stale) {
			t.Errorf("outdated claim %q", stale)
		}
	}
	if !strings.Contains(readme, "account-level") {
		t.Errorf("the README does not say how the hook composes with account-level guardrail enforcement")
	}
}

func TestReadmeToolColumnsAgree(t *testing.T) {
	readme := readDoc(t, "README.md")
	for _, row := range []string{"| Pre-tool call | ✅ |", "| Post-tool call | ⚠️ |", "| Streaming | ⚠️ |"} {
		if !strings.Contains(readme, row) {
			t.Errorf("coverage row %q missing", row)
		}
	}
}

func TestReadmeDescribesDecodedText(t *testing.T) {
	readme := readDoc(t, "README.md")
	for _, stale := range []string{"too much rather than too little", "never too little", "serialized arguments", "raw serialized JSON"} {
		if strings.Contains(readme, stale) {
			t.Errorf("outdated claim %q", stale)
		}
	}
	if !strings.Contains(readme, "JSON escapes are read before a scan") {
		t.Errorf("the README does not describe how JSON text is read")
	}
}

func TestReadmeDocumentsHistoryAndLimits(t *testing.T) {
	readme := readDoc(t, "README.md")
	if strings.Contains(readme, "Two sequential scans per round trip") {
		t.Errorf("outdated latency claim")
	}
	for _, want := range []string{"2 MB", "100 URL", "20,000", "21 windows", "29 requests", "scanned once"} {
		if !strings.Contains(readme, want) {
			t.Errorf("limit %q not documented", want)
		}
	}
	for _, stale := range []string{"50,000", "50000", "30,000", "30000", "8 windows", "14 windows", "16 requests", "22 requests"} {
		if strings.Contains(readme, stale) {
			t.Errorf("outdated limit %q", stale)
		}
	}
	src := readDoc(t, "prismaairs/hook.go")
	if !strings.Contains(src, "Zero means 20,000.") || strings.Contains(src, "Zero means 30,000.") {
		t.Errorf("the ChunkChars doc does not name the default of 20,000")
	}
}

func TestReadmeSaysEveryToolCallGetsAVerdict(t *testing.T) {
	readme := readDoc(t, "README.md")
	for _, want := range []string{"Every tool event is sent even when the reply scan blocks",
		"when a tool call is blocked, its verdict is the one the block reports"} {
		if !strings.Contains(readme, want) {
			t.Errorf("%q not documented", want)
		}
	}
}

func TestReadmeUsesCurrentRegionalHosts(t *testing.T) {
	readme := readDoc(t, "README.md")
	env := readDoc(t, "examples/env.example")
	for name, text := range map[string]string{"README.md": readme, "env.example": env} {
		if strings.Contains(text, "service.api.eu.") {
			t.Errorf("%s names a host that is not in the regional list", name)
		}
		if !strings.Contains(text, "service-de.api.aisecurity.paloaltonetworks.com") {
			t.Errorf("%s does not give the EU host", name)
		}
	}
	if strings.Contains(env, "Insights > AI Runtime Security") || !strings.Contains(env, "AI Security > API Applications") {
		t.Errorf("env.example gives an outdated Strata Cloud Manager path")
	}
	if !strings.Contains(readme, "https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/") {
		t.Errorf("the README does not point to the regional endpoint list")
	}
}

func TestReadmeDocumentsPerCallIdentity(t *testing.T) {
	readme := readDoc(t, "README.md")
	for _, want := range []string{"WithSessionID", "WithAppUser", "per conversation"} {
		if !strings.Contains(readme, want) {
			t.Errorf("%q not documented", want)
		}
	}
}

func TestReadmeSaysLongValuesAreShortened(t *testing.T) {
	readme := readDoc(t, "README.md")
	if !strings.Contains(readme, "longer than AIRS accepts are shortened, with a hash suffix that keeps them distinct") {
		t.Errorf("the README does not say how values longer than AIRS accepts are sent")
	}
}

func TestReadmeNamesTheOperationsCovered(t *testing.T) {
	readme := readDoc(t, "README.md")
	if strings.Contains(readme, "every Amazon Bedrock model invocation") || strings.Contains(readme, "EVERY Bedrock model invocation") {
		t.Errorf("the README claims every invocation is scanned")
	}
	for _, want := range []string{"StartAsyncInvoke", "InvokeModelWithBidirectionalStream", "skipped-operation", "Chat Completions, Responses and Messages APIs",
		"ScanToolCalls", "StreamHold", "on_unscannable"} {
		if !strings.Contains(readme, want) && !(want == "on_unscannable" && strings.Contains(readme, "OnUnscannable")) {
			t.Errorf("%q not documented", want)
		}
	}
}

func TestReadmeVersionFloor(t *testing.T) {
	readme := readDoc(t, "README.md")
	if strings.Contains(readme, "Go 1.24") || !strings.Contains(readme, "Go 1.25+") {
		t.Errorf("version floor is not Go 1.25+")
	}
}

func TestReadmeMiddlewareLink(t *testing.T) {
	readme := readDoc(t, "README.md")
	if strings.Contains(readme, "aws.github.io/aws-sdk-go-v2/docs/middleware") {
		t.Errorf("broken middleware link")
	}
	if !strings.Contains(readme, "https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/middleware.html") {
		t.Errorf("middleware link missing")
	}
}

func TestPackageDocMatchesBehaviour(t *testing.T) {
	src := readDoc(t, "prismaairs/hook.go")
	for _, stale := range []string{"silently unguarded", "EVERY Bedrock", "errs toward inspecting too much"} {
		if strings.Contains(src, stale) {
			t.Errorf("hook.go still says %q", stale)
		}
	}
}

// The README says which masked copies keep their verdict's category and which withhold the reply as
// mask_unappliable, as the code decides.
func TestReadmeSaysWhichMaskedCopiesKeepTheirCategory(t *testing.T) {
	readme := readDoc(t, "README.md")
	if strings.Contains(readme, "a reply scanned in several chunks, a streamed reply -- withholds the reply with category `mask_unappliable`") {
		t.Errorf("the README says a chunked or streamed reply is withheld as mask_unappliable")
	}
	for _, want := range []string{"keeps the verdict's own category", "does not map back to the reply text",
		"never lets the reply through in clear"} {
		if !strings.Contains(readme, want) {
			t.Errorf("%q not documented", want)
		}
	}
	src := strings.Join(strings.Fields(strings.ReplaceAll(readDoc(t, "prismaairs/hook.go"), "//", "")), " ")
	if strings.Contains(src, "Otherwise the reply is withheld like a response-leg block (category mask_unappliable)") ||
		!strings.Contains(src, "a block verdict whose copy cannot be applied (several scans, a streamed reply, other detections) keeps its own category") {
		t.Errorf("the ApplyMaskedData doc does not say which copies keep their verdict's category")
	}
}

// Registering the middleware twice is a no-op: the documents say so, and none says a call is scanned twice.
func TestDocsSayASecondRegistrationIsANoOp(t *testing.T) {
	for _, rel := range []string{"prismaairs/hook.go", "seam-notes.md", "README.md"} {
		text := readDoc(t, rel)
		for _, stale := range []string{"or every call is scanned twice", "would scan twice"} {
			if strings.Contains(text, stale) {
				t.Errorf("%s says %q", rel, stale)
			}
		}
	}
	src := readDoc(t, "prismaairs/hook.go")
	end := strings.Index(src, "\nfunc APIOption(")
	start := strings.LastIndex(src[:max(end, 0)], "\n\n")
	if end < 0 || start < 0 {
		t.Fatal("APIOption not found")
	}
	doc := strings.Join(strings.Fields(strings.ReplaceAll(src[start:end], "//", "")), " ")
	if !strings.Contains(doc, "a second registration is a no-op") {
		t.Errorf("the APIOption doc does not say a second registration is a no-op: %q", doc)
	}
}

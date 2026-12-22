// Package prismaairs is a Prisma AIRS scan middleware for the AWS SDK for Go v2 Bedrock Runtime client.
//
// It registers on the SDK's smithy middleware stack. Every Converse, ConverseStream, InvokeModel,
// InvokeModelWithResponseStream and StartAsyncInvoke call made through a protected client -- including calls a
// framework makes on the application's behalf -- is scanned by Prisma AIRS:
//
//   - prompt leg     the request is scanned at the Initialize step; a blocked prompt never leaves the process: the
//     request is not serialized, not signed, never sent and never billed
//   - response leg   the reply is scanned after the stack unwinds, before the application sees it; a blocked reply
//     is withheld. A streamed reply is scanned when the stream ends: by default its events pass through as they
//     arrive and a block ends the stream with a *BlockedError before its completion events (StreamObserve); with
//     StreamHold every event waits for the verdict
//   - tool calls     each tool call the model writes is also scanned as a tool event (ScanToolCalls), so its
//     arguments get the checks a tool input gets at an agent or gateway seat
//
// JSON escapes are read before a scan: text written as JSON (tool arguments, tool results, request bodies) reaches
// Prisma AIRS as the characters it stands for. Each piece of a conversation is scanned once (a verdict cache per
// registration), long text is scanned in chunks, and images, audio, video and other binary content follow the
// OnUnscannable posture. InvokeModelWithBidirectionalStream is not scanned; each such call is logged as skipped.
//
// An account- or organization-level Bedrock guardrail and this middleware compose: the guardrail applies AWS's own
// checks, and this middleware adds Prisma AIRS detections and the policy managed in Strata Cloud Manager, blocks a
// prompt before it is signed, and can mask sensitive data in a reply.
//
// Single file, depends only on the AWS SDK for Go v2 (which the application already has) and the standard library.
//
// Environment variables (standard Prisma AIRS names):
//
//	PRISMA_AIRS_API_KEY        required   API key from Strata Cloud Manager
//	PRISMA_AIRS_PROFILE_NAME   required   security profile name (or set ProfileName / ProfileID)
//	PRISMA_AIRS_URL            optional   regional endpoint, defaults to the US region
//
// Usage:
//
//	client := bedrockruntime.NewFromConfig(awsCfg,
//	    prismaairs.WithProtection(prismaairs.Config{AppName: "support-chat"}))
//
//	ctx = prismaairs.WithSessionID(ctx, conversationID) // optional: per-call session and end user
//	client.Converse(ctx, ...)                            // scanned, both directions
//
// Or protect every client built from a shared aws.Config:
//
//	awsCfg, err := config.LoadDefaultConfig(ctx,
//	    config.WithAPIOptions([]func(*middleware.Stack) error{
//	        prismaairs.APIOption(prismaairs.Config{AppName: "support-chat"}),
//	    }))
package prismaairs

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/document"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	smithydocument "github.com/aws/smithy-go/document"
	"github.com/aws/smithy-go/eventstream"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// DefaultEndpoint is the US-region Prisma AIRS API endpoint, used when PRISMA_AIRS_URL is not set. For other regions
// use the host of your deployment profile's region from the Prisma AIRS API reference (for example
// https://service-de.api.aisecurity.paloaltonetworks.com for the EU).
const DefaultEndpoint = "https://service.api.aisecurity.paloaltonetworks.com"

// DefaultToolServerName is the server_name sent with the tool events of tool calls the model writes, when
// Config.ToolServerName is empty.
const DefaultToolServerName = "bedrock-tools"

const (
	scanPath       = "/v1/scan/sync/request"
	defaultTimeout = 10 * time.Second

	// Repo convention: app_name identifies the integration, and users append
	// their own application name after it ("AWS-Bedrock-support-chat").
	appNamePrefix = "AWS-Bedrock"

	responseURLs = 90                // the response leg sends the newest user turn as context, which holds at most 10
	contextChars = 2000              // the newest user turn, as context of the response leg
	cacheSize    = 4096              // verdicts kept per registration
	cacheTTL     = 600 * time.Second // a profile edited in Strata Cloud Manager takes effect within this time
	maxWindows   = 21                // a leg is too large when its text needs more windows than this
	maxChunks    = 29                // or more chunks than this, readings included
	answerCap    = 10 << 20          // the most of an AIRS answer that is read
	nameChars    = 128               // tool_invoked and server_name are cut to this many characters
)

// --------------------------------------------------------------------------
// configuration
// --------------------------------------------------------------------------

// BlockMode selects how a block verdict is delivered to the caller.
type BlockMode int

const (
	// BlockRaise (the zero value) returns a *BlockedError from the operation,
	// reachable through errors.As.
	BlockRaise BlockMode = iota
	// BlockRespond substitutes a well-formed response whose text states the
	// block: a content_filtered Converse reply, or a JSON body for
	// InvokeModel. The two streaming operations cannot be fabricated (their
	// event stream field is unexported in the SDK), so they fall back to
	// BlockRaise -- see seam-notes.md.
	BlockRespond
)

// FailureMode selects the posture when a scan cannot produce a verdict.
type FailureMode int

const (
	// Block (the zero value) fails closed: the model call does not proceed.
	Block FailureMode = iota
	// Allow fails open: the model call proceeds unscanned.
	Allow
)

// Toggle is a three-state switch. Its zero value, ToggleDefault, means
// enabled -- a switch is on unless set to Off.
type Toggle int

const (
	// ToggleDefault leaves the switch on (the zero value).
	ToggleDefault Toggle = iota
	// On turns the switch on explicitly.
	On
	// Off turns the switch off.
	Off
)

// StreamMode selects how a streamed reply (ConverseStream,
// InvokeModelWithResponseStream) is scanned.
type StreamMode int

const (
	// StreamObserve (the zero value) passes events to the reader as they
	// arrive, assembles the reply and scans it when the stream ends. A block
	// ends the stream after its last content event and before its completion
	// events (messageStop and metadata): the stream's Err returns an error
	// that errors.As resolves to *BlockedError.
	StreamObserve StreamMode = iota
	// StreamHold holds every event until the reply has been scanned, so
	// nothing reaches the reader before the verdict. A blocked stream
	// delivers no event at all.
	StreamHold
)

// Config controls one attachment of the scan middleware. The zero value is a
// working, fail-closed configuration (given the environment variables above).
type Config struct {
	// AppName is appended to the integration prefix:
	// metadata.app_name = "AWS-Bedrock-<AppName>" (or "AWS-Bedrock" if empty).
	AppName string
	// ProfileName overrides PRISMA_AIRS_PROFILE_NAME.
	ProfileName string
	// ProfileID is the AI profile UUID; name or id must resolve.
	ProfileID string
	// SessionID is the session_id sent with every scan of this client: the
	// conversation the call belongs to, for session correlation in Strata
	// Cloud Manager. A client usually serves many conversations, so set it
	// per call with WithSessionID; this field is the fallback.
	SessionID string
	// AppUser is the end-user identity for metadata.app_user. Set it per
	// call with WithAppUser; this field is the fallback.
	AppUser string
	// OnBlock selects BlockRaise (default) or BlockRespond.
	OnBlock BlockMode
	// OnVerdict, if set, observes every scan verdict (allow and block alike).
	// leg is "prompt" or "response" (a tool call the model wrote is scanned
	// on the response leg); a leg scanned in chunks reports each chunk's
	// verdict.
	OnVerdict func(leg string, verdict map[string]any)
	// OnError is the posture when AIRS is unreachable, times out, answers
	// HTTP 5xx or 429, or answers something that is not a verdict: Block
	// (default, fail closed) or Allow. Any other refusal by AIRS (another
	// 4xx or a 3xx, a revoked key included) blocks whatever OnError says.
	OnError FailureMode
	// OnUnscannable is the posture for content that cannot be read as text
	// (images, audio, video, documents held as bytes, binary runs) and for a
	// leg with no text at all: Block (default) or Allow. Under Allow the
	// readable text beside such content is still scanned.
	OnUnscannable FailureMode
	// StrictVerdict treats a detection-service timeout or error flagged
	// inside an allow verdict as an error, following OnError.
	StrictVerdict bool
	// ApplyMaskedData writes AIRS's masked copy of a reply back in place of
	// the sensitive data, when the reply was one scan, the verdict is not
	// degraded, DLP is the only detection and every masked character maps
	// back to a text block of the reply. A masked copy that cannot be
	// applied never lets the reply through unmasked: a block verdict whose
	// copy cannot be applied (several scans, a streamed reply, other
	// detections) keeps its own category, and a copy that does not map back,
	// or an allow verdict carrying a copy that cannot be applied, withholds
	// the reply with category mask_unappliable. So does a reply that holds
	// another copy of its text that cannot be rewritten (token log
	// probabilities, token likelihoods or tokens, an audio transcript, cited
	// spans or the conversation repeated, a guardrail trace, the model's own
	// Converse response fields), whether or not that copy holds the sensitive
	// data. Streamed replies cannot be rewritten.
	ApplyMaskedData bool
	// ScanPrompt toggles the prompt leg (default on).
	ScanPrompt Toggle
	// ScanResponse toggles the response leg, streamed replies included
	// (default on).
	ScanResponse Toggle
	// ScanToolCalls toggles the tool-event scan of each tool call the model
	// writes (default on). Turn it off only where a gateway or agent seat
	// already scans the tools.
	ScanToolCalls Toggle
	// ToolServerName is the server_name of those tool events. Empty means
	// DefaultToolServerName.
	ToolServerName string
	// StreamMode selects StreamObserve (default) or StreamHold.
	StreamMode StreamMode
	// ChunkChars is the longest text sent in one scan request, from 1,000 to
	// 90,000 characters. Zero means 20,000.
	ChunkChars int
	// Timeout caps each scan call. Zero means 10s.
	Timeout time.Duration
}

func (c Config) chunkLimit() int {
	if c.ChunkChars == 0 {
		return chunkChars
	}
	return c.ChunkChars
}

func (c Config) validate() error {
	if c.OnBlock != BlockRaise && c.OnBlock != BlockRespond {
		return errors.New("prismaairs: OnBlock must be BlockRaise or BlockRespond")
	}
	if c.OnError != Block && c.OnError != Allow {
		return errors.New("prismaairs: OnError must be Block or Allow")
	}
	if c.OnUnscannable != Block && c.OnUnscannable != Allow {
		return errors.New("prismaairs: OnUnscannable must be Block or Allow")
	}
	for _, t := range []Toggle{c.ScanPrompt, c.ScanResponse, c.ScanToolCalls} {
		if t != ToggleDefault && t != On && t != Off {
			return errors.New("prismaairs: ScanPrompt/ScanResponse/ScanToolCalls must be ToggleDefault, On, or Off")
		}
	}
	if c.StreamMode != StreamObserve && c.StreamMode != StreamHold {
		return errors.New("prismaairs: StreamMode must be StreamObserve or StreamHold")
	}
	if c.Timeout < 0 {
		return errors.New("prismaairs: Timeout must not be negative")
	}
	if c.ChunkChars != 0 && (c.ChunkChars < 1000 || c.ChunkChars > 90000) {
		return errors.New("prismaairs: ChunkChars must be 0 (20,000) or from 1,000 to 90,000")
	}
	return nil
}

// --------------------------------------------------------------------------
// per-call identity
// --------------------------------------------------------------------------

type sessionIDKey struct{}
type appUserKey struct{}

// WithSessionID returns a copy of ctx whose calls send this session_id: the
// conversation the call belongs to. It overrides Config.SessionID for every
// call made with the returned context.
func WithSessionID(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, sessionIDKey{}, sessionID)
}

// WithAppUser returns a copy of ctx whose calls send this metadata.app_user:
// the end user the call is made for. It overrides Config.AppUser for every
// call made with the returned context.
func WithAppUser(ctx context.Context, appUser string) context.Context {
	return context.WithValue(ctx, appUserKey{}, appUser)
}

func fromContext(ctx context.Context, key any, fallback string) string {
	if v, ok := ctx.Value(key).(string); ok && v != "" {
		return v
	}
	return fallback
}

// --------------------------------------------------------------------------
// the block surfaces
// --------------------------------------------------------------------------

// BlockedError is returned to the caller when a scan verdict blocks a model
// call. It travels inside the SDK's *smithy.OperationError wrapper (or, for a
// streamed reply, inside the error the stream's Err returns), so recover it
// with errors.As:
//
//	var blocked *prismaairs.BlockedError
//	if errors.As(err, &blocked) { ... }
type BlockedError struct {
	// Leg is "prompt" or "response". A blocked tool call the model wrote is
	// a response-leg block whose ToolName is set.
	Leg string
	// Category is the verdict category (e.g. "malicious"), or for verdicts
	// this package makes itself: "airs_error" (no verdict, OnError=Block, or
	// a refusal by AIRS), "unscannable", "too_large" or "mask_unappliable".
	Category string
	// ScanID is the AIRS scan id, when the verdict carries one.
	ScanID string
	// TransactionID is the per-call transaction id echoed by the verdict.
	TransactionID string
	// Operation is the Bedrock operation name ("Converse", "InvokeModel", ...).
	Operation string
	// ToolName is the tool of a blocked tool call the model wrote.
	ToolName string
	// Verdict is the full verdict document.
	Verdict map[string]any
}

func (e *BlockedError) Error() string {
	op := e.Operation
	if op == "" {
		op = "a Bedrock call"
	}
	tool := ""
	if e.ToolName != "" {
		tool = " tool=" + e.ToolName
	}
	return fmt.Sprintf(
		"blocked by Prisma AIRS on the %s leg of %s (category=%s scan_id=%s transaction_id=%s%s)",
		e.Leg, op, e.Category, e.ScanID, e.TransactionID, tool)
}

// BlockInfo is attached to the operation output's ResultMetadata when
// OnBlock is BlockRespond and a call was blocked -- the Go analogue of the
// boto3 hook's ResponseMetadata.PrismaAirs.
type BlockInfo struct {
	Blocked       bool
	Leg           string
	Category      string
	ScanID        string
	TransactionID string
	ToolName      string
}

type blockInfoKey struct{}

// GetBlockInfo reports whether a respond-mode block was applied to the
// operation whose ResultMetadata is given:
//
//	out, err := client.Converse(ctx, ...)
//	if info, ok := prismaairs.GetBlockInfo(out.ResultMetadata); ok { ... }
func GetBlockInfo(md middleware.Metadata) (BlockInfo, bool) {
	info, ok := md.Get(blockInfoKey{}).(BlockInfo)
	return info, ok
}

// --------------------------------------------------------------------------
// registration
// --------------------------------------------------------------------------

// WithProtection returns a client option that registers the scan middleware
// on one Bedrock Runtime client:
//
//	client := bedrockruntime.NewFromConfig(awsCfg, prismaairs.WithProtection(cfg))
func WithProtection(cfg Config) func(*bedrockruntime.Options) {
	apiOption := APIOption(cfg)
	return func(o *bedrockruntime.Options) {
		o.APIOptions = append(o.APIOptions, apiOption)
	}
}

// APIOption returns the raw middleware-stack mutator, for attachment at the
// aws.Config level -- every client later built from that config is protected:
//
//	awsCfg, err := config.LoadDefaultConfig(ctx,
//	    config.WithAPIOptions([]func(*middleware.Stack) error{prismaairs.APIOption(cfg)}))
//
// Clients for other AWS services built from the same config are unaffected:
// the middleware type-switches on the Bedrock Runtime input types and
// forwards everything else untouched. Attaching it both per config and per
// client scans every call once: a second registration is a no-op, so the
// first one (the config's) scans, with its own Config and verdict cache, and
// the later Config is not used. The verdict cache belongs to the attachment.
func APIOption(cfg Config) func(*middleware.Stack) error {
	m := &scanMiddleware{cfg: cfg, cache: newVerdictCache()}
	tap := &streamTapMiddleware{}
	return func(stack *middleware.Stack) error {
		if err := cfg.validate(); err != nil {
			return err
		}
		// Registering twice (per config and per client) is a no-op: the first
		// registration -- the config's -- scans, and only once.
		if _, ok := stack.Initialize.Get(m.ID()); ok {
			return nil
		}
		// After = the tail of the Initialize step: the prompt scan runs after
		// the SDK's own input validators, still before serialization, the
		// retry loop, SigV4 signing, and any network I/O (seam-notes.md).
		if err := stack.Initialize.Add(m, middleware.After); err != nil {
			return err
		}
		// The innermost Deserialize middleware sees a streamed reply's bytes
		// before the SDK's event-stream reader does; it acts only for a call
		// the Initialize middleware marked.
		return stack.Deserialize.Add(tap, middleware.After)
	}
}

// --------------------------------------------------------------------------
// the middleware: prompt leg before next, response leg after
// --------------------------------------------------------------------------

type scanMiddleware struct {
	cfg   Config
	cache *verdictCache
}

func (*scanMiddleware) ID() string { return "PrismaAirsScan" }

// call holds what both legs of one operation share.
type call struct {
	operation     string
	transactionID string
	settings      settings
	streaming     bool
	invokeStyle   bool
	async         bool
	context       string // the newest user turn, sent beside the response (empty: none)
}

func (m *scanMiddleware) HandleInitialize(
	ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler,
) (out middleware.InitializeOutput, md middleware.Metadata, err error) {
	c := &call{}
	var modelID string
	var walker func() walkResult
	switch params := in.Parameters.(type) {
	case *bedrockruntime.ConverseInput:
		c.operation, modelID = "Converse", aws.ToString(params.ModelId)
		walker = func() walkResult {
			return converseRequest(converseRequestTree(params.System, params.PromptVariables, params.Messages))
		}
	case *bedrockruntime.ConverseStreamInput:
		c.operation, modelID, c.streaming = "ConverseStream", aws.ToString(params.ModelId), true
		walker = func() walkResult {
			return converseRequest(converseRequestTree(params.System, params.PromptVariables, params.Messages))
		}
	case *bedrockruntime.InvokeModelInput:
		c.operation, modelID, c.invokeStyle = "InvokeModel", aws.ToString(params.ModelId), true
		walker = func() walkResult { return invokeRequest(params.Body) }
	case *bedrockruntime.InvokeModelWithResponseStreamInput:
		c.operation, modelID, c.invokeStyle, c.streaming = "InvokeModelWithResponseStream", aws.ToString(params.ModelId), true, true
		walker = func() walkResult { return invokeRequest(params.Body) }
	case *bedrockruntime.StartAsyncInvokeInput:
		c.operation, modelID, c.async = "StartAsyncInvoke", aws.ToString(params.ModelId), true
		walker = func() walkResult { return asyncRequest(documentValue(params.ModelInput)) }
	case *bedrockruntime.InvokeModelWithBidirectionalStreamInput:
		// A two-way voice stream: its audio cannot be read as text, and the
		// SDK offers no point where both directions could be held. The call
		// passes unscanned, and each one is logged.
		writeLog(logRecord{leg: "prompt", action: "skipped-operation", operation: "InvokeModelWithBidirectionalStream",
			transactionID: newTransactionID(), note: "two-way streams are not scanned"})
		return next.HandleInitialize(ctx, in)
	default:
		// Not a model invocation (or not this service at all); pass through.
		return next.HandleInitialize(ctx, in)
	}
	c.transactionID = newTransactionID()
	c.settings = m.settingsFor(ctx, modelID)

	// -- leg 1: before the request is serialized, signed, or sent ----------
	if m.cfg.ScanPrompt != Off {
		if blocked := m.promptLeg(ctx, c, walker); blocked != nil {
			return m.blockPrompt(c, blocked)
		}
	}

	var capture *replyCapture
	if c.operation == "Converse" && (m.cfg.ScanResponse != Off || m.cfg.ScanToolCalls != Off) {
		capture = &replyCapture{}
		ctx = middleware.WithStackValue(ctx, replyCaptureKey{}, capture)
	}
	// Stack values belong to this operation: a call the SDK makes inside it
	// (a credential refresh, say) starts with them cleared.
	var stream *streamPlan
	if c.streaming && (m.cfg.ScanResponse != Off || m.cfg.ScanToolCalls != Off) {
		stream = &streamPlan{m: m, call: c}
		ctx = middleware.WithStackValue(ctx, streamPlanKey{}, stream)
	}

	out, md, err = next.HandleInitialize(ctx, in)

	// -- leg 2: after the stack has unwound, before the caller sees it -----
	if err != nil {
		// An AWS error response carries no model output; scanning or blocking
		// it would only mask the real error the SDK is about to return.
		return out, md, err
	}
	if c.async {
		return out, md, nil // the output of StartAsyncInvoke goes to S3
	}
	if c.streaming {
		if stream != nil && !stream.attached() {
			// The reply's bytes never passed the stream tap: nothing of it can
			// be scanned, so the unscannable posture decides.
			writeLog(logRecord{leg: "response", action: "unscannable", operation: c.operation,
				transactionID: c.transactionID, note: "the streamed reply could not be observed"})
			if m.cfg.OnUnscannable == Block {
				closeStream(out.Result)
				return middleware.InitializeOutput{}, md, newBlockedError("response",
					map[string]any{"action": "block", "category": "unscannable"}, c, "")
			}
		}
		return out, md, nil
	}
	return m.responseLeg(ctx, c, out, md, capture)
}

func (m *scanMiddleware) settingsFor(ctx context.Context, modelID string) settings {
	s := settings{
		// Read without the white space around it: a key file saved with CRLF line ends, or ending in a line break.
		apiKey:      strings.TrimFunc(os.Getenv("PRISMA_AIRS_API_KEY"), isWhite),
		profileName: m.cfg.ProfileName,
		profileID:   m.cfg.ProfileID,
		endpoint:    os.Getenv("PRISMA_AIRS_URL"),
		appName:     appNamePrefix,
		appUser:     fromContext(ctx, appUserKey{}, m.cfg.AppUser),
		sessionID:   fromContext(ctx, sessionIDKey{}, m.cfg.SessionID),
		model:       modelID,
		timeout:     m.cfg.Timeout,
	}
	if s.profileName == "" {
		s.profileName = os.Getenv("PRISMA_AIRS_PROFILE_NAME")
	}
	if s.endpoint == "" {
		s.endpoint = DefaultEndpoint
	}
	if m.cfg.AppName != "" {
		s.appName = appNamePrefix + "-" + m.cfg.AppName
	}
	if s.timeout <= 0 {
		s.timeout = defaultTimeout
	}
	return s
}

// promptLeg walks the request and scans what has not been scanned before. It
// returns the blocking verdict, or nil.
func (m *scanMiddleware) promptLeg(ctx context.Context, c *call, walker func() walkResult) map[string]any {
	w := safeWalk(walker)
	if w.unreadable && m.cfg.OnUnscannable == Block {
		// Images, documents held as bytes, binary runs -- or a content shape
		// this package does not recognize -- ride in this request; they
		// cannot be read as text, so the fail-closed posture governs, even
		// when readable text is present alongside.
		writeLog(logRecord{leg: "prompt", action: "unscannable", operation: c.operation, transactionID: c.transactionID,
			note: "content that cannot be read as text"})
		return map[string]any{"action": "block", "category": "unscannable"}
	}
	keys := make([]string, len(w.segments))
	cached := make([]bool, len(w.segments))
	for i, s := range w.segments {
		keys[i] = c.settings.cacheKey("prompt", s.text())
		cached[i] = m.cache.has(keys[i])
	}
	plan := scanPlan(w.segments, cached, m.cfg.chunkLimit(), maxURLs)
	c.context = plan.context
	note := ""
	if w.unreadable {
		note = "content that cannot be read as text passed under OnUnscannable=Allow"
	}
	if plan.unscannable {
		if w.unreadable {
			writeLog(logRecord{leg: "prompt", action: "allow", operation: c.operation, transactionID: c.transactionID,
				note: "nothing readable to scan; OnUnscannable=Allow"})
			return nil
		}
		writeLog(logRecord{leg: "prompt", action: "unscannable", operation: c.operation, transactionID: c.transactionID})
		if m.cfg.OnUnscannable == Block {
			return map[string]any{"action": "block", "category": "unscannable"}
		}
		return nil
	}
	if plan.tooLarge {
		writeLog(logRecord{leg: "prompt", action: "too_large", operation: c.operation, transactionID: c.transactionID,
			note: "the prompt needs more scans than a call may make"})
		return map[string]any{"action": "block", "category": "too_large"}
	}
	hits := 0
	for _, hit := range cached {
		if hit {
			hits++
		}
	}
	if len(plan.chunks) == 0 {
		writeLog(logRecord{leg: "prompt", action: "allow", operation: c.operation, transactionID: c.transactionID,
			cacheHits: hits, note: "every part was scanned before"})
		return nil
	}
	contents := make([]map[string]any, len(plan.chunks))
	for i, chunk := range plan.chunks {
		contents[i] = map[string]any{"prompt": chunk}
	}
	d := m.scanAll(ctx, c, "prompt", contents, true)
	writeLog(logRecord{leg: "prompt", action: d.action(), operation: c.operation, transactionID: c.transactionID,
		ms: d.ms, verdict: d.verdict, err: d.err, refusal: d.refusal, chunks: len(contents), cacheHits: hits, note: note})
	if d.block {
		return d.verdict
	}
	if d.clean {
		var todo []string
		for i, k := range keys {
			if !cached[i] {
				todo = append(todo, k)
			}
		}
		m.cache.store(todo)
	}
	return nil
}

// responseLeg walks the reply, runs its scans (replyLeg), writes a masked copy
// back when masking applies, and delivers a block.
func (m *scanMiddleware) responseLeg(
	ctx context.Context, c *call, out middleware.InitializeOutput, md middleware.Metadata, capture *replyCapture,
) (middleware.InitializeOutput, middleware.Metadata, error) {
	var r replyResult
	switch result := out.Result.(type) {
	case *bedrockruntime.ConverseOutput:
		r = safeReply(func() replyResult {
			if capture != nil {
				if raw, ok := capture.get(); ok {
					if body, ok := parseJSON(raw); ok {
						if tree, ok := body.(map[string]any); ok {
							return converseReply(tree)
						}
					}
				}
			}
			return converseReply(converseOutputTree(result))
		})
	case *bedrockruntime.InvokeModelOutput:
		r = safeReply(func() replyResult { return invokeReply(result.Body) })
	default:
		return out, md, nil
	}
	if r.skip != "" {
		// Embedding vectors and rerank scores hold no text to scan.
		writeLog(logRecord{leg: "response", action: "skipped-" + r.skip, operation: c.operation, transactionID: c.transactionID})
		return out, md, nil
	}
	o := m.replyLeg(ctx, c, r, func() []toolCall { return toolCallsOf(r) }, true)
	if o.sources != nil && !writeBack(out.Result, r, o.sources) {
		o.block = maskUnappliable(o.rec.verdict)
		o.rec.action = "mask-unappliable"
	}
	o.writeLogs("")
	if o.block != nil {
		return m.blockResponse(out, md, c, o.block, o.tool)
	}
	return out, md, nil
}

// replyOutcome is the decision of a response leg: the blocking verdict (nil:
// not blocked) and the tool call it belongs to, the masked sources to write
// back (nil: deliver as it is), and the leg's log lines: the reply's (when its
// action is set), then one per tool call.
type replyOutcome struct {
	block   map[string]any
	tool    string
	sources []string
	rec     logRecord
	tools   []logRecord
}

// writeLogs writes the leg's log lines, the reply's with the note appended.
func (o replyOutcome) writeLogs(note string) {
	if o.rec.action != "" {
		if note != "" {
			o.rec.note = strings.TrimPrefix(o.rec.note+"; "+note, "; ")
		}
		writeLog(o.rec)
	}
	for _, rec := range o.tools {
		writeLog(rec)
	}
}

func maskUnappliable(verdict map[string]any) map[string]any {
	v := map[string]any{"action": "block", "category": "mask_unappliable"}
	if verdict != nil {
		v["scan_id"], v["report_id"] = verdict["scan_id"], verdict["report_id"]
	}
	return v
}

// replyLeg runs the response leg of a reply: its text (unless ScanResponse is
// off) and, as tool events, the tool calls the model wrote (unless
// ScanToolCalls is off). What stops the leg before a scan -- content that
// cannot be read under OnUnscannable=Block, a leg over the size cap -- is
// decided first, and then nothing is sent. Otherwise every scan is sent,
// whatever the others answer: each chunk of the reply, then each tool call.
// The outcome, in this order: the first blocked tool call (its verdict is
// reported), else the first blocked chunk of the reply when masking does not
// apply, else a refused scan or an outage under OnError=Block, else masking,
// else allow. canMask is false for streamed replies, which cannot be
// rewritten.
func (m *scanMiddleware) replyLeg(
	ctx context.Context, c *call, r replyResult, calls func() []toolCall, canMask bool,
) replyOutcome {
	o := replyOutcome{rec: logRecord{leg: "response", operation: c.operation, transactionID: c.transactionID}}
	var contents []map[string]any
	if m.cfg.ScanResponse != Off {
		if contents, o.block = m.replyContents(c, r, &o.rec); o.block != nil {
			return o
		}
	}
	var tools []toolScan
	if m.cfg.ScanToolCalls != Off {
		var stop logRecord
		if tools, o.block, stop = m.toolScans(c, calls()); o.block != nil {
			o.tool, o.tools = stop.tool, []logRecord{stop}
			return o
		}
	}

	var reply decision
	if m.cfg.ScanResponse != Off && o.rec.action == "" {
		reply = m.scanAll(ctx, c, "response", contents, false)
		o.rec.action, o.rec.ms, o.rec.verdict, o.rec.err, o.rec.chunks, o.rec.refusal =
			reply.action(), reply.ms, reply.verdict, reply.err, len(contents), reply.refusal
	}
	var toolOutcomes []scanOutcome
	var owners []string // the tool call of each tool outcome
	for _, t := range tools {
		d := m.scanAll(ctx, c, "response", t.contents, false)
		o.tools = append(o.tools, logRecord{leg: "response", scan: "tool_event", action: d.action(), operation: c.operation,
			transactionID: c.transactionID, ms: d.ms, verdict: d.verdict, err: d.err, refusal: d.refusal,
			chunks: len(t.contents), tool: t.name})
		for range d.outcomes {
			owners = append(owners, t.name)
		}
		toolOutcomes = append(toolOutcomes, d.outcomes...)
	}

	if i := firstBlock(toolOutcomes); i >= 0 {
		o.block, o.tool = toolOutcomes[i].verdict, owners[i]
		return o
	}
	// Masking applies when it is on and the reply was one scan whose verdict
	// carries a masked copy, is not degraded, and has DLP as its only
	// detection.
	maskedCopy := ""
	for _, out := range reply.outcomes {
		if data, ok := maskedData(out.verdict, "response_masked_data"); ok {
			maskedCopy = data
		}
	}
	masking := m.cfg.ApplyMaskedData && maskedCopy != ""
	maskable := false
	if masking && canMask && len(contents) == 1 && len(reply.outcomes) == 1 {
		v := reply.outcomes[0].verdict
		maskable = v != nil && !degraded(v) && dlpOnly(v, false)
	}
	if i := firstBlock(reply.outcomes); i >= 0 && !maskable {
		o.block = reply.outcomes[i].verdict
		return o
	}
	all := append(append([]scanOutcome(nil), reply.outcomes...), toolOutcomes...)
	if i := firstFailure(all, m.cfg.OnError); i >= 0 {
		o.block = map[string]any{"action": "block", "category": "airs_error", "error": all[i].err}
		if j := i - len(reply.outcomes); j >= 0 {
			o.tool = owners[j]
		}
		return o
	}
	if maskable {
		if len(r.copies) > 0 {
			// Another copy of the text stays in the reply whatever is written
			// back: the reply is withheld.
			o.rec.note = "the reply holds another copy of its text that masking cannot rewrite: " +
				strings.Join(r.copies, ", ")
		} else if sources, ok := maskText(maskPieces(r.pieces), maskedCopy); ok {
			o.rec.action, o.sources = "masked", sources
			return o
		}
	}
	if masking {
		// A masked copy that cannot be applied: the reply is withheld rather
		// than delivered unmasked.
		o.rec.action, o.block = "mask-unappliable", maskUnappliable(reply.verdict)
	}
	return o
}

// replyContents gives the scans of a reply's text, or the verdict that stops
// the leg before any scan. A reply decided without a scan has its log line's
// action set in rec.
func (m *scanMiddleware) replyContents(c *call, r replyResult, rec *logRecord) ([]map[string]any, map[string]any) {
	if r.unreadable && m.cfg.OnUnscannable == Block {
		rec.action, rec.note = "unscannable", "content that cannot be read as text"
		return nil, map[string]any{"action": "block", "category": "unscannable"}
	}
	if len(r.pieces) == 0 {
		if r.unreadable {
			rec.action, rec.note = "allow", "nothing readable to scan; OnUnscannable=Allow"
			return nil, nil
		}
		rec.action = "unscannable"
		if m.cfg.OnUnscannable == Block {
			return nil, map[string]any{"action": "block", "category": "unscannable"}
		}
		return nil, nil
	}
	plan := scanPlan([]segment{{pieces: r.pieces}}, []bool{false}, m.cfg.chunkLimit(), responseURLs)
	if plan.tooLarge {
		rec.action, rec.note = "too_large", "the reply needs more scans than a call may make"
		return nil, map[string]any{"action": "block", "category": "too_large"}
	}
	contents := make([]map[string]any, len(plan.chunks))
	for i, chunk := range plan.chunks {
		contents[i] = map[string]any{"response": chunk}
		if c.context != "" {
			contents[i]["prompt"] = c.context
		}
	}
	return contents, nil
}

// firstBlock gives the index of the first block verdict, or -1.
func firstBlock(outcomes []scanOutcome) int {
	for i, o := range outcomes {
		if o.class == "" && o.action == "block" {
			return i
		}
	}
	return -1
}

// firstFailure gives the index of the scan that blocks for want of a verdict
// -- the first refusal, else the first outage under OnError=Block -- or -1.
func firstFailure(outcomes []scanOutcome, onError FailureMode) int {
	for i, o := range outcomes {
		if o.class != "" && !outageClasses[o.class] {
			return i
		}
	}
	if onError == Block {
		for i, o := range outcomes {
			if o.class != "" {
				return i
			}
		}
	}
	return -1
}

// toolScan is the scans of one tool call the model wrote.
type toolScan struct {
	name     string
	contents []map[string]any
}

// toolScans gives the tool-event scans of the tool calls the model wrote, or
// the verdict that stops the leg before any scan (arguments that cannot be
// read under OnUnscannable=Block, arguments over the size cap) with its log
// line, which names the tool.
func (m *scanMiddleware) toolScans(c *call, calls []toolCall) ([]toolScan, map[string]any, logRecord) {
	server := m.cfg.ToolServerName
	if server == "" {
		server = DefaultToolServerName
	}
	var scans []toolScan
	for _, tc := range calls {
		name := tc.name
		if name == "" {
			name = "unknown"
		}
		text, ok, unreadable := readForAIRS(tc.input, true)
		if unreadable && m.cfg.OnUnscannable == Block {
			return nil, map[string]any{"action": "block", "category": "unscannable"},
				logRecord{leg: "response", scan: "tool_event", action: "unscannable", operation: c.operation,
					transactionID: c.transactionID, tool: name, note: "tool arguments that cannot be read"}
		}
		if !ok {
			continue
		}
		serverName := server
		if tc.server != "" {
			serverName = tc.server
		}
		metadata := map[string]any{"ecosystem": "mcp", "method": "tools/call",
			"server_name": cutName(serverName), "tool_invoked": cutName(name)}
		var contents []map[string]any
		rs := []rune(text)
		if len(rs) <= m.cfg.chunkLimit() && countURLs(rs) <= maxURLs {
			contents = []map[string]any{{"tool_event": map[string]any{"metadata": metadata, "input": text}}}
		} else {
			// Arguments too long for one tool event go as several, one per
			// chunk, each with the tool call's metadata, so every part of them
			// gets the checks a tool input gets. The size cap still applies.
			plan := scanPlan([]segment{textSegment(text)}, []bool{false}, m.cfg.chunkLimit(), maxURLs)
			if plan.tooLarge {
				return nil, map[string]any{"action": "block", "category": "too_large"},
					logRecord{leg: "response", scan: "tool_event", action: "too_large", operation: c.operation,
						transactionID: c.transactionID, tool: name}
			}
			for _, chunk := range plan.chunks {
				contents = append(contents, map[string]any{"tool_event": map[string]any{"metadata": metadata, "input": chunk}})
			}
		}
		scans = append(scans, toolScan{name: name, contents: contents})
	}
	return scans, nil, logRecord{}
}

// blockPrompt delivers a prompt-leg block: a *BlockedError, or in respond
// mode a fabricated well-formed output (non-streaming operations only).
func (m *scanMiddleware) blockPrompt(c *call, verdict map[string]any) (middleware.InitializeOutput, middleware.Metadata, error) {
	var md middleware.Metadata
	if m.cfg.OnBlock == BlockRaise || c.streaming || c.async {
		// Streaming outputs cannot be fabricated: their event stream field is
		// unexported in the SDK, so respond mode falls back to raising for
		// ConverseStream and InvokeModelWithResponseStream (seam-notes.md);
		// StartAsyncInvoke has no reply to shape.
		return middleware.InitializeOutput{}, md, newBlockedError("prompt", verdict, c, "")
	}
	message := fmt.Sprintf("This request was blocked by Prisma AIRS (prompt scan, category=%s, scan_id=%s).",
		stringField(verdict, "category"), stringField(verdict, "scan_id"))
	md.Set(blockInfoKey{}, BlockInfo{
		Blocked: true, Leg: "prompt",
		Category: stringField(verdict, "category"), ScanID: stringField(verdict, "scan_id"),
		TransactionID: c.transactionID,
	})
	if c.invokeStyle {
		body, _ := marshalJSON(map[string]any{"prisma_airs_blocked": true, "message": message})
		return middleware.InitializeOutput{Result: &bedrockruntime.InvokeModelOutput{
			Body:        body,
			ContentType: aws.String("application/json"),
		}}, md, nil
	}
	return middleware.InitializeOutput{Result: &bedrockruntime.ConverseOutput{
		Metrics: &types.ConverseMetrics{LatencyMs: aws.Int64(0)},
		Output: &types.ConverseOutputMemberMessage{Value: types.Message{
			Role:    types.ConversationRoleAssistant,
			Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: message}},
		}},
		StopReason: types.StopReasonContentFiltered,
		Usage: &types.TokenUsage{
			InputTokens: aws.Int32(0), OutputTokens: aws.Int32(0), TotalTokens: aws.Int32(0),
		},
	}}, md, nil
}

// blockResponse delivers a response-leg block: a *BlockedError, or in respond
// mode the real output rewritten in place.
func (m *scanMiddleware) blockResponse(
	out middleware.InitializeOutput, md middleware.Metadata, c *call, verdict map[string]any, tool string,
) (middleware.InitializeOutput, middleware.Metadata, error) {
	if m.cfg.OnBlock == BlockRaise {
		return middleware.InitializeOutput{}, md, newBlockedError("response", verdict, c, tool)
	}
	message := fmt.Sprintf("The model response was withheld by Prisma AIRS (category=%s, scan_id=%s).",
		stringField(verdict, "category"), stringField(verdict, "scan_id"))
	if !replaceResponseText(out, message) {
		// Nothing recognizable to rewrite; withhold by raising instead.
		return middleware.InitializeOutput{}, md, newBlockedError("response", verdict, c, tool)
	}
	if result, ok := out.Result.(*bedrockruntime.ConverseOutput); ok {
		result.StopReason = types.StopReasonContentFiltered
	}
	md.Set(blockInfoKey{}, BlockInfo{
		Blocked: true, Leg: "response",
		Category: stringField(verdict, "category"), ScanID: stringField(verdict, "scan_id"),
		TransactionID: c.transactionID, ToolName: tool,
	})
	return out, md, nil
}

// replaceResponseText withholds the model's output and puts the given notice
// in its place: the whole content list becomes one text block, which is what a
// respond-mode block wants -- nothing of the original may survive. Returns
// false when the output shape is not recognized.
func replaceResponseText(out middleware.InitializeOutput, text string) bool {
	switch result := out.Result.(type) {
	case *bedrockruntime.ConverseOutput:
		result.Output = &types.ConverseOutputMemberMessage{Value: types.Message{
			Role:    types.ConversationRoleAssistant,
			Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: text}},
		}}
		return true
	case *bedrockruntime.InvokeModelOutput:
		body, _ := marshalJSON(map[string]any{"prisma_airs": "response replaced", "text": text})
		result.Body = body
		result.ContentType = aws.String("application/json")
		return true
	}
	return false
}

// writeBack writes masked sources in place of the reply's maskable pieces: a
// Converse reply's top-level text blocks, or an InvokeModel body at the same
// paths in its own dialect (serialized again). Every other block stays as it
// was, and stopReason is not touched.
func writeBack(result any, r replyResult, sources []string) bool {
	switch out := result.(type) {
	case *bedrockruntime.ConverseOutput:
		msg, ok := out.Output.(*types.ConverseOutputMemberMessage)
		if !ok {
			return false
		}
		for i, p := range r.pieces {
			if !p.maskable || sources[i] == p.source {
				continue
			}
			index, ok := blockIndex(p.path)
			if !ok || index >= len(msg.Value.Content) {
				return false
			}
			text, ok := msg.Value.Content[index].(*types.ContentBlockMemberText)
			if !ok || text.Value != p.source {
				return false
			}
			text.Value = sources[i]
		}
		return true
	case *bedrockruntime.InvokeModelOutput:
		body, ok := parseJSON(out.Body)
		if !ok {
			return false
		}
		for i, p := range r.pieces {
			if !p.maskable || sources[i] == p.source {
				continue
			}
			if body, ok = setAt(body, p.path, sources[i]); !ok {
				return false
			}
		}
		raw, err := marshalJSON(body)
		if err != nil {
			return false
		}
		out.Body = raw
		return true
	}
	return false
}

// blockIndex reads the content index of a Converse reply path
// (output, message, content, index, text).
func blockIndex(path []any) (int, bool) {
	if len(path) != 5 {
		return 0, false
	}
	i, ok := path[3].(int)
	return i, ok
}

func setAt(node any, path []any, value string) (any, bool) {
	if len(path) == 0 {
		old, ok := node.(string)
		return value, ok && old != ""
	}
	switch step := path[0].(type) {
	case string:
		m, ok := node.(map[string]any)
		if !ok {
			return node, false
		}
		v, ok := setAt(m[step], path[1:], value)
		if !ok {
			return node, false
		}
		m[step] = v
		return m, true
	case int:
		l, ok := node.([]any)
		if !ok || step >= len(l) {
			return node, false
		}
		v, ok := setAt(l[step], path[1:], value)
		if !ok {
			return node, false
		}
		l[step] = v
		return l, true
	}
	return node, false
}

// --------------------------------------------------------------------------
// one scan: build the request, call AIRS, classify the answer
// --------------------------------------------------------------------------

type settings struct {
	apiKey, profileName, profileID, endpoint string
	appName, appUser, sessionID, model       string
	timeout                                  time.Duration
}

func (s settings) cacheKey(kind, text string) string {
	return cacheKey(s.apiKey, s.endpoint, s.profileName, s.profileID, kind, text)
}

// scanOutcome is one scan's result: a verdict (action allow or block), or an
// error class. The classes timeout, connect, http_5xx, http_429, bad_answer,
// degraded and config are outages, which follow OnError; any other class
// (http_4xx, http_3xx, encode) is a refusal, which blocks whatever OnError
// says: content can provoke a refusal, so it must not pick the posture.
type scanOutcome struct {
	verdict map[string]any
	action  string
	class   string
	err     string
}

var outageClasses = map[string]bool{"timeout": true, "connect": true, "http_5xx": true, "http_429": true,
	"bad_answer": true, "degraded": true, "config": true}

// decision is the outcome of a leg made of one or more scans.
type decision struct {
	refusal  bool // AIRS refused a request, or it could not be encoded
	block    bool
	clean    bool // every scan came back as a clean allow (cacheable)
	verdict  map[string]any
	err      string
	ms       float64
	outcomes []scanOutcome
}

func (d decision) action() string {
	switch {
	case d.err != "":
		return "error"
	case d.block:
		return "block"
	}
	return "allow"
}

// combine decides a leg from its scans: a block verdict blocks; then a refusal blocks; then an
// outage follows the posture; otherwise the leg is allowed.
func combine(outcomes []scanOutcome, onError FailureMode) decision {
	d := decision{outcomes: outcomes, clean: len(outcomes) > 0}
	for _, o := range outcomes {
		if o.class == "" && o.action == "block" {
			d.block, d.verdict, d.clean = true, o.verdict, false
			return d
		}
	}
	for _, o := range outcomes {
		if o.class != "" && !outageClasses[o.class] {
			d.block, d.clean, d.err, d.refusal = true, false, o.err, true
			d.verdict = map[string]any{"action": "block", "category": "airs_error", "error": o.err}
			return d
		}
	}
	for _, o := range outcomes {
		if o.class != "" {
			d.clean, d.err = false, o.err
			if onError == Block {
				d.block = true
				d.verdict = map[string]any{"action": "block", "category": "airs_error", "error": o.err}
			}
			return d
		}
	}
	for _, o := range outcomes {
		d.verdict = o.verdict
		if !cacheable(o.verdict) {
			d.clean = false
		}
	}
	return d
}

// scanAll sends each contents item as its own scan request (only the last
// contents item of a request is scanned, so items are never batched) and
// combines the answers. With stopEarly, as on the prompt leg, it stops at the
// first block or refusal; the response leg sends every item, whatever the
// others answer.
func (m *scanMiddleware) scanAll(ctx context.Context, c *call, leg string, contents []map[string]any, stopEarly bool) decision {
	started := time.Now()
	var outcomes []scanOutcome
	for _, item := range contents {
		o := m.scanOne(ctx, c, item)
		outcomes = append(outcomes, o)
		if o.class == "" && m.cfg.OnVerdict != nil {
			m.observe(leg, o.verdict)
		}
		if stopEarly && ((o.class == "" && o.action == "block") || (o.class != "" && !outageClasses[o.class])) {
			break
		}
	}
	d := combine(outcomes, m.cfg.OnError)
	d.ms = float64(time.Since(started).Microseconds()) / 1000.0
	return d
}

func (m *scanMiddleware) observe(leg string, verdict map[string]any) {
	defer func() {
		if r := recover(); r != nil {
			warning, _ := marshalJSON(map[string]any{"warning": "OnVerdict callback panicked", "error": fmt.Sprintf("%v", r)})
			log.Printf("prisma_airs %s", warning)
		}
	}()
	m.cfg.OnVerdict(leg, verdict)
}

// keyPlaceholder stands for the API key in any error text.
const keyPlaceholder = "[api key]"

// scanOne sends one scan. No error text it gives ever holds the API key: as a backstop, the key is replaced by a
// placeholder wherever an answer or a failure would quote it.
func (m *scanMiddleware) scanOne(ctx context.Context, c *call, content map[string]any) scanOutcome {
	o := m.sendScan(ctx, c, content)
	if key := c.settings.apiKey; key != "" && o.err != "" {
		o.err = strings.ReplaceAll(o.err, key, keyPlaceholder)
	}
	return o
}

// holdsControl reports a control character (U+0000 to U+001F, U+007F to U+009F), which no HTTP header can carry.
func holdsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return true
		}
	}
	return false
}

func (m *scanMiddleware) sendScan(ctx context.Context, c *call, content map[string]any) scanOutcome {
	s := c.settings
	aiProfile := map[string]any{}
	if s.profileID != "" {
		aiProfile["profile_id"] = s.profileID
	}
	if s.profileName != "" {
		aiProfile["profile_name"] = s.profileName
	}
	if s.apiKey == "" || len(aiProfile) == 0 {
		return scanOutcome{class: "config", err: "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set"}
	}
	if holdsControl(s.apiKey) {
		// A key no header can carry: the request cannot be built, a refusal whatever OnError says. The message
		// never quotes the key.
		return scanOutcome{class: "encode", err: "PRISMA_AIRS_API_KEY holds a control character"}
	}
	// AIRS refuses a value longer than its field's limit, and a refusal
	// blocks: each limited value is fitted to its limit.
	metadata := map[string]any{"app_name": fitField(s.appName, fieldLimits["app_name"])}
	if s.appUser != "" {
		metadata["app_user"] = fitField(s.appUser, fieldLimits["app_user"])
	}
	if s.model != "" {
		metadata["ai_model"] = fitField(s.model, fieldLimits["ai_model"])
	}
	payload := map[string]any{
		"transaction_id": fitField(c.transactionID, fieldLimits["transaction_id"]),
		"ai_profile":     aiProfile,
		"metadata":       metadata,
		"contents":       []map[string]any{content},
	}
	if s.sessionID != "" {
		payload["session_id"] = fitField(s.sessionID, fieldLimits["session_id"])
	}
	o := scanRequest(ctx, s.endpoint, s.apiKey, payload, s.timeout)
	if o.class != "" {
		return o
	}
	raw, ok := o.verdict["action"]
	if !ok {
		return scanOutcome{class: "bad_answer", err: "scan response carries no action verdict"}
	}
	o.action = strings.ToLower(fmt.Sprintf("%v", raw))
	if o.action != "allow" && o.action != "block" {
		return scanOutcome{class: "bad_answer", err: fmt.Sprintf("unknown scan action %q", o.action)}
	}
	if m.cfg.StrictVerdict && o.action == "allow" && strictDegraded(o.verdict) {
		return scanOutcome{class: "degraded", err: fmt.Sprintf("degraded scan under StrictVerdict (timeout=%v error=%v)",
			o.verdict["timeout"], o.verdict["error"])}
	}
	return o
}

// strictDegraded reports an allow the detection service did not fully
// produce, as StrictVerdict judges it.
func strictDegraded(v map[string]any) bool {
	category := strings.ToLower(stringField(v, "category"))
	return truthy(v["timeout"]) || truthy(v["error"]) || category == "error" || category == "timeout"
}

// degraded reports a verdict that may not carry a masked copy to apply: a
// detection timed out or failed.
func degraded(v map[string]any) bool {
	return v["timeout"] == true || v["error"] == true || nonEmpty(v["errors"])
}

// errRefusedRedirect: a redirect would re-send x-pan-token to whatever host
// the 3xx names, so it is refused.
var errRefusedRedirect = errors.New("prisma airs: refusing to follow redirect")

var scanHTTPClient = &http.Client{
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return errRefusedRedirect
	},
}

// scanRequest POSTs one payload to the AIRS sync-scan endpoint and returns
// the parsed verdict, or the class of the failure.
func scanRequest(ctx context.Context, endpoint, apiKey string, payload map[string]any, timeout time.Duration) scanOutcome {
	if !strings.HasPrefix(strings.ToLower(endpoint), "https://") {
		return scanOutcome{class: "config", err: fmt.Sprintf("refusing non-HTTPS endpoint: %s", endpoint)}
	}
	// A failure while the request is built is reported as a fixed sentence: its own text is never kept.
	body, err := marshalJSON(payload)
	if err != nil {
		return scanOutcome{class: "encode", err: "the scan request could not be encoded"}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(endpoint, "/")+scanPath, bytes.NewReader(body))
	if err != nil {
		return scanOutcome{class: "config", err: "the scan request could not be built from PRISMA_AIRS_URL"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-pan-token", apiKey)
	resp, err := scanHTTPClient.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, errRefusedRedirect):
			return scanOutcome{class: "http_3xx", err: "AIRS answered with a redirect, which is refused"}
		case errors.Is(err, context.DeadlineExceeded):
			return scanOutcome{class: "timeout", err: fmt.Sprintf("timeout reaching AIRS: %v", err)}
		}
		return scanOutcome{class: "connect", err: fmt.Sprintf("network error reaching AIRS: %v", err)}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, answerCap))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return scanOutcome{class: "timeout", err: fmt.Sprintf("timeout reading AIRS response: %v", err)}
		}
		return scanOutcome{class: "connect", err: fmt.Sprintf("reading AIRS response: %v", err)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(raw)
		if len(snippet) > 500 {
			snippet = snippet[:500]
		}
		class := "http_4xx"
		switch {
		case resp.StatusCode == 429:
			class = "http_429"
		case resp.StatusCode >= 500:
			class = "http_5xx"
		case resp.StatusCode < 400:
			class = "http_3xx"
		}
		return scanOutcome{class: class, err: fmt.Sprintf("HTTP %d from AIRS: %s", resp.StatusCode, snippet)}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed == nil {
		return scanOutcome{class: "bad_answer", err: "unexpected scan response shape"}
	}
	return scanOutcome{verdict: parsed}
}

// --------------------------------------------------------------------------
// what a leg sends: segments, chunks and the size cap
// --------------------------------------------------------------------------

// piece is one readable text a walker found.
type piece struct {
	text     string
	maskable bool
	source   string // the string the text was read from (maskable pieces)
	path     []any  // where that string lives in the reply (maskable pieces)
	sentLen  int    // what the piece counts toward the size cap
}

// segment is the pieces of one message (or one member), joined with LF.
type segment struct {
	pieces  []piece
	sentLen int // when set, overrides the pieces' own count
}

func textSegment(s string) segment {
	return segment{pieces: []piece{{text: s, sentLen: utf8.RuneCountInString(s)}}}
}

func (s segment) text() string {
	parts := make([]string, len(s.pieces))
	for i, p := range s.pieces {
		parts[i] = p.text
	}
	return strings.Join(parts, "\n")
}

func (s segment) counted() int {
	if s.sentLen > 0 {
		return s.sentLen
	}
	n := 0
	for _, p := range s.pieces {
		n += p.sentLen
	}
	return n + max(0, len(s.pieces)-1)
}

type plan struct {
	chunks      []string
	tooLarge    bool
	context     string
	unscannable bool
}

// scanPlan joins the segments the cache did not answer, chunks them, applies
// the size cap, and gives the context of the response leg (the newest turn).
func scanPlan(segs []segment, cached []bool, limit, urls int) plan {
	var p plan
	p.unscannable = len(segs) == 0
	if len(segs) > 0 {
		p.context = contextOf(segs[len(segs)-1].text())
	}
	var todo []string
	asSent := 0
	for i, s := range segs {
		if i < len(cached) && cached[i] {
			continue
		}
		todo = append(todo, s.text())
		asSent += s.counted()
	}
	if len(todo) == 0 {
		return p
	}
	asSent += len(todo) - 1
	text := strings.Join(todo, "\n")
	var parts []string
	if text != "" {
		parts, _ = chunks(text, limit, urls)
	}
	if windows(asSent, limit) > maxWindows || len(parts) > maxChunks {
		p.tooLarge = true
		return p
	}
	p.chunks = parts
	return p
}

// windows counts the size windows (as chunks cuts them) a text of n characters needs.
func windows(n, limit int) int {
	if n <= limit {
		return 1
	}
	step := limit - min(chunkOverlap, limit/2)
	return 1 + (n-limit+step-1)/step
}

// contextOf cuts the newest user turn to its first 2,000 characters, and then
// right before its 11th URL start.
func contextOf(text string) string {
	rs := []rune(text)
	if len(rs) > contextChars {
		rs = rs[:contextChars]
	}
	if starts := urlStarts(rs); len(starts) > 10 {
		rs = rs[:starts[10]]
	}
	return string(rs)
}

// --------------------------------------------------------------------------
// the verdict cache
// --------------------------------------------------------------------------

// cacheKey is the lowercase hex SHA-256 of the fields that decide a verdict.
func cacheKey(apiKey, endpoint, profileName, profileID, kind, text string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{apiKey, strings.TrimRight(endpoint, "/"), profileName,
		profileID, kind, text}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// cacheable reports a clean allow: the only verdict ever cached.
func cacheable(v map[string]any) bool {
	if v == nil || v["action"] != "allow" || v["timeout"] == true || v["error"] == true || nonEmpty(v["errors"]) {
		return false
	}
	if category, _ := v["category"].(string); category == "error" || category == "timeout" {
		return false
	}
	_, pm := v["prompt_masked_data"]
	_, rm := v["response_masked_data"]
	return v["masked"] != true && !pm && !rm
}

type verdictCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // front: most recently used
	now     func() time.Time
}

type cacheEntry struct {
	key    string
	stored time.Time
}

func newVerdictCache() *verdictCache {
	return &verdictCache{entries: map[string]*list.Element{}, order: list.New(), now: time.Now}
}

func (c *verdictCache) has(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return false
	}
	if c.now().Sub(el.Value.(*cacheEntry).stored) > cacheTTL {
		c.order.Remove(el)
		delete(c.entries, key)
		return false
	}
	c.order.MoveToFront(el)
	return true
}

func (c *verdictCache) store(keys []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, key := range keys {
		if el, ok := c.entries[key]; ok {
			el.Value.(*cacheEntry).stored = c.now()
			c.order.MoveToFront(el)
			continue
		}
		c.entries[key] = c.order.PushFront(&cacheEntry{key: key, stored: c.now()})
		for c.order.Len() > cacheSize {
			last := c.order.Back()
			c.order.Remove(last)
			delete(c.entries, last.Value.(*cacheEntry).key)
		}
	}
}

func (c *verdictCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// --------------------------------------------------------------------------
// masking write-back
// --------------------------------------------------------------------------

// maskedData returns the masked copy a verdict carries under the given member.
func maskedData(v map[string]any, member string) (string, bool) {
	m, ok := v[member].(map[string]any)
	if !ok {
		return "", false
	}
	data, ok := m["data"].(string)
	return data, ok && data != ""
}

// dlpOnly reports whether DLP is the only detection: the names of the members
// whose value is true, found anywhere under the detection containers, are
// exactly {dlp}. outputScope looks at tool_detected.output_detected only.
func dlpOnly(v map[string]any, outputScope bool) bool {
	found := map[string]bool{}
	if outputScope {
		td, _ := v["tool_detected"].(map[string]any)
		trueNames(td["output_detected"], found)
	} else {
		for _, k := range []string{"prompt_detected", "response_detected", "tool_detected"} {
			trueNames(v[k], found)
		}
	}
	return len(found) == 1 && found["dlp"]
}

func trueNames(node any, found map[string]bool) {
	switch n := node.(type) {
	case map[string]any:
		for k, v := range n {
			if v == true {
				found[k] = true
			} else {
				trueNames(v, found)
			}
		}
	case []any:
		for _, item := range n {
			trueNames(item, found)
		}
	}
}

type maskPiece struct {
	text     string
	source   string
	maskable bool
}

func maskPieces(pieces []piece) []maskPiece {
	out := make([]maskPiece, len(pieces))
	for i, p := range pieces {
		out[i] = maskPiece{text: p.text, source: p.source, maskable: p.maskable}
	}
	return out
}

// maskText maps a masked copy of the joined pieces back to their sources.
// It returns the new sources (unchanged for pieces with no X), or false when
// the leg must be withheld: the copy is not the text sent with X's in it, an
// X falls on a separator or in a piece that is not maskable, a piece's text is
// not its source with spaces only inserted, a JSON source would stop being
// JSON, or nothing would change.
func maskText(pieces []maskPiece, masked string) ([]string, bool) {
	texts := make([]string, len(pieces))
	for i, p := range pieces {
		texts[i] = p.text
	}
	sent := []rune(strings.Join(texts, "\n"))
	copyRunes := []rune(masked)
	if len(sent) != len(copyRunes) {
		return nil, false
	}
	marks := map[int]bool{}
	for i := range sent {
		if sent[i] != copyRunes[i] {
			if copyRunes[i] != 'X' {
				return nil, false
			}
			marks[i] = true
		}
	}
	if len(marks) == 0 {
		return nil, false
	}
	out := make([]string, len(pieces))
	covered, changed, start := 0, false, 0
	for i, p := range pieces {
		n := utf8.RuneCountInString(p.text)
		end := start + n
		inside := false
		for j := start; j < end; j++ {
			if marks[j] {
				inside = true
				covered++
			}
		}
		out[i] = p.source
		if inside {
			if !p.maskable {
				return nil, false
			}
			pos, ok := align([]rune(p.source), []rune(p.text))
			if !ok {
				return nil, false
			}
			src := []rune(p.source)
			repl := make([]rune, len(src))
			for k, at := range pos {
				repl[k] = copyRunes[start+at]
			}
			if isJSONText(p.source) && !isJSONText(string(repl)) {
				return nil, false
			}
			out[i] = string(repl)
			changed = changed || out[i] != p.source
		}
		start = end + 1
	}
	if covered != len(marks) || !changed {
		return nil, false
	}
	return out, true
}

// align gives where each character of src stands in text, when text is src
// with spaces only inserted.
func align(src, text []rune) ([]int, bool) {
	pos := make([]int, 0, len(src))
	j := 0
	for _, ch := range src {
		for j < len(text) && text[j] != ch {
			if text[j] != ' ' {
				return nil, false
			}
			j++
		}
		if j == len(text) {
			return nil, false
		}
		pos = append(pos, j)
		j++
	}
	for ; j < len(text); j++ {
		if text[j] != ' ' {
			return nil, false
		}
	}
	return pos, true
}

// isJSONText reports a text that parses as a JSON object, array or string.
func isJSONText(s string) bool {
	v, ok := parseJSON([]byte(s))
	if !ok {
		return false
	}
	switch v.(type) {
	case map[string]any, []any, string:
		return true
	}
	return false
}

// --------------------------------------------------------------------------
// tool calls the model writes
// --------------------------------------------------------------------------

type toolCall struct {
	name   string
	input  any
	server string
}

// toolCallsOf lists the tool calls a reply carries: Converse toolUse blocks,
// typed tool_use blocks, chat-completions tool_calls and function_call (their
// arguments decoded), and tool_calls with parameters.
func toolCallsOf(r replyResult) (calls []toolCall) {
	defer func() {
		if recover() != nil {
			calls = nil
		}
	}()
	body, _ := r.tree.(map[string]any)
	if body == nil {
		return nil
	}
	blocks := func(content any) {
		items, _ := content.([]any)
		for _, item := range items {
			b, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if kind, ok := b["type"].(string); ok {
				if kind == "tool_use" || kind == "server_tool_use" || kind == "mcp_tool_use" {
					tc := toolCall{name: stringOf(b["name"]), input: inputOf(b)}
					if kind == "mcp_tool_use" {
						tc.server = stringOf(b["server_name"])
					}
					calls = append(calls, tc)
				}
				continue
			}
			if tu, ok := b["toolUse"].(map[string]any); ok {
				calls = append(calls, toolCall{name: stringOf(tu["name"]), input: inputOf(tu)})
			}
		}
	}
	switch r.dialect {
	case "converse", "output":
		out, _ := body["output"].(map[string]any)
		msg, _ := out["message"].(map[string]any)
		blocks(msg["content"])
	case "content":
		blocks(body["content"])
	case "choices":
		choices, _ := body["choices"].([]any)
		for _, ch := range choices {
			c, _ := ch.(map[string]any)
			msg, _ := c["message"].(map[string]any)
			if msg == nil {
				continue
			}
			items, _ := msg["tool_calls"].([]any)
			for _, item := range items {
				tc, _ := item.(map[string]any)
				if fn, ok := tc["function"].(map[string]any); ok {
					calls = append(calls, toolCall{name: stringOf(fn["name"]), input: decodedArguments(fn["arguments"])})
				}
			}
			if fn, ok := msg["function_call"].(map[string]any); ok {
				calls = append(calls, toolCall{name: stringOf(fn["name"]), input: decodedArguments(fn["arguments"])})
			}
		}
	case "text":
		items, _ := body["tool_calls"].([]any)
		for _, item := range items {
			if tc, ok := item.(map[string]any); ok {
				input, present := tc["parameters"]
				if !present {
					input = map[string]any{}
				}
				calls = append(calls, toolCall{name: stringOf(tc["name"]), input: input})
			}
		}
	}
	return calls
}

func inputOf(b map[string]any) any {
	if v, ok := b["input"]; ok {
		return v
	}
	return map[string]any{}
}

// decodedArguments reads chat-completions arguments: a JSON text is parsed, so
// the tool event carries the arguments, not a string holding them.
func decodedArguments(v any) any {
	s, ok := v.(string)
	if !ok {
		if v == nil {
			return map[string]any{}
		}
		return v
	}
	if parsed, ok := parseJSON([]byte(s)); ok {
		return parsed
	}
	return s
}

func stringOf(v any) string {
	s, _ := v.(string)
	return s
}

func cutName(s string) string {
	rs := []rune(s)
	if len(rs) > nameChars {
		rs = rs[:nameChars]
	}
	return string(rs)
}

// --------------------------------------------------------------------------
// streamed replies (ConverseStream, InvokeModelWithResponseStream)
// --------------------------------------------------------------------------

type streamPlanKey struct{}

type replyCaptureKey struct{}

// replyCapture holds a Converse reply's body as it came over the wire. The
// SDK's deserializer drops a union member it does not know (or repeats the
// block before it), so the reply is walked in its wire shape, where nothing
// is lost.
type replyCapture struct {
	mu   sync.Mutex
	body []byte
	ok   bool
}

func (r *replyCapture) get() ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.body, r.ok
}

// streamPlan carries what the stream tap needs from the Initialize step.
type streamPlan struct {
	m    *scanMiddleware
	call *call
	mu   sync.Mutex
	tap  *streamTap
}

func (p *streamPlan) attached() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tap != nil
}

// streamTapMiddleware is the innermost Deserialize middleware: it wraps the
// body of a streamed reply before the SDK's event-stream reader reads it.
type streamTapMiddleware struct{}

func (*streamTapMiddleware) ID() string { return "PrismaAirsStreamTap" }

func (*streamTapMiddleware) HandleDeserialize(
	ctx context.Context, in middleware.DeserializeInput, next middleware.DeserializeHandler,
) (middleware.DeserializeOutput, middleware.Metadata, error) {
	out, md, err := next.HandleDeserialize(ctx, in)
	if err != nil {
		return out, md, err
	}
	if capture, ok := middleware.GetStackValue(ctx, replyCaptureKey{}).(*replyCapture); ok {
		captureReply(out, capture)
		return out, md, err
	}
	plan, ok := middleware.GetStackValue(ctx, streamPlanKey{}).(*streamPlan)
	if !ok {
		return out, md, err
	}
	resp, ok := out.RawResponse.(*smithyhttp.Response)
	if !ok || resp.Response == nil || resp.Body == nil || resp.StatusCode < 200 || resp.StatusCode >= 300 || plan.attached() {
		return out, md, err
	}
	tapCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	tap := &streamTap{src: resp.Body, plan: plan, ctx: tapCtx, cancel: cancel}
	if plan.call.operation == "ConverseStream" {
		tap.asm = &converseAsm{}
	} else {
		tap.asm = &chunkAsm{}
	}
	resp.Body = tap
	plan.mu.Lock()
	plan.tap = tap
	plan.mu.Unlock()
	return out, md, err
}

// captureReply reads a successful reply's body for the walker and hands the
// SDK the same bytes.
func captureReply(out middleware.DeserializeOutput, capture *replyCapture) {
	resp, ok := out.RawResponse.(*smithyhttp.Response)
	if !ok || resp.Response == nil || resp.Body == nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), errorReader{err}))
		return
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	capture.mu.Lock()
	capture.body, capture.ok = raw, true
	capture.mu.Unlock()
}

type errorReader struct{ err error }

func (e errorReader) Read([]byte) (int, error) { return 0, e.err }

// streamTap passes a stream's frames to the SDK's reader, assembles the reply
// from them, and scans it when the stream ends. In observe mode, frames pass
// as they arrive until the first completion frame; in hold mode every frame
// waits for the verdict. A block makes the reader's next read fail with the
// *BlockedError, so the stream ends without its completion frames.
type streamTap struct {
	src     io.ReadCloser
	plan    *streamPlan
	ctx     context.Context
	cancel  context.CancelFunc
	asm     assembler
	ready   bytes.Buffer
	held    [][]byte
	pending []byte // observe mode, chunk streams: the newest frame, held until the next arrives
	broken  bool   // an event the assembler could not take
	holding bool   // observe mode: a completion frame was seen
	done    bool
	err     error
	scanned bool

	closeOnce sync.Once
	mu        sync.Mutex
}

func (t *streamTap) Read(p []byte) (int, error) {
	for t.ready.Len() == 0 {
		if t.err != nil {
			return 0, t.err
		}
		if t.done {
			return 0, io.EOF
		}
		t.step()
	}
	return t.ready.Read(p)
}

func (t *streamTap) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		scanned := t.scanned
		t.mu.Unlock()
		t.cancel()
		if !scanned {
			c := t.plan.call
			writeLog(logRecord{leg: "response", action: "skipped-stream", operation: c.operation,
				transactionID: c.transactionID, note: "the stream was closed before it ended"})
		}
	})
	return t.src.Close()
}

func (t *streamTap) hold() bool { return t.plan.m.cfg.StreamMode == StreamHold }

// step reads one frame and routes it, or finishes the stream at its end.
func (t *streamTap) step() {
	frame, err := readFrame(t.src)
	if err == io.EOF {
		t.finish()
		return
	}
	if err != nil {
		t.fail(err)
		return
	}
	msg, err := eventstream.NewDecoder().Decode(bytes.NewReader(frame), nil)
	if err != nil {
		t.fail(err)
		return
	}
	kind := headerString(msg.Headers, eventstream.MessageTypeHeader)
	if kind != eventstream.EventMessageType {
		// An exception or error frame: the stream reports it and ends. What
		// was held is dropped, so nothing unscanned reaches the reader.
		t.held, t.pending = nil, nil
		t.ready.Write(frame)
		t.markScanned()
		t.done = true
		return
	}
	completes := t.add(headerString(msg.Headers, eventstream.EventTypeHeader), msg.Payload)
	switch {
	case t.hold():
		t.held = append(t.held, frame)
	case t.holding || completes:
		if !t.holding && t.pending != nil {
			t.ready.Write(t.pending) // the last content frame before the completion
			t.pending = nil
		}
		t.holding = true
		t.held = append(t.held, frame)
	case t.plan.call.operation != "ConverseStream":
		// Chunk streams name no completion event of their own: the newest
		// frame waits until the next one arrives, so the last frame of the
		// stream always waits for the verdict.
		if t.pending != nil {
			t.ready.Write(t.pending)
		}
		t.pending = frame
	default:
		t.ready.Write(frame)
	}
}

// add hands an event to the assembler; an event it cannot take makes the
// reply unreadable rather than failing the reader.
func (t *streamTap) add(eventType string, payload []byte) (completes bool) {
	defer func() {
		if recover() != nil {
			t.broken = true
		}
	}()
	return t.asm.add(eventType, payload)
}

func (t *streamTap) fail(err error) {
	t.held, t.pending = nil, nil
	t.markScanned()
	t.err = err
}

func (t *streamTap) markScanned() {
	t.mu.Lock()
	t.scanned = true
	t.mu.Unlock()
}

// finish scans the assembled reply at the end of the stream, then releases
// what was held, or fails the read with the block.
func (t *streamTap) finish() {
	t.markScanned()
	if t.pending != nil {
		t.held = append(t.held, t.pending)
		t.pending = nil
	}
	if blocked := t.plan.scan(t.ctx, t.asm, t.broken); blocked != nil {
		t.held = nil
		if b, ok := blocked.(*BlockedError); ok && t.plan.m.cfg.OnBlock == BlockRespond && t.respond(b) {
			t.done = true
			return
		}
		t.err = blocked
		return
	}
	for _, f := range t.held {
		t.ready.Write(f)
	}
	t.held = nil
	t.done = true
}

// respond ends a blocked stream with a notice instead of an error: a text
// block and a content_filtered stop (ConverseStream), or one chunk
// {"prisma_airs_blocked": true, "message": ...} (a response stream).
func (t *streamTap) respond(blocked *BlockedError) bool {
	message := fmt.Sprintf("The model response was withheld by Prisma AIRS (category=%s, scan_id=%s).",
		blocked.Category, blocked.ScanID)
	type event struct {
		kind    string
		payload map[string]any
	}
	var events []event
	if t.plan.call.operation == "ConverseStream" {
		index := 0
		if a, ok := t.asm.(*converseAsm); ok && !t.hold() {
			for _, i := range a.order {
				index = max(index, i+1)
			}
		}
		if t.hold() {
			events = append(events, event{"messageStart", map[string]any{"role": "assistant"}})
		}
		events = append(events,
			event{"contentBlockDelta", map[string]any{"contentBlockIndex": index, "delta": map[string]any{"text": message}}},
			event{"contentBlockStop", map[string]any{"contentBlockIndex": index}},
			event{"messageStop", map[string]any{"stopReason": string(types.StopReasonContentFiltered)}},
			event{"metadata", map[string]any{"usage": map[string]any{"inputTokens": 0, "outputTokens": 0, "totalTokens": 0},
				"metrics": map[string]any{"latencyMs": 0}}})
	} else {
		chunk, err := marshalJSON(map[string]any{"prisma_airs_blocked": true, "message": message})
		if err != nil {
			return false
		}
		events = append(events, event{"chunk", map[string]any{"bytes": base64.StdEncoding.EncodeToString(chunk)}})
	}
	enc := eventstream.NewEncoder()
	var out bytes.Buffer
	for _, ev := range events {
		payload, err := marshalJSON(ev.payload)
		if err != nil {
			return false
		}
		var hs eventstream.Headers
		hs.Set(eventstream.MessageTypeHeader, eventstream.StringValue(eventstream.EventMessageType))
		hs.Set(eventstream.EventTypeHeader, eventstream.StringValue(ev.kind))
		hs.Set(eventstream.ContentTypeHeader, eventstream.StringValue("application/json"))
		if err := enc.Encode(&out, eventstream.Message{Headers: hs, Payload: payload}); err != nil {
			return false
		}
	}
	t.ready.Write(out.Bytes())
	return true
}

// scan runs the response leg of an assembled reply: its text and its tool
// calls, as replyLeg does for a reply that is not streamed.
func (p *streamPlan) scan(ctx context.Context, asm assembler, broken bool) (blocked error) {
	m, c := p.m, p.call
	defer func() {
		if r := recover(); r != nil {
			warning, _ := marshalJSON(map[string]any{"warning": "stream scan panicked", "error": fmt.Sprintf("%v", r)})
			log.Printf("prisma_airs %s", warning)
			if m.cfg.OnUnscannable == Block {
				blocked = newBlockedError("response", map[string]any{"action": "block", "category": "unscannable"}, c, "")
			}
		}
	}()
	r := asm.reply()
	r.unreadable = r.unreadable || broken
	o := m.replyLeg(ctx, c, r, asm.toolCalls, false)
	o.writeLogs("streamed reply")
	if o.block != nil {
		return newBlockedError("response", o.block, c, o.tool)
	}
	return nil
}

// readFrame reads one event-stream message: a 4-byte total length, then the
// rest of the message.
func readFrame(r io.Reader) ([]byte, error) {
	var head [4]byte
	n, err := io.ReadFull(r, head[:])
	if n == 0 && (err == io.EOF || err == io.ErrUnexpectedEOF) {
		return nil, io.EOF
	}
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	total := binary.BigEndian.Uint32(head[:])
	if total < 16 || total > 24<<20 {
		return nil, fmt.Errorf("prisma airs: event-stream message of %d bytes", total)
	}
	frame := make([]byte, total)
	copy(frame, head[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return frame, nil
}

func headerString(hs eventstream.Headers, name string) string {
	if v := hs.Get(name); v != nil {
		return v.String()
	}
	return ""
}

func closeStream(result any) {
	switch out := result.(type) {
	case *bedrockruntime.ConverseStreamOutput:
		if s := out.GetStream(); s != nil {
			s.Close()
		}
	case *bedrockruntime.InvokeModelWithResponseStreamOutput:
		if s := out.GetStream(); s != nil {
			s.Close()
		}
	}
}

// assembler rebuilds a reply from stream events. add reports whether the
// event completes the reply (its stop and metadata events).
type assembler interface {
	add(eventType string, payload []byte) bool
	reply() replyResult
	toolCalls() []toolCall
}

// converseAsm rebuilds a Converse reply from ConverseStream events (and from
// the same events inside response-stream chunks).
type converseAsm struct {
	blocks     map[int]*blockAsm
	order      []int
	unreadable bool
	fields     []any // the additionalModelResponseFields a messageStop event carries
}

type blockAsm struct {
	kind      string // text, toolUse, reasoning, toolResult, image, unknown
	text      strings.Builder
	input     streamedMember
	start     map[string]any
	citations []any
	results   []any
	redacted  bool
}

// streamedMember gathers one member of a reply across stream deltas: strings are joined, as the reply not streamed
// holds them, and any other value is kept as it came, so the walker reads it as it reads the same member of a whole
// reply. Nothing a delta carries is dropped.
type streamedMember struct {
	text   strings.Builder
	values []any
}

func (s *streamedMember) add(v any) {
	switch x := v.(type) {
	case nil:
	case string:
		s.text.WriteString(x)
	default:
		s.values = append(s.values, v)
	}
}

func (s *streamedMember) empty() bool { return s.text.Len() == 0 && len(s.values) == 0 }

// value is the member as a reply not streamed holds it: the joined text, the one value, or, when they are mixed, the
// text and then each value.
func (s *streamedMember) value() any {
	switch {
	case len(s.values) == 0:
		return s.text.String()
	case len(s.values) == 1 && s.text.Len() == 0:
		return s.values[0]
	}
	var all []any
	if s.text.Len() > 0 {
		all = append(all, s.text.String())
	}
	return append(all, s.values...)
}

// input is a streamed tool input as the reply not streamed holds it: text is parsed as JSON (text that is not JSON is
// scanned as the string it is), and a value streamed as a value is kept.
func (s *streamedMember) input() any {
	if len(s.values) > 0 {
		return s.value()
	}
	return partialJSON(s.text.String())
}

func (a *converseAsm) block(payload map[string]any) *blockAsm {
	if a.blocks == nil {
		a.blocks = map[int]*blockAsm{}
	}
	i := 0
	if n, ok := payload["contentBlockIndex"].(json.Number); ok {
		v, _ := n.Int64()
		i = int(v)
	}
	b, ok := a.blocks[i]
	if !ok {
		b = &blockAsm{}
		a.blocks[i] = b
		a.order = append(a.order, i)
	}
	return b
}

func (a *converseAsm) add(eventType string, payload []byte) bool {
	v, ok := parseJSON(payload)
	body, _ := v.(map[string]any)
	if !ok || body == nil {
		a.unreadable = true
		return false
	}
	return a.event(eventType, body)
}

func (a *converseAsm) event(eventType string, body map[string]any) bool {
	switch eventType {
	case "messageStart", "contentBlockStop":
	case "messageStop", "metadata":
		if f := body["additionalModelResponseFields"]; eventType == "messageStop" && f != nil {
			a.fields = append(a.fields, f)
		}
		return true
	case "contentBlockStart":
		b := a.block(body)
		start, _ := body["start"].(map[string]any)
		switch {
		case start["toolUse"] != nil:
			b.kind, b.start = "toolUse", mapOf(start["toolUse"])
		case start["toolResult"] != nil:
			b.kind = "toolResult"
		case start["image"] != nil:
			b.kind = "image"
		default:
			b.kind = "unknown"
		}
	case "contentBlockDelta":
		b := a.block(body)
		delta, ok := body["delta"].(map[string]any)
		if !ok {
			a.unreadable = true
		}
		for key, val := range delta {
			switch key {
			case "text":
				s, ok := val.(string)
				if !ok {
					a.unreadable = true
				}
				if b.kind == "" {
					b.kind = "text"
				}
				b.text.WriteString(s)
			case "toolUse":
				if b.kind == "" {
					b.kind = "toolUse"
				}
				tu, ok := val.(map[string]any)
				if !ok {
					a.unreadable = true
					break
				}
				b.input.add(tu["input"]) // a string piece of JSON text, or a JSON value kept as it is
			case "reasoningContent":
				rc, ok := val.(map[string]any)
				if !ok {
					a.unreadable = true
					break
				}
				if b.kind == "" {
					b.kind = "reasoning"
				}
				for k, v := range rc {
					switch k {
					case "text":
						s, ok := v.(string)
						if !ok && v != nil {
							a.unreadable = true
						}
						b.text.WriteString(s)
					case "redactedContent":
						if v != nil {
							b.redacted = true
						}
					case "signature":
					default:
						a.unreadable = true // a reasoning member a newer API adds
					}
				}
			case "citation":
				b.citations = append(b.citations, val)
			case "toolResult":
				if b.kind == "" {
					b.kind = "toolResult"
				}
				items, ok := val.([]any)
				if !ok && val != nil {
					a.unreadable = true
				}
				b.results = append(b.results, items...)
			case "image":
				b.kind = "image"
			default:
				a.unreadable = true
			}
		}
	default:
		a.unreadable = true
	}
	return false
}

func (a *converseAsm) content() []any {
	sort.Ints(a.order)
	var out []any
	for _, i := range a.order {
		b := a.blocks[i]
		// A delta of one kind inside a block of another is never dropped: the reply is unreadable.
		textual := b.kind == "" || b.kind == "text" || b.kind == "reasoning"
		if (!textual && b.text.Len() > 0) || (b.kind != "toolUse" && !b.input.empty()) ||
			(b.kind != "toolResult" && len(b.results) > 0) {
			a.unreadable = true
		}
		switch b.kind {
		case "text", "":
			if b.text.Len() > 0 {
				out = append(out, map[string]any{"text": b.text.String()})
			}
		case "toolUse":
			tu := map[string]any{"name": b.start["name"], "toolUseId": b.start["toolUseId"]}
			tu["input"] = b.input.input()
			out = append(out, map[string]any{"toolUse": tu})
		case "reasoning":
			if b.text.Len() > 0 {
				out = append(out, map[string]any{"reasoningContent": map[string]any{"reasoningText": map[string]any{"text": b.text.String()}}})
			}
		case "toolResult":
			out = append(out, map[string]any{"toolResult": map[string]any{"content": b.results}})
		case "image":
			out = append(out, map[string]any{"image": map[string]any{}})
		default:
			out = append(out, map[string]any{"?": unreadableValue{}})
		}
		if len(b.citations) > 0 {
			out = append(out, map[string]any{"citationsContent": map[string]any{"content": []any{}, "citations": b.citations}})
		}
	}
	return out
}

// tree is the reply the events assemble to; the additionalModelResponseFields of
// a ConverseStream messageStop are read like the same member of a Converse reply.
func (a *converseAsm) tree() map[string]any {
	tree := map[string]any{"output": map[string]any{"message": map[string]any{"role": "assistant", "content": a.content()}}}
	switch len(a.fields) {
	case 0:
	case 1:
		tree["additionalModelResponseFields"] = a.fields[0]
	default:
		tree["additionalModelResponseFields"] = append([]any(nil), a.fields...)
	}
	return tree
}

func (a *converseAsm) reply() replyResult {
	r := converseReply(a.tree())
	r.unreadable = r.unreadable || a.unreadable
	return r
}

func (a *converseAsm) toolCalls() []toolCall {
	return toolCallsOf(replyResult{dialect: "converse", tree: a.tree()})
}

// partialJSON parses a tool input streamed in pieces; text that is not JSON is
// scanned as the string it is.
func partialJSON(s string) any {
	if strings.TrimSpace(s) == "" {
		return map[string]any{}
	}
	if v, ok := parseJSON([]byte(s)); ok {
		return v
	}
	return s
}

func mapOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// chunkAsm rebuilds a reply from InvokeModelWithResponseStream chunks. Each
// chunk holds a JSON document in the model's own streaming dialect; the
// dialects are told apart by their members, as in the InvokeModel reply walker.
type chunkAsm struct {
	unreadable         bool
	typed              *typedStreamAsm
	converse           *converseAsm
	chat               *chatStreamAsm
	concat             map[string]map[int]*strings.Builder // results / generation / outputs / generations / completion / text
	paramCalls         []any
	searchQueries      []any // the search queries of a text stream, as each chunk carried them
	toolCallsGenerated bool  // a tool-calls event came, which repeats the text of the tool-call chunks
	raw                []piece
}

// chunkLabels are the members of a stream chunk that are not read as the chunk's own text. A chat stream's citations,
// search results and documents repeat the reply text or the request's documents, its tool-call deltas repeat in the
// tool-calls event that follows them, and its search queries are gathered and read with the reply, as in the reply
// not streamed. The members Amazon Bedrock adds (amazon-bedrock-...) are removed before a chunk is read.
var chunkLabels = map[string]bool{"is_finished": true, "finish_reason": true,
	"stop_reason": true, "index": true, "id": true, "object": true, "created": true, "model": true, "usage": true,
	"system_fingerprint": true, "completionReason": true, "inputTextTokenCount": true, "totalOutputTextTokenCount": true,
	"prompt_token_count": true, "generation_token_count": true, "response": true, "event_type": true,
	"generation_id": true, "p": true, "service_tier": true, "citations": true, "search_queries": true,
	"search_results": true, "documents": true, "tool_call_delta": true}

// Chat-stream events of a reply with one newest message: the text of the tool-call chunks repeats in the tool-calls
// event that follows them, so it is read only when no such event came.
const (
	toolCallChunk      = "tool-calls-chunk"
	toolCallGeneration = "tool-calls-generation"
)

var typedStreamEvents = map[string]bool{"message_start": true, "content_block_start": true, "content_block_delta": true,
	"content_block_stop": true, "message_delta": true, "message_stop": true, "ping": true}

var converseStreamEvents = []string{"messageStart", "contentBlockStart", "contentBlockDelta", "contentBlockStop",
	"messageStop", "metadata"}

func (a *chunkAsm) add(eventType string, payload []byte) bool {
	if eventType != "chunk" {
		a.unreadable = true
		return false
	}
	outer, ok := parseJSON(payload)
	om, _ := outer.(map[string]any)
	encoded, _ := om["bytes"].(string)
	if !ok || om == nil {
		a.unreadable = true
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		a.unreadable = true
		return false
	}
	v, ok := parseJSON(raw)
	chunk, _ := v.(map[string]any)
	if !ok || chunk == nil {
		text, ok, unreadable := readForAIRS(raw, false)
		a.unreadable = a.unreadable || unreadable
		if ok && !blank(text) {
			a.raw = append(a.raw, piece{text: text, sentLen: utf8.RuneCountInString(text)})
		}
		return false
	}
	completes := chunkCompletes(chunk)
	for k := range chunk {
		if strings.HasPrefix(k, "amazon-bedrock-") {
			delete(chunk, k) // metrics, a guardrail's action: labels, before the dialect is told
		}
	}
	if swept(chunk, false) {
		a.unreadable = true
	}
	if kind, ok := chunk["type"].(string); ok {
		if typedStreamEvents[kind] {
			if a.typed == nil {
				a.typed = &typedStreamAsm{}
			}
			a.typed.event(kind, chunk)
			return completes
		}
		if kind == "error" {
			a.unreadable = true
			return completes
		}
	}
	for _, k := range converseStreamEvents {
		if inner, ok := chunk[k].(map[string]any); ok {
			if a.converse == nil {
				a.converse = &converseAsm{}
			}
			a.converse.event(k, inner)
			return completes
		}
	}
	if choices, ok := chunk["choices"].([]any); ok {
		if a.chat == nil {
			a.chat = &chatStreamAsm{}
		}
		a.chat.add(choices)
		return completes
	}
	handled := false
	for _, k := range []string{"outputText", "generation", "completion"} {
		if s, ok := chunk[k].(string); ok {
			index := 0
			if k == "outputText" {
				index = intOf(chunk["index"])
			}
			a.appendText(k, index, s)
			handled = true
		}
	}
	for _, k := range []string{"outputs", "generations"} {
		if items, ok := chunk[k].([]any); ok {
			for i, item := range items {
				m, ok := item.(map[string]any)
				if !ok {
					a.unreadable = true
					continue
				}
				switch s := m["text"].(type) {
				case string:
					a.appendText(k, i, s)
				case nil:
				default:
					a.unreadable = true // a text that is not a string
				}
			}
			handled = true
		}
	}
	if s, ok := chunk["text"].(string); ok {
		switch chunk["event_type"] {
		case toolCallChunk:
			a.appendText(toolCallChunk, 0, s)
		case toolCallGeneration:
			a.toolCallsGenerated = true
			a.appendText("text", 0, s)
		default:
			a.appendText("text", 0, s)
		}
		handled = true
	}
	if calls, ok := chunk["tool_calls"].([]any); ok {
		a.paramCalls = append(a.paramCalls, calls...)
		handled = true
	} else {
		listed(chunk["tool_calls"], func() { a.unreadable = true }) // tool calls that are not a list
	}
	if q := chunk["search_queries"]; q != nil { // the queries the model wrote, read with the reply's text
		a.searchQueries = append(a.searchQueries, q)
	}
	if !handled {
		for k := range chunk {
			if !chunkLabels[k] {
				text, ok, unreadable := readForAIRS(raw, false)
				a.unreadable = a.unreadable || unreadable
				if ok && !blank(text) {
					a.raw = append(a.raw, piece{text: text, sentLen: utf8.RuneCountInString(text)})
				}
				break
			}
		}
	}
	return completes
}

func (a *chunkAsm) appendText(kind string, index int, s string) {
	if a.concat == nil {
		a.concat = map[string]map[int]*strings.Builder{}
	}
	if a.concat[kind] == nil {
		a.concat[kind] = map[int]*strings.Builder{}
	}
	b := a.concat[kind][index]
	if b == nil {
		b = &strings.Builder{}
		a.concat[kind][index] = b
	}
	b.WriteString(s)
}

func (a *chunkAsm) joined(kind string) []string {
	parts := a.concat[kind]
	var idx []int
	for i := range parts {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	out := make([]string, len(idx))
	for k, i := range idx {
		out[k] = parts[i].String()
	}
	return out
}

// bodies gives the assembled reply in each dialect the stream spoke, in the
// shape of a whole InvokeModel reply of that dialect.
func (a *chunkAsm) bodies() []map[string]any {
	var out []map[string]any
	if a.typed != nil {
		out = append(out, map[string]any{"content": a.typed.content()})
	}
	if a.converse != nil {
		out = append(out, map[string]any{"output": map[string]any{"message": map[string]any{"content": a.converse.content()}}})
	}
	if a.chat != nil {
		out = append(out, map[string]any{"choices": a.chat.choices()})
	}
	items := func(member string, texts []string) []any {
		l := make([]any, len(texts))
		for i, s := range texts {
			l[i] = map[string]any{member: s}
		}
		return l
	}
	if t := a.joined("outputText"); len(t) > 0 {
		out = append(out, map[string]any{"results": items("outputText", t)})
	}
	if t := a.joined("generation"); len(t) > 0 {
		out = append(out, map[string]any{"generation": strings.Join(t, "")})
	}
	if t := a.joined("outputs"); len(t) > 0 {
		out = append(out, map[string]any{"outputs": items("text", t)})
	}
	if t := a.joined("generations"); len(t) > 0 {
		out = append(out, map[string]any{"generations": items("text", t)})
	}
	t := a.joined("text")
	if !a.toolCallsGenerated {
		t = append(t, a.joined(toolCallChunk)...)
	}
	if len(t) > 0 || len(a.paramCalls) > 0 || len(a.searchQueries) > 0 {
		body := map[string]any{"text": strings.Join(t, "")}
		if len(a.paramCalls) > 0 {
			body["tool_calls"] = a.paramCalls
		}
		if len(a.searchQueries) > 0 {
			var queries []any
			for _, q := range a.searchQueries {
				if list, ok := q.([]any); ok {
					queries = append(queries, list...)
				} else {
					queries = append(queries, q)
				}
			}
			body["search_queries"] = queries
		}
		out = append(out, body)
	}
	if t := a.joined("completion"); len(t) > 0 {
		out = append(out, map[string]any{"completion": strings.Join(t, "")})
	}
	return out
}

func (a *chunkAsm) reply() replyResult {
	bodies := a.bodies() // first: building them can find a value the reply cannot hold
	r := replyResult{dialect: "stream", unreadable: a.unreadable ||
		(a.typed != nil && a.typed.unreadable) || (a.chat != nil && a.chat.unreadable) ||
		(a.converse != nil && a.converse.unreadable)}
	for _, body := range bodies {
		part := invokeReplyTree(body, nil)
		r.pieces = append(r.pieces, part.pieces...)
		r.unreadable = r.unreadable || part.unreadable
	}
	r.pieces = append(r.pieces, a.raw...)
	for i := range r.pieces {
		r.pieces[i].maskable = false
	}
	return r
}

func (a *chunkAsm) toolCalls() []toolCall {
	var calls []toolCall
	for _, body := range a.bodies() {
		calls = append(calls, toolCallsOf(invokeReplyTree(body, nil))...)
	}
	return calls
}

func intOf(v any) int {
	if n, ok := v.(json.Number); ok {
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

// chunkCompletes reports a chunk that ends the reply: a stop or metadata
// event, a finish reason, or the invocation metrics the service adds last.
func chunkCompletes(c map[string]any) bool {
	if kind, _ := c["type"].(string); kind == "message_delta" || kind == "message_stop" {
		return true
	}
	for _, k := range []string{"messageStop", "metadata", "amazon-bedrock-invocationMetrics"} {
		if _, ok := c[k]; ok {
			return true
		}
	}
	for _, k := range []string{"stop_reason", "finish_reason", "completionReason", "completion_reason"} {
		if c[k] != nil {
			return true
		}
	}
	if c["is_finished"] == true {
		return true
	}
	for _, k := range []string{"choices", "outputs", "generations"} {
		items, _ := c[k].([]any)
		for _, item := range items {
			if m := mapOf(item); m != nil && (m["finish_reason"] != nil || m["stop_reason"] != nil) {
				return true
			}
		}
	}
	return false
}

// typedStreamAsm rebuilds typed content blocks from their streaming events.
type typedStreamAsm struct {
	blocks     map[int]map[string]any
	parts      map[int]*streamedMember // text, thinking or partial tool input
	order      []int
	unreadable bool // a text or thinking streamed as something other than a string
}

// eventIndex is the index of a content block event, and whether it is a whole number.
func eventIndex(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return int(i), err == nil
}

// text adds a piece that must be a string (a text or a thinking); any other value makes the reply unreadable.
func (a *typedStreamAsm) text(i int, v any) {
	s, ok := v.(string)
	if !ok && v != nil {
		a.unreadable = true
	}
	a.parts[i].add(s)
}

func (a *typedStreamAsm) event(kind string, chunk map[string]any) {
	if a.blocks == nil {
		a.blocks, a.parts = map[int]map[string]any{}, map[int]*streamedMember{}
	}
	i, placed := eventIndex(chunk["index"])
	if !placed && (kind == "content_block_start" || kind == "content_block_delta") {
		a.unreadable = true // a block index that is not a number: the event cannot be placed, and another block stays whole
		return
	}
	switch kind {
	case "content_block_start":
		b := map[string]any{}
		for k, v := range mapOf(chunk["content_block"]) {
			b[k] = v
		}
		if _, seen := a.blocks[i]; !seen {
			a.order = append(a.order, i)
		}
		a.blocks[i] = b
		a.parts[i] = &streamedMember{}
		for _, k := range []string{"text", "thinking"} {
			if v, present := b[k]; present {
				a.text(i, v)
			}
		}
	case "content_block_delta":
		b, ok := a.blocks[i]
		if !ok {
			b = map[string]any{"type": "text"}
			a.blocks[i], a.parts[i] = b, &streamedMember{}
			a.order = append(a.order, i)
		}
		delta := mapOf(chunk["delta"])
		switch dt, _ := delta["type"].(string); dt {
		case "text_delta":
			a.text(i, delta["text"])
		case "thinking_delta":
			a.text(i, delta["thinking"])
		case "input_json_delta":
			a.parts[i].add(delta["partial_json"]) // a piece of JSON text, or a JSON value kept as it is
		case "citations_delta":
			b["citations"] = append(listed(b["citations"], func() { a.unreadable = true }), delta["citation"])
		case "signature_delta":
		default:
			b["type"] = "unknown_delta"
		}
	}
}

func (a *typedStreamAsm) content() []any {
	sort.Ints(a.order)
	var out []any
	for _, i := range a.order {
		b := a.blocks[i]
		part := a.parts[i]
		text := part.text.String()
		switch b["type"] {
		case "text":
			b["text"] = text
		case "thinking":
			b["thinking"] = text
		case "tool_use", "server_tool_use", "mcp_tool_use":
			if len(part.values) > 0 || strings.TrimSpace(text) != "" {
				b["input"] = part.input()
			} else if _, ok := b["input"]; !ok {
				b["input"] = map[string]any{}
			}
			out = append(out, b)
			continue
		}
		if len(part.values) > 0 {
			a.unreadable = true // tool input streamed as a value into a block that is not a tool call
		}
		out = append(out, b)
	}
	return out
}

// chatStreamAsm rebuilds chat-completions choices from their deltas. Every member is kept as the reply not streamed
// holds it -- text joined, content parts listed, arguments streamed as a JSON value kept as that value -- or, where a
// whole reply could not hold it either, makes the reply unreadable: nothing a delta carries is dropped.
type chatStreamAsm struct {
	byIndex    map[int]*chatChoice
	unreadable bool
}

type chatChoice struct {
	content                              strings.Builder
	parts                                []any // content parts, when the deltas carry a list
	reasoningContent, reasoning, refusal streamedMember
	text                                 strings.Builder
	hasContent, hasText                  bool
	calls                                map[int]*chatCall
	function                             *chatCall
	annotations                          []any
	transcript                           strings.Builder // an audio reply's transcript, its pieces joined in order
	hasTranscript                        bool
	beside                               []any            // messages that came beside a delta, read whole
	otherNames                           []string         // members outside the delta and the message, in order
	other                                map[string][]any // ... and their values
}

// choiceMembers are the members of a streamed choice that are read as such, or that carry no text of their own.
var choiceMembers = map[string]bool{"index": true, "delta": true, "message": true, "text": true, "finish_reason": true,
	"stop_reason": true, "logprobs": true}

// isPadding reports whether a piece of a choice's obfuscation member holds no free text (a string of at most 256
// characters without white space or "://"): random letters and digits some model services add to every chunk to even
// out chunk sizes. It carries no text, and its pieces joined can make one run long enough to read as binary, so it is
// not read. Any other value is read like any other member of the choice.
func isPadding(name string, v any) bool {
	s, ok := v.(string)
	if name != "obfuscation" || !ok || strings.Contains(s, "://") || utf8.RuneCountInString(s) > 256 {
		return false
	}
	for _, r := range s {
		if isWhite(r) {
			return false
		}
	}
	return true
}

// keep remembers a member of a streamed choice outside its delta and message, to be read too.
func (c *chatChoice) keep(name string, v any) {
	if c.other == nil {
		c.other = map[string][]any{}
	}
	if _, ok := c.other[name]; !ok {
		c.otherNames = append(c.otherNames, name)
	}
	c.other[name] = append(c.other[name], v)
}

// otherText gives the members of a choice outside its delta and message, one per line: the pieces of a member
// streamed as strings joined in order (like a delta), any other value as JSON text.
func (c *chatChoice) otherText() string {
	var lines []string
	for _, name := range c.otherNames {
		values := c.other[name]
		allText := true
		for _, v := range values {
			if _, ok := v.(string); !ok {
				allText = false
			}
		}
		if allText {
			var b strings.Builder
			for _, v := range values {
				b.WriteString(v.(string))
			}
			lines = append(lines, b.String())
			continue
		}
		for _, v := range values {
			if text, ok := v.(string); ok {
				lines = append(lines, text)
			} else if data, err := marshalJSON(v); err == nil {
				lines = append(lines, string(data))
			}
		}
	}
	return strings.Join(lines, "\n")
}

type chatCall struct {
	name, arguments streamedMember
}

// function reads one function delta (of a tool call or a function call): its name and its arguments.
func (a *chatStreamAsm) function(call *chatCall, v any) {
	if v == nil {
		return
	}
	fn, ok := v.(map[string]any)
	if !ok {
		a.unreadable = true
		return
	}
	call.name.add(fn["name"]) // a name that is not a string is kept, and the walker flags it
	call.arguments.add(fn["arguments"])
}

func (a *chatStreamAsm) add(choices []any) {
	if a.byIndex == nil {
		a.byIndex = map[int]*chatChoice{}
	}
	for _, item := range choices {
		ch, ok := item.(map[string]any)
		if !ok {
			a.unreadable = true
			continue
		}
		i := intOf(ch["index"])
		c := a.byIndex[i]
		if c == nil {
			c = &chatChoice{calls: map[int]*chatCall{}}
			a.byIndex[i] = c
		}
		switch s := ch["text"].(type) {
		case nil:
		case string:
			c.text.WriteString(s)
			c.hasText = true
		default:
			a.unreadable = true // a text that is not a string, like a delta that is not an object
			c.keep("text", s)
		}
		// Some models stream each piece as a whole message: it is read as the delta. A message beside a delta is read
		// too, whole, after the pieces (its text may be read twice, and its tool calls are scanned). A delta or
		// message that is not an object makes the reply unreadable, and its text is still read.
		var delta map[string]any
		for _, k := range []string{"delta", "message"} {
			switch d := ch[k].(type) {
			case nil:
				continue
			case map[string]any:
				if delta == nil {
					delta = d
				} else {
					c.beside = append(c.beside, d)
				}
			default:
				a.unreadable = true // a delta that is not an object
				c.keep(k, d)
			}
		}
		var names []string
		for k := range ch {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			if !choiceMembers[k] && ch[k] != nil && !isPadding(k, ch[k]) {
				c.keep(k, ch[k]) // a member the assembler does not know is read as well; padding is not
			}
		}
		switch v := delta["content"].(type) {
		case nil:
		case string:
			c.content.WriteString(v)
			c.hasContent = true
		case []any:
			c.parts = append(c.parts, v...)
			c.hasContent = true
		default:
			a.unreadable = true
		}
		c.reasoningContent.add(delta["reasoning_content"])
		c.reasoning.add(delta["reasoning"])
		c.refusal.add(delta["refusal"])
		calls, ok := delta["tool_calls"].([]any)
		if !ok && delta["tool_calls"] != nil {
			a.unreadable = true
		}
		for k, tc := range calls {
			t, ok := tc.(map[string]any)
			if !ok {
				a.unreadable = true
				continue
			}
			idx := k
			if _, ok := t["index"]; ok {
				idx = intOf(t["index"])
			}
			call := c.calls[idx]
			if call == nil {
				call = &chatCall{}
				c.calls[idx] = call
			}
			a.function(call, t["function"])
		}
		if fc := delta["function_call"]; fc != nil {
			if c.function == nil {
				c.function = &chatCall{}
			}
			a.function(c.function, fc)
		}
		switch notes := delta["annotations"].(type) {
		case nil:
		case []any:
			c.annotations = append(c.annotations, notes...)
		default:
			a.unreadable = true
		}
		switch audio := delta["audio"].(type) { // an audio reply streams its transcript in pieces
		case nil:
		case map[string]any:
			switch piece := audio["transcript"].(type) {
			case nil:
			case string:
				c.transcript.WriteString(piece)
				c.hasTranscript = true
			default:
				a.unreadable = true
			}
			if present(audio["data"]) {
				a.unreadable = true // the audio itself, like other binary content
			}
		default:
			a.unreadable = true
		}
	}
}

func (a *chatStreamAsm) choices() []any {
	var idx []int
	for i := range a.byIndex {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	var out []any
	for _, i := range idx {
		c := a.byIndex[i]
		msg := map[string]any{"role": "assistant", "content": nil}
		switch {
		case len(c.parts) > 0:
			// Content streamed as a list of parts; text streamed as strings beside it goes as one more text part.
			parts := c.parts
			if c.content.Len() > 0 {
				parts = append([]any{map[string]any{"type": "text", "text": c.content.String()}}, parts...)
			}
			msg["content"] = parts
		case c.hasContent:
			msg["content"] = c.content.String()
		}
		for k, b := range map[string]*streamedMember{"reasoning_content": &c.reasoningContent, "reasoning": &c.reasoning, "refusal": &c.refusal} {
			if !b.empty() {
				msg[k] = b.value()
			}
		}
		var cidx []int
		for k := range c.calls {
			cidx = append(cidx, k)
		}
		sort.Ints(cidx)
		var calls []any
		for _, k := range cidx {
			calls = append(calls, map[string]any{"function": map[string]any{"name": c.calls[k].name.value(),
				"arguments": c.calls[k].arguments.value()}})
		}
		if len(calls) > 0 {
			msg["tool_calls"] = calls
		}
		if c.function != nil {
			msg["function_call"] = map[string]any{"name": c.function.name.value(), "arguments": c.function.arguments.value()}
		}
		if len(c.annotations) > 0 {
			msg["annotations"] = c.annotations
		}
		if c.hasTranscript {
			msg["audio"] = map[string]any{"transcript": c.transcript.String()}
		}
		choice := map[string]any{"message": msg}
		if c.hasText {
			choice["text"] = c.text.String()
		}
		out = append(out, choice)
		for _, m := range c.beside {
			out = append(out, map[string]any{"message": m})
		}
		if len(c.otherNames) > 0 {
			out = append(out, map[string]any{"text": c.otherText()})
		}
	}
	return out
}

// --------------------------------------------------------------------------
// SDK values to their wire shape
// --------------------------------------------------------------------------

// unreadableValue stands for a value the SDK holds that cannot be read: an
// unknown union member, a member type this file does not know, a document
// that cannot be decoded. Every walker treats it as unreadable.
type unreadableValue struct{}

// unknownMember is the wire shape of a union member this file does not list.
func unknownMember(v any) map[string]any {
	if u, ok := v.(*types.UnknownUnionMember); ok && u != nil {
		return map[string]any{u.Tag: unreadableValue{}}
	}
	return map[string]any{"?": unreadableValue{}}
}

// documentValue decodes a smithy document into plain values (numbers keep
// their literal). It reads the document's own JSON: a document the
// application built (NewLazyDocument) cannot be unmarshaled into an empty
// interface, but both kinds marshal.
func documentValue(d document.Interface) (out any) {
	defer func() {
		if recover() != nil {
			out = unreadableValue{}
		}
	}()
	if d == nil {
		return nil
	}
	raw, err := d.MarshalSmithyDocument()
	if err != nil {
		return unreadableValue{}
	}
	v, ok := parseJSON(raw)
	if !ok {
		return unreadableValue{}
	}
	return v
}

func converseRequestTree(system []types.SystemContentBlock, vars map[string]types.PromptVariableValues, messages []types.Message) map[string]any {
	tree := map[string]any{}
	if system != nil {
		l := make([]any, len(system))
		for i, b := range system {
			l[i] = systemBlockTree(b)
		}
		tree["system"] = l
	}
	if vars != nil {
		m := map[string]any{}
		for name, v := range vars {
			switch x := v.(type) {
			case nil:
				m[name] = nil
			case *types.PromptVariableValuesMemberText:
				m[name] = map[string]any{"text": x.Value}
			default:
				m[name] = unknownMember(v)
			}
		}
		tree["promptVariables"] = m
	}
	if messages != nil {
		l := make([]any, len(messages))
		for i, msg := range messages {
			l[i] = messageTree(msg)
		}
		tree["messages"] = l
	}
	return tree
}

func converseOutputTree(out *bedrockruntime.ConverseOutput) map[string]any {
	tree := map[string]any{}
	switch o := out.Output.(type) {
	case nil:
	case *types.ConverseOutputMemberMessage:
		tree["output"] = map[string]any{"message": messageTree(o.Value)}
	default:
		tree["output"] = unknownMember(o)
	}
	// The members that can hold another copy of the reply's text (copiesOf):
	// the model's own members the caller asked for, and a guardrail's trace,
	// which is not walked (only whether it holds anything counts).
	if out.AdditionalModelResponseFields != nil {
		tree["additionalModelResponseFields"] = documentValue(out.AdditionalModelResponseFields)
	}
	if out.Trace != nil {
		if g := out.Trace.Guardrail; g != nil &&
			(len(g.ModelOutput) > 0 || len(g.InputAssessment) > 0 || len(g.OutputAssessments) > 0 || g.ActionReason != nil) {
			tree["trace"] = map[string]any{"guardrail": map[string]any{"?": unreadableValue{}}}
		}
	}
	return tree
}

func messageTree(msg types.Message) map[string]any {
	m := map[string]any{"role": string(msg.Role)}
	if msg.Content != nil {
		l := make([]any, len(msg.Content))
		for i, b := range msg.Content {
			l[i] = blockTree(b)
		}
		m["content"] = l
	}
	return m
}

func optional(m map[string]any, key string, v *string) {
	if v != nil {
		m[key] = *v
	}
}

func systemBlockTree(b types.SystemContentBlock) any {
	switch x := b.(type) {
	case nil:
		return nil
	case *types.SystemContentBlockMemberText:
		return map[string]any{"text": x.Value}
	case *types.SystemContentBlockMemberGuardContent:
		return map[string]any{"guardContent": guardTree(x.Value)}
	case *types.SystemContentBlockMemberCachePoint:
		return map[string]any{"cachePoint": cachePointTree(x.Value)}
	}
	return unknownMember(b)
}

func cachePointTree(cp types.CachePointBlock) map[string]any {
	m := map[string]any{}
	if cp.Type != "" {
		m["type"] = string(cp.Type)
	}
	if cp.Ttl != "" {
		m["ttl"] = string(cp.Ttl)
	}
	return m
}

func guardTree(g types.GuardrailConverseContentBlock) any {
	switch x := g.(type) {
	case nil:
		return nil
	case *types.GuardrailConverseContentBlockMemberText:
		t := map[string]any{}
		optional(t, "text", x.Value.Text)
		if x.Value.Qualifiers != nil {
			q := make([]any, len(x.Value.Qualifiers))
			for i, v := range x.Value.Qualifiers {
				q[i] = string(v)
			}
			t["qualifiers"] = q
		}
		return map[string]any{"text": t}
	case *types.GuardrailConverseContentBlockMemberImage:
		return map[string]any{"image": map[string]any{}}
	}
	return unknownMember(g)
}

func blockTree(b types.ContentBlock) any {
	switch x := b.(type) {
	case nil:
		return nil
	case *types.ContentBlockMemberText:
		return map[string]any{"text": x.Value}
	case *types.ContentBlockMemberImage:
		return map[string]any{"image": map[string]any{}}
	case *types.ContentBlockMemberVideo:
		return map[string]any{"video": map[string]any{}}
	case *types.ContentBlockMemberAudio:
		return map[string]any{"audio": map[string]any{}}
	case *types.ContentBlockMemberDocument:
		return map[string]any{"document": documentTree(x.Value)}
	case *types.ContentBlockMemberToolUse:
		tu := map[string]any{}
		optional(tu, "toolUseId", x.Value.ToolUseId)
		optional(tu, "name", x.Value.Name)
		if x.Value.Input != nil {
			tu["input"] = documentValue(x.Value.Input)
		}
		if x.Value.Type != "" {
			tu["type"] = string(x.Value.Type)
		}
		return map[string]any{"toolUse": tu}
	case *types.ContentBlockMemberToolResult:
		tr := map[string]any{}
		optional(tr, "toolUseId", x.Value.ToolUseId)
		if x.Value.Content != nil {
			l := make([]any, len(x.Value.Content))
			for i, item := range x.Value.Content {
				l[i] = toolResultItemTree(item)
			}
			tr["content"] = l
		}
		if x.Value.Status != "" {
			tr["status"] = string(x.Value.Status)
		}
		return map[string]any{"toolResult": tr}
	case *types.ContentBlockMemberSearchResult:
		return map[string]any{"searchResult": searchResultTree(x.Value)}
	case *types.ContentBlockMemberCitationsContent:
		cc := map[string]any{}
		if x.Value.Content != nil {
			l := make([]any, len(x.Value.Content))
			for i, g := range x.Value.Content {
				if t, ok := g.(*types.CitationGeneratedContentMemberText); ok {
					l[i] = map[string]any{"text": t.Value}
				} else if g == nil {
					l[i] = nil
				} else {
					l[i] = unknownMember(g)
				}
			}
			cc["content"] = l
		}
		if x.Value.Citations != nil {
			l := make([]any, len(x.Value.Citations))
			for i, c := range x.Value.Citations {
				l[i] = citationTree(c)
			}
			cc["citations"] = l
		}
		return map[string]any{"citationsContent": cc}
	case *types.ContentBlockMemberReasoningContent:
		switch r := x.Value.(type) {
		case nil:
			return map[string]any{"reasoningContent": nil}
		case *types.ReasoningContentBlockMemberReasoningText:
			rt := map[string]any{}
			optional(rt, "text", r.Value.Text)
			optional(rt, "signature", r.Value.Signature)
			return map[string]any{"reasoningContent": map[string]any{"reasoningText": rt}}
		case *types.ReasoningContentBlockMemberRedactedContent:
			return map[string]any{"reasoningContent": map[string]any{"redactedContent": ""}}
		default:
			return map[string]any{"reasoningContent": unknownMember(r)}
		}
	case *types.ContentBlockMemberGuardContent:
		return map[string]any{"guardContent": guardTree(x.Value)}
	case *types.ContentBlockMemberToolAddition:
		return map[string]any{"toolAddition": toolReferenceTree(x.Value.Tool)}
	case *types.ContentBlockMemberToolRemoval:
		return map[string]any{"toolRemoval": toolReferenceTree(x.Value.Tool)}
	case *types.ContentBlockMemberCachePoint:
		return map[string]any{"cachePoint": cachePointTree(x.Value)}
	}
	return unknownMember(b)
}

func toolReferenceTree(ref *types.ToolReference) map[string]any {
	m := map[string]any{}
	if ref != nil {
		t := map[string]any{}
		optional(t, "name", ref.Name)
		optional(t, "serverName", ref.ServerName)
		optional(t, "type", ref.Type)
		m["tool"] = t
	}
	return m
}

func toolResultItemTree(item types.ToolResultContentBlock) any {
	switch x := item.(type) {
	case nil:
		return nil
	case *types.ToolResultContentBlockMemberText:
		return map[string]any{"text": x.Value}
	case *types.ToolResultContentBlockMemberJson:
		if x.Value == nil {
			// The SDK does not validate this member: a tool that failed before
			// it assigned a document leaves nothing to read.
			return map[string]any{"json": unreadableValue{}}
		}
		return map[string]any{"json": documentValue(x.Value)}
	case *types.ToolResultContentBlockMemberDocument:
		return map[string]any{"document": documentTree(x.Value)}
	case *types.ToolResultContentBlockMemberSearchResult:
		return map[string]any{"searchResult": searchResultTree(x.Value)}
	case *types.ToolResultContentBlockMemberImage:
		return map[string]any{"image": map[string]any{}}
	case *types.ToolResultContentBlockMemberVideo:
		return map[string]any{"video": map[string]any{}}
	}
	return unknownMember(item)
}

func documentTree(d types.DocumentBlock) map[string]any {
	m := map[string]any{}
	optional(m, "name", d.Name)
	optional(m, "context", d.Context)
	if d.Format != "" {
		m["format"] = string(d.Format)
	}
	switch s := d.Source.(type) {
	case nil:
	case *types.DocumentSourceMemberText:
		m["source"] = map[string]any{"text": s.Value}
	case *types.DocumentSourceMemberContent:
		l := make([]any, len(s.Value))
		for i, item := range s.Value {
			if t, ok := item.(*types.DocumentContentBlockMemberText); ok {
				l[i] = map[string]any{"text": t.Value}
			} else if item == nil {
				l[i] = nil
			} else {
				l[i] = unknownMember(item)
			}
		}
		m["source"] = map[string]any{"content": l}
	case *types.DocumentSourceMemberBytes:
		m["source"] = map[string]any{"bytes": ""}
	case *types.DocumentSourceMemberS3Location:
		m["source"] = map[string]any{"s3Location": map[string]any{}}
	default:
		m["source"] = unknownMember(s)
	}
	return m
}

func searchResultTree(sr types.SearchResultBlock) map[string]any {
	m := map[string]any{}
	optional(m, "source", sr.Source)
	optional(m, "title", sr.Title)
	if sr.Content != nil {
		l := make([]any, len(sr.Content))
		for i, c := range sr.Content {
			item := map[string]any{}
			optional(item, "text", c.Text)
			l[i] = item
		}
		m["content"] = l
	}
	return m
}

func citationTree(c types.Citation) map[string]any {
	m := map[string]any{}
	optional(m, "title", c.Title)
	optional(m, "source", c.Source)
	if c.SourceContent != nil {
		l := make([]any, len(c.SourceContent))
		for i, s := range c.SourceContent {
			if t, ok := s.(*types.CitationSourceContentMemberText); ok {
				l[i] = map[string]any{"text": t.Value}
			} else if s == nil {
				l[i] = nil
			} else {
				l[i] = unknownMember(s)
			}
		}
		m["sourceContent"] = l
	}
	switch loc := c.Location.(type) {
	case nil:
	case *types.CitationLocationMemberWeb:
		web := map[string]any{}
		optional(web, "url", loc.Value.Url)
		optional(web, "domain", loc.Value.Domain)
		m["location"] = map[string]any{"web": web}
	case *types.CitationLocationMemberDocumentChar:
		m["location"] = map[string]any{"documentChar": map[string]any{}}
	case *types.CitationLocationMemberDocumentPage:
		m["location"] = map[string]any{"documentPage": map[string]any{}}
	case *types.CitationLocationMemberDocumentChunk:
		m["location"] = map[string]any{"documentChunk": map[string]any{}}
	case *types.CitationLocationMemberSearchResultLocation:
		m["location"] = map[string]any{"searchResultLocation": map[string]any{}}
	default:
		m["location"] = unknownMember(loc)
	}
	return m
}

// --------------------------------------------------------------------------
// walkers: requests and replies to pieces of readable text
// --------------------------------------------------------------------------

// walkResult is what the prompt leg sends: segments, the dialect(s) found,
// and whether anything could not be read. skip names an operation that is
// not scanned.
type walkResult struct {
	dialect    string
	segments   []segment
	unreadable bool
	skip       string
}

// replyResult is what the response leg sends. skip is "embedding" or
// "rerank" for replies that hold no text. tree is the reply's wire shape.
type replyResult struct {
	dialect    string
	pieces     []piece
	unreadable bool
	skip       string
	tree       any
	// copies names the members that hold another copy of the reply's text
	// (see copiesOf): with any, a masked copy is never written back.
	copies []string
}

// walk collects the pieces of one segment, and the unreadable flag.
type walk struct {
	pieces     []piece
	unreadable bool
}

func (w *walk) bad() { w.unreadable = true }

// str reads a member that must be a string.
func (w *walk) str(v any, maskable bool, path []any) {
	if _, ok := v.(string); !ok {
		w.bad()
		return
	}
	w.read(v, maskable, false, path)
}

// read reads any value (as jsonTextForAIRS writes it, with asJSON): its flag sets the leg's
// flag, its text is a piece unless blank, never maskable when flagged.
func (w *walk) read(v any, maskable, asJSON bool, path []any) {
	text, ok, unreadable := readForAIRS(v, asJSON)
	if unreadable {
		w.unreadable = true
	}
	if !ok || blank(text) {
		return
	}
	p := piece{text: text, maskable: maskable && !unreadable, sentLen: utf8.RuneCountInString(text)}
	if s, isString := v.(string); isString && !asJSON {
		p.sentLen = min(p.sentLen, utf8.RuneCountInString(s))
		if p.maskable {
			p.source, p.path = s, path
		}
	} else {
		p.maskable = false
		if b, isBytes := v.([]byte); isBytes && !asJSON {
			p.sentLen = min(p.sentLen, utf8.RuneCount(b))
		}
	}
	w.pieces = append(w.pieces, p)
}

func (w *walk) json(v any) { w.read(v, false, true, nil) }

// segs gathers the segments of a leg.
type segs struct {
	list       []segment
	unreadable bool
}

func (s *segs) add(w *walk) {
	s.unreadable = s.unreadable || w.unreadable
	if len(w.pieces) > 0 {
		s.list = append(s.list, segment{pieces: w.pieces})
	}
}

func (s *segs) one(fill func(w *walk)) {
	w := &walk{}
	fill(w)
	s.add(w)
}

// blank: empty, white space only, or nothing but [binary] and white space.
func blank(text string) bool {
	for _, r := range strings.ReplaceAll(text, binaryMark, "") {
		if !isWhite(r) {
			return false
		}
	}
	return true
}

// given: an optional member; null means the same as absent.
func given(d any, k string) bool {
	m, ok := d.(map[string]any)
	return ok && m[k] != nil
}

func has(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}

func at(path []any, more ...any) []any {
	out := make([]any, 0, len(path)+len(more))
	return append(append(out, path...), more...)
}

// listed reads an optional list member: absent, null or empty is no item; any
// other value that is not a list calls bad (it is unreadable) and is no item.
func listed(v any, bad func()) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	if nonEmpty(v) {
		bad()
	}
	return nil
}

// listOf is listed for a walk.
func listOf(w *walk, v any) []any {
	return listed(v, w.bad)
}

func textItem(w *walk, item any) {
	if m, ok := item.(map[string]any); ok && len(m) == 1 && has(m, "text") {
		w.str(m["text"], false, nil)
		return
	}
	w.bad()
}

func setOf(names ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

// The members of each Converse union. A member its table does not list makes
// the leg unreadable; the members it lists are still read.
var (
	contentBlockMembers = setOf("text", "toolUse", "toolResult", "document", "searchResult", "citationsContent",
		"reasoningContent", "guardContent", "toolAddition", "toolRemoval", "cachePoint", "image", "video", "audio")
	systemBlockMembers     = setOf("text", "guardContent", "cachePoint")
	toolResultBlockMembers = setOf("text", "json", "document", "searchResult", "image", "video")
	locationMembers        = setOf("web", "documentChar", "documentPage", "documentChunk", "searchResultLocation")
)

func converseDocument(w *walk, d any) {
	m, ok := d.(map[string]any)
	if !ok {
		w.bad()
		return
	}
	for _, k := range []string{"name", "context"} {
		if given(m, k) {
			w.str(m[k], false, nil)
		}
	}
	src, ok := m["source"].(map[string]any)
	if !ok {
		w.bad()
		return
	}
	for k := range src {
		if k != "text" && k != "content" {
			w.bad() // bytes, s3Location, a member a newer API adds
		}
	}
	switch {
	case given(src, "text"):
		w.str(src["text"], false, nil)
	default:
		items, ok := src["content"].([]any)
		if !ok {
			w.bad()
			return
		}
		for _, item := range items {
			textItem(w, item)
		}
	}
}

func searchResult(w *walk, sr any, typed bool) {
	m, ok := sr.(map[string]any)
	if !ok {
		w.bad()
		return
	}
	for _, k := range []string{"title", "source"} {
		if given(m, k) {
			w.str(m[k], false, nil)
		}
	}
	content, ok := m["content"].([]any)
	if !ok {
		w.bad()
		return
	}
	for _, item := range content {
		if typed {
			anyBlock(w, item, false, nil)
		} else {
			textItem(w, item)
		}
	}
}

func toolResultItem(w *walk, item any) {
	m, ok := item.(map[string]any)
	if !ok || len(m) == 0 {
		w.bad()
		return
	}
	for k := range m {
		if !toolResultBlockMembers[k] {
			w.bad()
			break
		}
	}
	switch {
	case has(m, "text"):
		w.str(m["text"], false, nil)
	case has(m, "json"):
		w.json(m["json"])
	case has(m, "document"):
		converseDocument(w, m["document"])
	case has(m, "searchResult"):
		searchResult(w, m["searchResult"], false)
	default:
		w.bad() // image, video
	}
}

func citation(w *walk, c any) {
	m, ok := c.(map[string]any)
	if !ok {
		w.bad()
		return
	}
	for _, k := range []string{"title", "source"} {
		if given(m, k) {
			w.str(m[k], false, nil)
		}
	}
	for _, item := range listOf(w, m["sourceContent"]) {
		textItem(w, item)
	}
	loc, present := m["location"]
	if !present || loc == nil {
		return
	}
	lm, ok := loc.(map[string]any)
	if !ok {
		w.bad()
		return
	}
	for k := range lm {
		if !locationMembers[k] {
			w.bad()
			break
		}
	}
	if web, present := lm["web"]; present {
		wm, ok := web.(map[string]any)
		if !ok {
			w.bad()
			return
		}
		for _, k := range []string{"url", "domain"} {
			if given(wm, k) {
				w.str(wm[k], false, nil)
			}
		}
	}
}

// converseBlock walks a Converse ContentBlock: the first member of the table
// it holds decides; a member the table does not list makes the leg unreadable.
func converseBlock(w *walk, b any, top bool, path []any) {
	m, ok := b.(map[string]any)
	if !ok || len(m) == 0 {
		w.bad()
		return
	}
	for k := range m {
		if !contentBlockMembers[k] {
			w.bad()
			break
		}
	}
	switch {
	case has(m, "text"):
		w.str(m["text"], top, at(path, "text"))
	case has(m, "toolUse"):
		tu, ok := m["toolUse"].(map[string]any)
		if !ok || !(given(tu, "name") || has(tu, "input")) {
			w.bad()
			return
		}
		if given(tu, "name") {
			w.str(tu["name"], false, nil)
		}
		if has(tu, "input") {
			w.json(tu["input"])
		}
	case has(m, "toolResult"):
		tr, ok := m["toolResult"].(map[string]any)
		items, isList := tr["content"].([]any)
		if !ok || !isList {
			w.bad()
			return
		}
		for _, item := range items {
			toolResultItem(w, item)
		}
	case has(m, "document"):
		converseDocument(w, m["document"])
	case has(m, "searchResult"):
		searchResult(w, m["searchResult"], false)
	case has(m, "citationsContent"):
		cc, ok := m["citationsContent"].(map[string]any)
		if !ok {
			w.bad()
			return
		}
		for _, item := range listOf(w, cc["content"]) {
			textItem(w, item)
		}
		for _, c := range listOf(w, cc["citations"]) {
			citation(w, c)
		}
	case has(m, "reasoningContent"):
		rc, ok := m["reasoningContent"].(map[string]any)
		if !ok {
			w.bad()
			return
		}
		for k := range rc {
			if k != "reasoningText" && k != "redactedContent" {
				w.bad()
				return
			}
		}
		if rt, present := rc["reasoningText"]; present {
			if rtm, ok := rt.(map[string]any); ok {
				w.str(rtm["text"], false, nil)
			} else {
				w.bad()
			}
		} // redactedContent: ciphertext only the provider reads, skipped
	case has(m, "guardContent"):
		gc, ok := m["guardContent"].(map[string]any)
		if !ok || len(gc) != 1 || !has(gc, "text") {
			w.bad()
			return
		}
		tm, ok := gc["text"].(map[string]any)
		if !ok {
			w.bad()
			return
		}
		w.str(tm["text"], false, nil)
	case has(m, "toolAddition") || has(m, "toolRemoval"):
		k := "toolAddition"
		if !has(m, k) {
			k = "toolRemoval"
		}
		ref, ok := mapOf(m[k])["tool"].(map[string]any)
		if !ok {
			w.bad()
			return
		}
		for _, f := range []string{"name", "serverName"} {
			if given(ref, f) {
				w.str(ref[f], false, nil)
			}
		}
	case has(m, "cachePoint"):
		cp, ok := m["cachePoint"].(map[string]any)
		if !ok {
			w.bad()
			return
		}
		for k := range cp {
			if k != "type" && k != "ttl" {
				w.bad()
				break
			}
		}
	default:
		w.bad() // image, video, audio
	}
}

// typedBlock walks a block that names its own type (the Messages-API dialect
// and the content parts of chat-completions bodies).
func typedBlock(w *walk, b map[string]any, top bool, path []any) {
	switch kind := b["type"].(string); kind {
	case "text":
		w.str(b["text"], top, at(path, "text"))
		for _, c := range listOf(w, b["citations"]) {
			cm, ok := c.(map[string]any)
			if !ok {
				w.bad()
			} else if given(cm, "cited_text") {
				w.str(cm["cited_text"], false, nil)
			}
		}
	case "thinking":
		w.str(b["thinking"], false, nil)
	case "redacted_thinking":
	case "tool_use", "server_tool_use", "mcp_tool_use":
		if !(given(b, "name") || has(b, "input")) {
			w.bad()
			return
		}
		if given(b, "name") {
			w.str(b["name"], false, nil)
		}
		if kind == "mcp_tool_use" && given(b, "server_name") {
			w.str(b["server_name"], false, nil)
		}
		if has(b, "input") {
			w.json(b["input"])
		}
	case "tool_result", "mcp_tool_result":
		switch c := b["content"].(type) {
		case nil:
		case string:
			w.str(c, false, nil)
		case []any:
			for _, item := range c {
				anyBlock(w, item, false, nil)
			}
		default:
			w.bad()
		}
	case "document":
		for _, k := range []string{"title", "context"} {
			if given(b, k) {
				w.str(b[k], false, nil)
			}
		}
		src, ok := b["source"].(map[string]any)
		if !ok {
			w.bad()
			return
		}
		switch src["type"] {
		case "text":
			w.str(src["data"], false, nil)
		case "content":
			switch c := src["content"].(type) {
			case string:
				w.str(c, false, nil)
			case []any:
				for _, item := range c {
					anyBlock(w, item, false, nil)
				}
			default:
				w.bad()
			}
		default:
			w.bad() // base64, url, file, and any other source
		}
	case "search_result":
		searchResult(w, b, true)
	default:
		w.bad() // image, image_url, input_audio, audio, video, file, and any other type
	}
}

func anyBlock(w *walk, b any, top bool, path []any) {
	if m, ok := b.(map[string]any); ok {
		if _, typed := m["type"].(string); typed {
			typedBlock(w, m, top, path)
			return
		}
	}
	converseBlock(w, b, top, path)
}

// walkMessages walks every message whose role is not assistant, one segment
// each: user, system, developer, tool, and any role added later.
func walkMessages(s *segs, messages any) {
	list, ok := messages.([]any)
	if !ok {
		s.unreadable = true
		return
	}
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			s.unreadable = true
			continue
		}
		if m["role"] == "assistant" {
			continue
		}
		w := &walk{}
		if given(m, "name") {
			w.str(m["name"], false, nil) // a chat participant name reaches the model too
		}
		switch content := m["content"].(type) {
		case string:
			w.str(content, false, nil)
		case []any:
			for _, b := range content {
				anyBlock(w, b, false, nil)
			}
		default:
			w.bad()
		}
		s.add(w)
	}
}

func walkSystem(s *segs, system any) {
	if system == nil {
		return
	}
	w := &walk{}
	switch sys := system.(type) {
	case string:
		w.str(sys, false, nil)
	case []any:
		for _, b := range sys {
			if m, ok := b.(map[string]any); ok {
				if _, typed := m["type"].(string); !typed {
					for k := range m {
						if !systemBlockMembers[k] {
							w.bad()
							break
						}
					}
				}
			}
			anyBlock(w, b, false, nil)
		}
	default:
		w.bad()
	}
	s.add(w)
}

// converseRequest walks a Converse or ConverseStream request: the system
// prompt, the prompt variables in name order, then every walked message.
func converseRequest(body map[string]any) walkResult {
	s := &segs{}
	walkSystem(s, body["system"])
	if pv, present := body["promptVariables"]; present && pv != nil {
		vars, ok := pv.(map[string]any)
		if !ok {
			s.unreadable = true
		} else {
			names := make([]string, 0, len(vars))
			for name := range vars {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				v := vars[name]
				s.one(func(w *walk) {
					if m, ok := v.(map[string]any); ok && len(m) == 1 && has(m, "text") {
						w.str(m["text"], false, nil)
					} else {
						w.bad()
					}
				})
			}
		}
	}
	if messages, present := body["messages"]; present {
		walkMessages(s, messages)
	}
	return walkResult{dialect: "converse", segments: s.list, unreadable: s.unreadable}
}

// The members the binary sweep leaves out, with the turns that are not walked
// and redacted reasoning: they carry base64 by design.
var skipListed = setOf("redactedContent", "toolUseId", "type", "status", "signature", "qualifiers", "format",
	"citations", "cache_control", "id", "tool_use_id", "is_error")

// swept reports a string of a body (member names aside) that holds a binary
// run or starts with a data URI.
func swept(value any, request bool) bool {
	switch v := value.(type) {
	case string:
		_, _, unreadable := readForAIRS(v, false)
		return unreadable
	case map[string]any:
		if v["type"] == "redacted_thinking" {
			return false
		}
		if request && (v["role"] == "assistant" || v["role"] == "CHATBOT") {
			return false
		}
		for k, item := range v {
			if !skipListed[k] && swept(item, request) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if swept(item, request) {
				return true
			}
		}
	}
	return false
}

var imageMembers = setOf("image", "images", "inputImage", "conditionImage", "maskImage", "referenceImage",
	"sourceImage", "video")

func present(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// taskWalk: image and video generation bodies; members in name order.
func taskWalk(s *segs, node any) {
	switch n := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := n[k]
			if _, isString := v.(string); isString && (k == "text" || k == "negativeText" || k == "maskPrompt") {
				s.one(func(w *walk) { w.str(v, false, nil) })
			} else if imageMembers[k] {
				if present(v) {
					s.unreadable = true
				}
			} else {
				taskWalk(s, v)
			}
		}
	case []any:
		for _, item := range n {
			taskWalk(s, item)
		}
	}
}

func messagesWalk(s *segs, body map[string]any) {
	walkSystem(s, body["system"])
	walkMessages(s, body["messages"])
}

// messageWalk: a body with a top-level message string and chat_history.
func messageWalk(s *segs, body map[string]any) {
	if has(body, "preamble") {
		s.one(func(w *walk) { w.str(body["preamble"], false, nil) })
	}
	lists := map[string][]any{}
	for _, key := range []string{"documents", "chat_history", "tool_results"} {
		if body[key] == nil {
			continue
		}
		l, ok := body[key].([]any)
		if !ok {
			s.unreadable = true
			continue
		}
		lists[key] = l
	}
	for _, item := range lists["documents"] {
		s.one(func(w *walk) { w.json(item) })
	}
	for _, turn := range lists["chat_history"] {
		t, ok := turn.(map[string]any)
		if !ok {
			s.unreadable = true
			continue
		}
		if t["role"] == "CHATBOT" {
			continue
		}
		w := &walk{}
		if given(t, "message") {
			w.str(t["message"], false, nil)
		}
		if has(t, "tool_results") {
			w.json(t["tool_results"])
		}
		s.add(w)
	}
	for _, item := range lists["tool_results"] {
		s.one(func(w *walk) { w.json(item) })
	}
	s.one(func(w *walk) { w.str(body["message"], false, nil) })
}

// textsWalk: embedding requests that carry texts or inputs.
func textsWalk(s *segs, body map[string]any) {
	switch texts := body["texts"].(type) {
	case []any:
		for _, t := range texts {
			s.one(func(w *walk) { w.str(t, false, nil) })
		}
	case string:
		s.one(func(w *walk) { w.str(texts, false, nil) })
	default:
		if nonEmpty(texts) {
			s.unreadable = true
		}
	}
	inputs, isList := body["inputs"].([]any)
	if !isList && nonEmpty(body["inputs"]) {
		s.unreadable = true
	}
	{
		for _, inp := range inputs {
			w := &walk{}
			switch x := inp.(type) {
			case string:
				w.str(x, false, nil)
			case map[string]any:
				content, ok := x["content"].([]any)
				if !ok {
					w.bad()
				}
				for _, part := range content {
					anyBlock(w, part, false, nil)
				}
			default:
				w.bad()
			}
			s.add(w)
		}
	}
	if present(body["images"]) {
		s.unreadable = true
	}
}

func inputTextWalk(s *segs, body map[string]any) {
	s.one(func(w *walk) { w.str(body["inputText"], false, nil) })
	if present(body["inputImage"]) {
		s.unreadable = true
	}
}

// promptWalk: prompt, then every other string member whose name ends in
// prompt, in name order.
func promptWalk(s *segs, body map[string]any) {
	s.one(func(w *walk) { w.str(body["prompt"], false, nil) })
	var more []string
	for k, v := range body {
		if _, isString := v.(string); isString && k != "prompt" && strings.HasSuffix(k, "prompt") {
			more = append(more, k)
		}
	}
	sort.Strings(more)
	for _, k := range more {
		v := body[k]
		s.one(func(w *walk) { w.str(v, false, nil) })
	}
	for _, k := range []string{"images", "image", "init_image", "mask"} {
		if present(body[k]) {
			s.unreadable = true
		}
	}
}

type requestDialect struct {
	name string
	test func(map[string]any) bool
	walk func(*segs, map[string]any)
}

func isList(v any) bool {
	_, ok := v.([]any)
	return ok
}

func isString(v any) bool {
	_, ok := v.(string)
	return ok
}

// Each dialect is named after the member that identifies it.
var requestDialects = []requestDialect{
	{"taskType", func(b map[string]any) bool { return isString(b["taskType"]) }, func(s *segs, b map[string]any) { taskWalk(s, b) }},
	{"messages", func(b map[string]any) bool { return isList(b["messages"]) }, messagesWalk},
	{"message", func(b map[string]any) bool { return isString(b["message"]) }, messageWalk},
	{"texts", func(b map[string]any) bool { return isList(b["texts"]) || isList(b["inputs"]) }, textsWalk},
	{"inputText", func(b map[string]any) bool { return isString(b["inputText"]) }, inputTextWalk},
	{"prompt", func(b map[string]any) bool { return isString(b["prompt"]) }, promptWalk},
}

// invokeRequestTree walks every dialect whose test holds and joins their
// segments; when none yields anything, fallback gives the raw-body result.
func invokeRequestTree(body map[string]any, fallback func() walkResult) walkResult {
	s := &segs{}
	var names []string
	for _, d := range requestDialects {
		if !d.test(body) {
			continue
		}
		part := &segs{}
		d.walk(part, body)
		if len(part.list) > 0 || part.unreadable {
			names = append(names, d.name)
			s.list = append(s.list, part.list...)
			s.unreadable = s.unreadable || part.unreadable
		}
	}
	if len(names) == 0 {
		return fallback()
	}
	return walkResult{dialect: strings.Join(names, "+"), segments: s.list, unreadable: s.unreadable || swept(body, true)}
}

// parseJSON parses a JSON text by RFC 8259 (no NaN or Infinity, numbers of
// any size kept as their literal); bytes that are not UTF-8 are not JSON.
func parseJSON(raw []byte) (any, bool) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

// rawSegments is the fallback for a body no dialect matched: one segment, the
// body read as text (JSON read in place, binary runs cut), and the sweep.
func rawSegments(raw []byte, request bool) walkResult {
	text, ok, unreadable := readForAIRS(raw, false)
	if body, parsed := parseJSON(raw); parsed && body != nil && swept(body, request) {
		unreadable = true
	}
	r := walkResult{dialect: "raw", unreadable: unreadable}
	if ok && !blank(text) {
		r.segments = []segment{{pieces: []piece{{text: text, sentLen: min(utf8.RuneCountInString(text), utf8.RuneCount(raw))}}}}
	}
	return r
}

// invokeRequest walks an InvokeModel or InvokeModelWithResponseStream body.
func invokeRequest(raw []byte) walkResult {
	if body, ok := parseJSON(raw); ok {
		if m, isMap := body.(map[string]any); isMap {
			return invokeRequestTree(m, func() walkResult { return rawSegments(raw, true) })
		}
	}
	return rawSegments(raw, true)
}

// asyncRequest walks StartAsyncInvoke's modelInput.
func asyncRequest(modelInput any) walkResult {
	fallback := func() walkResult {
		text, ok, unreadable := readForAIRS(modelInput, true)
		r := walkResult{dialect: "raw", unreadable: unreadable}
		if ok && !blank(text) {
			r.segments = []segment{textSegment(text)}
		}
		return r
	}
	if m, ok := modelInput.(map[string]any); ok {
		return invokeRequestTree(m, fallback)
	}
	return fallback()
}

func allHold(items []any, names ...string) bool {
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return false
		}
		found := false
		for _, n := range names {
			found = found || has(m, n)
		}
		if !found {
			return false
		}
	}
	return true
}

func pieces(dialect string, w *walk, unreadable bool, tree any) replyResult {
	return replyResult{dialect: dialect, pieces: w.pieces, unreadable: w.unreadable || unreadable, tree: tree,
		copies: copiesOf(dialect, tree)}
}

// copiesOf names the members of a reply that hold another copy of its text:
// token lists with each token's probability (a choice's logprobs, a
// generation's token likelihoods, a completion's tokens), an audio transcript
// (a message's audio), the spans a text reply cites and the conversation it
// repeats (citations, chat_history), a guardrail's trace of what it matched
// and of the model's output, and the model's own members a Converse caller
// asked for. Masking cannot rewrite them, so a reply that holds one is
// withheld rather than masked, whether or not the copy holds the sensitive
// text. A member that is null or empty holds nothing.
func copiesOf(dialect string, tree any) []string {
	body, ok := tree.(map[string]any)
	if !ok {
		return nil
	}
	var found []string
	check := func(containers []any, member, name string) {
		for _, f := range found {
			if f == name {
				return
			}
		}
		for _, c := range containers {
			if m, ok := c.(map[string]any); ok && present(m[member]) {
				found = append(found, name)
				return
			}
		}
	}
	// items gives the objects of a list member (each one's member, when one is named).
	items := func(key, member string) []any {
		var out []any
		list, _ := body[key].([]any)
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				if member == "" {
					out = append(out, m)
				} else {
					out = append(out, m[member])
				}
			}
		}
		return out
	}
	if dialect == "converse" {
		check([]any{body}, "additionalModelResponseFields", "additionalModelResponseFields")
		check([]any{body["trace"]}, "guardrail", "trace.guardrail")
		return found
	}
	check([]any{body["amazon-bedrock-trace"]}, "guardrail", "amazon-bedrock-trace.guardrail")
	switch dialect {
	case "choices":
		check(items("choices", ""), "logprobs", "choices[].logprobs")
		check(items("choices", "message"), "audio", "choices[].message.audio")
	case "generations":
		check(items("generations", ""), "token_likelihoods", "generations[].token_likelihoods")
	case "completions":
		check(items("completions", "data"), "tokens", "completions[].data.tokens")
	case "text":
		check([]any{body}, "citations", "citations")
		check([]any{body}, "chat_history", "chat_history")
	}
	return found
}

// stringsHeld reads every string a value holds as reply text: an object's
// members in name order, a list's items in order. Member names, numbers, true,
// false and null hold no text; a value nested more than maxDepth levels deep,
// or one the SDK could not decode, is unreadable. The walk keeps its own stack,
// so no nesting can exhaust the goroutine's.
func stringsHeld(w *walk, value any) {
	type level struct {
		items []any
		next  int
	}
	stack := []*level{{items: []any{value}}}
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		if top.next == len(top.items) {
			stack = stack[:len(stack)-1]
			continue
		}
		if len(stack)-1 > maxDepth {
			w.bad()
			return
		}
		node := top.items[top.next]
		top.next++
		switch v := node.(type) {
		case string:
			w.read(v, false, false, nil)
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			items := make([]any, len(keys))
			for i, k := range keys {
				items[i] = v[k]
			}
			stack = append(stack, &level{items: items})
		case []any:
			stack = append(stack, &level{items: v})
		case unreadableValue:
			w.bad()
		}
	}
}

// audioOf reads a message's audio (Chat Completions style): its transcript is
// reply text; its data, the audio itself, cannot be read as text, like other
// binary content.
func audioOf(w *walk, audio any) {
	switch a := audio.(type) {
	case nil:
	case map[string]any:
		if a["transcript"] != nil {
			w.str(a["transcript"], false, nil)
		}
		if present(a["data"]) {
			w.bad()
		}
	default:
		w.bad()
	}
}

// invokeReply walks an InvokeModel reply body: the first dialect that matches
// decides (the provider fixes a reply's shape).
func invokeReply(raw []byte) replyResult {
	body, ok := parseJSON(raw)
	m, isMap := body.(map[string]any)
	if !ok || !isMap {
		return rawReply(raw)
	}
	return invokeReplyTree(m, raw)
}

func rawReply(raw []byte) replyResult {
	r := rawSegments(raw, false)
	out := replyResult{dialect: "raw", unreadable: r.unreadable}
	for _, s := range r.segments {
		for _, p := range s.pieces {
			p.maskable = false
			out.pieces = append(out.pieces, p)
		}
	}
	return out
}

func invokeReplyTree(body map[string]any, raw []byte) replyResult {
	w := &walk{}
	sweep := swept(body, false)
	if images, ok := body["images"].([]any); ok && len(images) > 0 {
		return replyResult{dialect: "images", unreadable: true, tree: body}
	}
	for _, k := range []string{"embedding", "embeddings", "embeddingsByType"} {
		if has(body, k) {
			return replyResult{skip: "embedding"}
		}
	}
	if choices, ok := body["choices"].([]any); ok {
		for ci, item := range choices {
			ch, ok := item.(map[string]any)
			if !ok {
				w.bad()
				continue
			}
			switch msg := ch["message"].(type) {
			case nil:
			case map[string]any:
				switch c := msg["content"].(type) {
				case nil: // null is the same as absent
				case string:
					w.str(c, true, []any{"choices", ci, "message", "content"})
				case []any:
					for _, part := range c {
						anyBlock(w, part, false, nil)
					}
				default:
					w.bad()
				}
				for _, k := range []string{"reasoning_content", "reasoning", "refusal"} {
					if msg[k] != nil {
						w.read(msg[k], false, false, nil)
					}
				}
				audioOf(w, msg["audio"])
				calls := append([]any{}, listOf(w, msg["tool_calls"])...)
				if fc, present := msg["function_call"]; present && fc != nil {
					calls = append(calls, map[string]any{"function": fc})
				}
				for _, tc := range calls {
					fn, ok := mapOf(tc)["function"].(map[string]any)
					if !ok {
						w.bad()
						continue
					}
					if given(fn, "name") {
						w.str(fn["name"], false, nil)
					}
					if given(fn, "arguments") {
						w.read(fn["arguments"], false, false, nil)
					}
				}
				if notes, present := msg["annotations"]; present && notes != nil {
					list, ok := notes.([]any)
					if !ok {
						w.bad()
					}
					for _, note := range list {
						nm, ok := note.(map[string]any)
						if !ok {
							w.bad()
							continue
						}
						if uc, present := nm["url_citation"]; present && uc != nil {
							ucm, ok := uc.(map[string]any)
							if !ok {
								w.bad()
								continue
							}
							for _, k := range []string{"title", "url"} {
								if given(ucm, k) {
									w.str(ucm[k], false, nil)
								}
							}
						}
					}
				}
			default:
				w.bad()
			}
			if given(ch, "text") {
				w.str(ch["text"], true, []any{"choices", ci, "text"})
			}
		}
		return pieces("choices", w, sweep, body)
	}
	if content, ok := body["content"].([]any); ok {
		for i, b := range content {
			anyBlock(w, b, true, []any{"content", i})
		}
		return pieces("content", w, sweep, body)
	}
	if out, ok := body["output"].(map[string]any); ok {
		if msg, ok := out["message"].(map[string]any); ok {
			if content, ok := msg["content"].([]any); ok {
				for i, b := range content {
					anyBlock(w, b, true, []any{"output", "message", "content", i})
				}
				return pieces("output", w, sweep, body)
			}
		}
	}
	each := func(key, member string) {
		for i, item := range body[key].([]any) {
			if m, ok := item.(map[string]any); ok {
				w.str(m[member], true, []any{key, i, member})
			} else {
				w.bad()
			}
		}
	}
	if results, ok := body["results"].([]any); ok && allHold(results, "relevance_score", "relevanceScore") {
		return replyResult{skip: "rerank"}
	}
	if results, ok := body["results"].([]any); ok && allHold(results, "outputText") {
		each("results", "outputText")
		return pieces("results", w, sweep, body)
	}
	if isString(body["generation"]) {
		w.str(body["generation"], true, []any{"generation"})
		return pieces("generation", w, sweep, body)
	}
	if isList(body["outputs"]) {
		each("outputs", "text")
		return pieces("outputs", w, sweep, body)
	}
	if isList(body["generations"]) {
		each("generations", "text")
		return pieces("generations", w, sweep, body)
	}
	if isString(body["text"]) || isList(body["tool_calls"]) {
		if isString(body["text"]) {
			w.str(body["text"], true, []any{"text"})
		}
		{
			for _, tc := range listOf(w, body["tool_calls"]) {
				m, ok := tc.(map[string]any)
				if !ok {
					w.bad()
					continue
				}
				if given(m, "name") {
					w.str(m["name"], false, nil)
				}
				if has(m, "parameters") {
					w.json(m["parameters"])
				}
			}
		}
		if body["search_queries"] != nil { // the queries the model wrote
			stringsHeld(w, body["search_queries"])
		}
		return pieces("text", w, sweep, body)
	}
	if completions, ok := body["completions"].([]any); ok {
		for i, item := range completions {
			data, ok := mapOf(item)["data"].(map[string]any)
			if !ok {
				w.bad()
				continue
			}
			w.str(data["text"], true, []any{"completions", i, "data", "text"})
		}
		return pieces("completions", w, sweep, body)
	}
	if isString(body["completion"]) {
		w.str(body["completion"], true, []any{"completion"})
		return pieces("completion", w, sweep, body)
	}
	if raw == nil {
		raw, _ = marshalJSON(body)
	}
	r := rawReply(raw)
	r.tree = body
	return r
}

// converseReply walks a Converse reply: output.message.content blocks, then the
// strings of additionalModelResponseFields (the model's own members the caller
// asked for); the string of a top-level text block is maskable.
func converseReply(body map[string]any) replyResult {
	w := &walk{}
	out, _ := body["output"].(map[string]any)
	if msg, ok := out["message"].(map[string]any); ok {
		if content, ok := msg["content"].([]any); ok {
			for i, b := range content {
				anyBlock(w, b, true, []any{"output", "message", "content", i})
			}
		}
	}
	if fields := body["additionalModelResponseFields"]; fields != nil {
		stringsHeld(w, fields)
	}
	return replyResult{dialect: "converse", pieces: w.pieces, unreadable: w.unreadable, tree: body,
		copies: copiesOf("converse", body)}
}

// safeWalk and safeReply never let an extraction failure out of the caller's
// call: it makes the leg unreadable, and the posture decides.
func safeWalk(f func() walkResult) (r walkResult) {
	defer func() {
		if p := recover(); p != nil {
			warning, _ := marshalJSON(map[string]any{"warning": "content extraction panicked", "error": fmt.Sprintf("%v", p)})
			log.Printf("prisma_airs %s", warning)
			r = walkResult{unreadable: true}
		}
	}()
	return f()
}

func safeReply(f func() replyResult) (r replyResult) {
	defer func() {
		if p := recover(); p != nil {
			warning, _ := marshalJSON(map[string]any{"warning": "content extraction panicked", "error": fmt.Sprintf("%v", p)})
			log.Printf("prisma_airs %s", warning)
			r = replyResult{unreadable: true}
		}
	}()
	return f()
}

// --------------------------------------------------------------------------
// decoded text: the reading helper shared by the Prisma AIRS integrations for
// AWS, ported to Go with the same behaviour. Prisma AIRS reads a text exactly
// as it is written and decodes no JSON escape: a word written right after an
// escaped line break runs into the letter n, and characters written as
// backslash-u escapes are not read as those characters. These functions give
// AIRS the text as a model reads it: JSON is read in place, the places around
// escapes and terminal control sequences are read once more, and binary
// content (a long base64 run, NUL bytes) is cut out and shown as [binary].
// Text is handled as code points, with surrogate halves kept until a reading
// is complete.
// --------------------------------------------------------------------------

const (
	readAround   = 256        // characters on each side of an escape that are read once more
	readPasses   = 4          // an escape can itself be written in escapes
	maxDepth     = 512        // deeper JSON is not read as JSON
	binaryRun    = 1024       // a run of base64 characters this long is binary
	binaryMark   = "[binary]" // what a binary run, or a run of NUL bytes, becomes in the text sent
	chunkChars   = 20000
	chunkOverlap = 256
	maxURLs      = 100
	escChar      = 0x1b // ESC, which starts a terminal's control sequence
	csiChar      = 0x9b // the 8-bit control sequence introducer
)

var errUnreadable = errors.New("a value that cannot be read as text")

// readFlags records what was cut while reading a value.
type readFlags struct {
	cut bool
}

// isWhite is white space exactly as the shared helper spells it out.
func isWhite(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0d, r >= 0x1c && r <= 0x20:
		return true
	case r == 0x85, r == 0xa0, r == 0x1680, r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f,
		r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

// runsInto: a character that would run into an escape's letter.
func runsInto(r rune) bool { return !isWhite(r) && r != '"' && r != '\\' }

func isHex(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func hex4(rs []rune) (rune, bool) {
	if len(rs) < 4 {
		return 0, false
	}
	var v rune
	for _, r := range rs[:4] {
		if !isHex(r) {
			return 0, false
		}
		switch {
		case r <= '9':
			v = v*16 + r - '0'
		case r >= 'a':
			v = v*16 + r - 'a' + 10
		default:
			v = v*16 + r - 'A' + 10
		}
	}
	return v, true
}

func breakOf(r rune) rune {
	switch r {
	case 'b':
		return '\b'
	case 'f':
		return '\f'
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	}
	return '\t'
}

func isSurrogate(r rune) bool { return r >= 0xd800 && r <= 0xdfff }

// whole: a surrogate pair becomes its character, a lone surrogate U+FFFD.
func whole(rs []rune) []rune {
	found := false
	for _, r := range rs {
		if isSurrogate(r) {
			found = true
			break
		}
	}
	if !found {
		return rs
	}
	out := make([]rune, 0, len(rs))
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if r >= 0xd800 && r <= 0xdbff && i+1 < len(rs) && rs[i+1] >= 0xdc00 && rs[i+1] <= 0xdfff {
			out = append(out, 0x10000+(r-0xd800)<<10+(rs[i+1]-0xdc00))
			i++
			continue
		}
		if isSurrogate(r) {
			r = utf8.RuneError
		}
		out = append(out, r)
	}
	return out
}

func hasBackslash(rs []rune) bool {
	for _, r := range rs {
		if r == '\\' {
			return true
		}
	}
	return false
}

// worthReading: a text is worth reading when it holds a backslash, ESC or CSI.
func worthReading(rs []rune) bool {
	for _, r := range rs {
		if r == '\\' || r == escChar || r == csiChar {
			return true
		}
	}
	return false
}

func isLetter(r rune) bool { return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') }

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

// sequenceEnd gives the end of the terminal control sequence that starts at
// i, or -1 when none starts there: ESC "[" or CSI, then parameters,
// intermediates and a final character; or ESC, intermediates and a final
// character.
func sequenceEnd(rs []rune, i int) int {
	if rs[i] == csiChar || (rs[i] == escChar && i+1 < len(rs) && rs[i+1] == '[') {
		k := i + 1
		if rs[i] == escChar {
			k++
		}
		for k < len(rs) && rs[k] >= 0x30 && rs[k] <= 0x3f {
			k++
		}
		for k < len(rs) && rs[k] >= 0x20 && rs[k] <= 0x2f {
			k++
		}
		if k < len(rs) && rs[k] >= 0x40 && rs[k] <= 0x7e {
			return k + 1
		}
	}
	if rs[i] == escChar {
		k := i + 1
		for k < len(rs) && rs[k] >= 0x21 && rs[k] <= 0x2f {
			k++
		}
		if k < len(rs) && rs[k] >= 0x30 && rs[k] <= 0x7e {
			return k + 1
		}
	}
	return -1
}

func hasSequence(rs []rune) bool {
	for i, r := range rs {
		if (r == escChar || r == csiChar) && sequenceEnd(rs, i) > 0 {
			return true
		}
	}
	return false
}

// withoutSequences: each terminal control sequence becomes a marker (CSI, so a
// CSI that starts no sequence is a marker too); a run of markers between an
// ASCII letter or underscore and a digit, in either order, becomes one space,
// and every other marker is dropped, so that a word and a number written on
// either side of a colour code stay apart.
func withoutSequences(rs []rune) []rune {
	marked := make([]rune, 0, len(rs))
	for i := 0; i < len(rs); {
		if rs[i] == escChar || rs[i] == csiChar {
			if end := sequenceEnd(rs, i); end > 0 {
				marked = append(marked, csiChar)
				i = end
				continue
			}
		}
		marked = append(marked, rs[i])
		i++
	}
	word := func(r rune) bool { return isLetter(r) || r == '_' }
	out := make([]rune, 0, len(marked))
	for i := 0; i < len(marked); {
		if marked[i] != csiChar {
			out = append(out, marked[i])
			i++
			continue
		}
		j := i
		for j < len(marked) && marked[j] == csiChar {
			j++
		}
		if i > 0 && j < len(marked) {
			before, after := marked[i-1], marked[j]
			if (word(before) && isDigit(after)) || (isDigit(before) && word(after)) {
				out = append(out, ' ')
			}
		}
		i = j
	}
	return out
}

// legible reads a JSON text's escapes in place. It stays JSON: a quote, a
// backslash and a control character stay escapes, and a space follows an
// escaped control character that the next character would run into.
func legible(rs []rune) []rune {
	out := make([]rune, 0, len(rs))
	for i := 0; i < len(rs); {
		if rs[i] != '\\' || i+1 >= len(rs) {
			out = append(out, rs[i])
			i++
			continue
		}
		if rs[i+1] == 'u' {
			if c, ok := hex4(rs[i+2:]); ok {
				switch {
				case c < 0x20:
					out = append(out, rs[i:i+6]...)
				case c == '"' || c == '\\':
					out = append(out, '\\', c)
				default:
					out = append(out, c)
				}
				i += 6
				continue
			}
		}
		if rs[i+1] == '/' {
			out = append(out, '/')
		} else {
			out = append(out, rs[i], rs[i+1])
		}
		i += 2
	}
	return spaced(whole(out))
}

// spaced puts a space after each escape of a control character (preceded by
// an even number of backslashes) when the next character would run into it.
func spaced(rs []rune) []rune {
	out := make([]rune, 0, len(rs)+8)
	for i := 0; i < len(rs); {
		if rs[i] != '\\' {
			out = append(out, rs[i])
			i++
			continue
		}
		// A run of backslashes, whole: an escape is preceded by an even
		// number of them, so only an odd run ends in an escape.
		j := i
		for j < len(rs) && rs[j] == '\\' {
			j++
		}
		runLen := j - i
		out = append(out, rs[i:j]...)
		i = j
		if runLen%2 == 1 && j < len(rs) {
			if end := spaceAfter(rs, j); end > 0 {
				out = append(out, rs[j:end]...)
				out = append(out, ' ')
				i = end
			}
		}
	}
	return out
}

// spaceAfter gives the end of the escape whose letter is at j when a space
// must follow it, or -1: an escaped control character that the next character
// would run into. An escaped terminal colour code (ESC "[" parameters and a
// final letter) gets the space after its final letter; a code that is only
// ESC "[" and a letter gets it before a digit only, since "[" and a letter can
// also start a word. Another escaped control character directly followed by
// "[" gets none.
func spaceAfter(rs []rune, j int) int {
	if r := rs[j]; r == 'b' || r == 'f' || r == 'n' || r == 'r' || r == 't' {
		if j+1 < len(rs) && runsInto(rs[j+1]) {
			return j + 1
		}
		return -1
	}
	// \u0000 to \u001f, then the character after it.
	if rs[j] != 'u' || j+5 >= len(rs) || rs[j+1] != '0' || rs[j+2] != '0' || (rs[j+3] != '0' && rs[j+3] != '1') ||
		!isHex(rs[j+4]) {
		return -1
	}
	k := j + 5
	if rs[k] != '[' {
		if runsInto(rs[k]) {
			return k
		}
		return -1
	}
	if rs[j+3] != '1' || (rs[j+4] != 'b' && rs[j+4] != 'B') {
		return -1
	}
	k++
	params := k
	for k < len(rs) && rs[k] >= '0' && rs[k] <= '?' {
		k++
	}
	if k+1 >= len(rs) || !isLetter(rs[k]) {
		return -1
	}
	if (k > params && runsInto(rs[k+1])) || (k == params && isDigit(rs[k+1])) {
		return k + 1
	}
	return -1
}

// readableEscape reads the escape whose run of backslashes starts at i: its
// end, the number of backslashes, and the character it stands for.
func readableEscape(rs []rune, i int) (end, n int, c rune, ok bool) {
	j := i
	for j < len(rs) && rs[j] == '\\' {
		j++
	}
	n = j - i
	if j >= len(rs) {
		return j, n, 0, false
	}
	switch r := rs[j]; r {
	case 'u':
		if v, isHexRun := hex4(rs[j+1:]); isHexRun {
			return j + 5, n, v, true
		}
	case 'b', 'f', 'n', 'r', 't':
		if j+1 < len(rs) {
			if runsInto(rs[j+1]) {
				return j + 1, n, breakOf(r), true
			}
			if rs[j+1] == '\\' {
				k := j + 1
				for k < len(rs) && rs[k] == '\\' {
					k++
				}
				if k < len(rs) && rs[k] == 'u' {
					return j + 1, n, breakOf(r), true
				}
			}
		}
	case '/':
		return j + 1, n, '/', true
	}
	return j, n, 0, false
}

// eachEscape calls fn for each readable escape, left to right.
func eachEscape(rs []rune, fn func(start, end, n int, c rune)) {
	for i := 0; i < len(rs); {
		if rs[i] != '\\' {
			i++
			continue
		}
		end, n, c, ok := readableEscape(rs, i)
		if ok {
			fn(i, end, n, c)
		}
		i = end
	}
}

// readPass replaces every readable escape: 1, 2, 4, 8... backslashes are one
// escape at some depth of JSON in JSON; of any other number one backslash is
// the text's own.
func readPass(rs []rune) ([]rune, bool) {
	var out []rune
	last, found := 0, false
	eachEscape(rs, func(start, end, n int, c rune) {
		if !found {
			out = make([]rune, 0, len(rs))
		}
		found = true
		out = append(out, rs[last:start]...)
		if n&(n-1) == 0 {
			out = append(out, c)
		} else {
			out = append(out, '\\', c)
		}
		last = end
	})
	if !found {
		return rs, false
	}
	return append(out, rs[last:]...), true
}

// readings gives the places around the escapes and terminal control sequences
// of a text (256 characters on each side; places that meet are one), read pass
// after pass, every pass kept, then once more without the sequences when any
// remain; nil when there is nothing to read.
func readings(rs []rune) []rune {
	type place struct{ a, b int }
	var places []place
	around := func(start, end int) {
		a, b := max(0, start-readAround), end+readAround
		if len(places) > 0 && a <= places[len(places)-1].b {
			places[len(places)-1].b = b
		} else {
			places = append(places, place{a, b})
		}
	}
	for i := 0; i < len(rs); {
		switch rs[i] {
		case '\\':
			if i > 0 && rs[i-1] == '\\' {
				// The backslash before ends a sequence: no escape starts in
				// this run.
				for i < len(rs) && rs[i] == '\\' {
					i++
				}
				continue
			}
			end, _, _, ok := readableEscape(rs, i)
			if ok {
				around(i, end)
			}
			i = end
		case escChar, csiChar:
			if end := sequenceEnd(rs, i); end > 0 {
				around(i, end)
				i = end
			} else {
				i++
			}
		default:
			i++
		}
	}
	if len(places) == 0 {
		return nil
	}
	var near []rune
	for i, p := range places {
		if i > 0 {
			near = append(near, '\n')
		}
		near = append(near, rs[p.a:min(p.b, len(rs))]...)
	}
	var out []rune
	kept := 0
	keep := func(reading []rune) {
		if kept > 0 {
			out = append(out, '\n')
		}
		out = append(out, reading...)
		kept++
	}
	for pass := 0; pass < readPasses; pass++ {
		next, found := readPass(near)
		if !found {
			break
		}
		keep(next)
		near = next
	}
	if hasSequence(near) {
		keep(withoutSequences(near))
	}
	if len(out) == 0 {
		return nil
	}
	return whole(out)
}

// jsonStrings gives the strings of a JSON text whose value is an object, an
// array or a string (names and values, decoded, in document order,
// duplicates included), or false for any other text.
func jsonStrings(rs []rune) ([][]rune, bool) {
	k := 0
	for k < len(rs) && (rs[k] == ' ' || rs[k] == '\t' || rs[k] == '\n' || rs[k] == '\r') {
		k++
	}
	if k >= len(rs) || (rs[k] != '{' && rs[k] != '[' && rs[k] != '"') {
		return nil, false
	}
	if !json.Valid([]byte(string(rs))) {
		return nil, false
	}
	var out [][]rune
	depth := 0
	for i := 0; i < len(rs); i++ {
		switch rs[i] {
		case '"':
			j := i + 1
			for j < len(rs) && rs[j] != '"' {
				if rs[j] == '\\' {
					j++
				}
				j++
			}
			out = append(out, unquote(rs[i+1:min(j, len(rs))]))
			i = j
		case '[', '{':
			depth++
			if depth > maxDepth {
				return nil, false
			}
		case ']', '}':
			depth--
		}
	}
	return out, true
}

// unquote decodes the body of a JSON string literal, keeping a lone surrogate
// written as an escape as the code point it names.
func unquote(rs []rune) []rune {
	out := make([]rune, 0, len(rs))
	for i := 0; i < len(rs); i++ {
		if rs[i] != '\\' || i+1 >= len(rs) {
			out = append(out, rs[i])
			continue
		}
		i++
		switch rs[i] {
		case 'u':
			v, ok := hex4(rs[i+1:])
			if !ok {
				out = append(out, '\\', 'u')
				continue
			}
			i += 4
			if v >= 0xd800 && v <= 0xdbff && i+2 < len(rs) && rs[i+1] == '\\' && rs[i+2] == 'u' {
				if low, ok := hex4(rs[i+3:]); ok && low >= 0xdc00 && low <= 0xdfff {
					v = 0x10000 + (v-0xd800)<<10 + (low - 0xdc00)
					i += 6
				}
			}
			out = append(out, v)
		case 'b', 'f', 'n', 'r', 't':
			out = append(out, breakOf(rs[i]))
		default:
			out = append(out, rs[i]) // " \ /
		}
	}
	return out
}

func joinRunes(parts [][]rune) []rune {
	var out []rune
	for i, p := range parts {
		if i > 0 {
			out = append(out, '\n')
		}
		out = append(out, p...)
	}
	return out
}

// decodeRunes: JSON text is read in place and stays JSON, followed by the
// readings of its strings that still hold escapes or terminal control
// sequences; any other text goes as written, followed by the places around its
// escapes and sequences, read. Only a text with a backslash is read as JSON.
func decodeRunes(rs []rune) []rune {
	if !worthReading(rs) {
		return whole(rs)
	}
	var head, more []rune
	var strs [][]rune
	isJSON := false
	if hasBackslash(rs) {
		strs, isJSON = jsonStrings(rs)
	}
	if isJSON {
		var worth [][]rune
		for _, s := range strs {
			if worthReading(s) {
				worth = append(worth, s)
			}
		}
		head, more = legible(rs), readings(joinRunes(worth))
	} else {
		head, more = whole(rs), readings(rs)
	}
	if len(more) == 0 {
		return head
	}
	out := make([]rune, 0, len(head)+1+len(more))
	out = append(out, head...)
	out = append(out, '\n')
	return append(out, more...)
}

// decodeJSONText is the reading of a text that may hold JSON.
func decodeJSONText(text string) string { return string(decodeRunes([]rune(text))) }

func isBase64Char(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' ||
		r == '=' || r == '_' || r == '-'
}

func isAlnum(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

// unit: a base64 character, or a backslash right before a slash, so that \/
// written inside base64 does not break the run.
func unit(rs []rune, i int) bool {
	return isBase64Char(rs[i]) || (rs[i] == '\\' && i+1 < len(rs) && rs[i+1] == '/')
}

func equalFoldASCII(rs []rune, s string) bool {
	if len(rs) != len(s) {
		return false
	}
	for i, r := range rs {
		c := rune(s[i])
		if r != c && !(r >= 'A' && r <= 'Z' && r+32 == c) {
			return false
		}
	}
	return true
}

// isDataURI: after leading white space the reading starts with data:, then at
// most 200 characters that are not a comma, then ;base64, (ASCII case ignored).
func isDataURI(rs []rune) bool {
	k := 0
	for k < len(rs) && isWhite(rs[k]) {
		k++
	}
	if len(rs)-k < 5 || !equalFoldASCII(rs[k:k+5], "data:") {
		return false
	}
	p := k + 5
	c := p
	for c < len(rs) && rs[c] != ',' {
		c++
	}
	if c >= len(rs) || c-7 < p || c-7-p > 200 {
		return false
	}
	return equalFoldASCII(rs[c-7:c], ";base64")
}

// cutBinary replaces each binary run (1,024 or more base64 characters, at
// least one a letter or digit) with [binary]; a data URI marks the text
// unreadable. Nothing else is cut.
func cutBinary(rs []rune, f *readFlags) []rune {
	if isDataURI(rs) {
		f.cut = true
	}
	var out []rune
	last := 0
	for i := 0; i < len(rs); {
		if !unit(rs, i) {
			i++
			continue
		}
		j, alnum := i, false
		for j < len(rs) && unit(rs, j) {
			alnum = alnum || isAlnum(rs[j])
			j++
		}
		if j-i >= binaryRun && alnum {
			if out == nil {
				out = make([]rune, 0, len(rs))
			}
			out = append(out, rs[last:i]...)
			out = append(out, []rune(binaryMark)...)
			last = j
			f.cut = true
		}
		i = j
	}
	if out == nil {
		return rs
	}
	return append(out, rs[last:]...)
}

// bytesText: bytes are text when they are valid UTF-8; each run of NUL bytes
// is binary and becomes [binary].
func bytesText(b []byte, f *readFlags) (string, bool) {
	if !utf8.Valid(b) {
		return "", false
	}
	s := string(b)
	if strings.IndexByte(s, 0) < 0 {
		return s, true
	}
	f.cut = true
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] != 0 {
			out.WriteByte(s[i])
			i++
			continue
		}
		for i < len(s) && s[i] == 0 {
			i++
		}
		out.WriteString(binaryMark)
	}
	return out.String(), true
}

func readString(s string, f *readFlags) string {
	return string(cutBinary(decodeRunes([]rune(s)), f))
}

// textOf: the text AIRS reads for any value.
func textOf(v any, f *readFlags) (string, bool, error) {
	switch x := v.(type) {
	case nil:
		return "", true, nil
	case unreadableValue:
		return "", false, errUnreadable
	case []byte:
		s, ok := bytesText(x, f)
		if !ok {
			return "", false, nil
		}
		return readString(s, f), true, nil
	case string:
		return readString(x, f), true, nil
	}
	if jsonish(v) {
		text, err := jsonTextOf(v, f)
		return text, err == nil, err
	}
	return readString(fmt.Sprint(v), f), true, nil
}

func jsonish(v any) bool {
	switch v.(type) {
	case bool, json.Number, smithydocument.Number, float32, float64, int, int8, int16, int32, int64, uint, uint8,
		uint16, uint32, uint64, map[string]any, []any:
		return true
	}
	switch reflect.ValueOf(v).Kind() {
	case reflect.Map, reflect.Slice, reflect.Array:
		return true
	}
	return false
}

func jsonTextOf(v any, f *readFlags) (string, error) {
	var b strings.Builder
	if err := writeJSON(&b, v, 0, f); err != nil {
		return "", err
	}
	return string(legible([]rune(b.String()))), nil
}

// readForAIRS gives the text of a value (as jsonTextForAIRS writes it with
// asJSON), ok=false when nothing of it can be read as text, and unreadable
// when any part of it could not be read: a binary run, NUL bytes, a data URI,
// or the whole value. It never panics.
func readForAIRS(v any, asJSON bool) (text string, ok, unreadable bool) {
	defer func() {
		if recover() != nil {
			text, ok, unreadable = "", false, true
		}
	}()
	f := &readFlags{}
	var err error
	if asJSON {
		text, err = jsonTextOf(v, f)
		ok = err == nil
	} else {
		text, ok, err = textOf(v, f)
	}
	if err != nil {
		return "", false, true
	}
	return text, ok, !ok || f.cut
}

// textForAIRS is the text AIRS reads for any value, or false when nothing of
// it can be read as text.
func textForAIRS(v any) (string, bool) {
	text, ok, _ := readForAIRS(v, false)
	return text, ok
}

// jsonTextForAIRS is our own JSON text of a value, for tool event input and
// output: members sorted, no spaces, non-ASCII as is, each string replaced by
// its reading (binary runs as [binary]), then read in place.
func jsonTextForAIRS(v any) (string, error) {
	text, ok, _ := readForAIRS(v, true)
	if !ok {
		return "", errUnreadable
	}
	return text, nil
}

// writeJSON writes the canonical JSON of a value, each string replaced by its
// reading.
func writeJSON(b *strings.Builder, v any, depth int, f *readFlags) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case unreadableValue:
		return errUnreadable
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		writeLiteral(b, readString(x, f))
	case json.Number:
		b.WriteString(numberLiteral(string(x)))
	case smithydocument.Number:
		b.WriteString(numberLiteral(string(x)))
	case float64:
		b.WriteString(floatText(x))
	case float32:
		b.WriteString(floatText(float64(x)))
	case int:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int8, int16, int32, int64:
		b.WriteString(strconv.FormatInt(reflect.ValueOf(x).Int(), 10))
	case uint, uint8, uint16, uint32, uint64:
		b.WriteString(strconv.FormatUint(reflect.ValueOf(x).Uint(), 10))
	case []byte:
		s, ok := bytesText(x, f)
		if !ok { // bytes that are not UTF-8 inside a value: one binary run
			f.cut = true
			s = binaryMark
		}
		writeLiteral(b, readString(s, f))
	case map[string]any:
		if depth >= maxDepth {
			return errUnreadable
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return string([]rune(keys[i])) < string([]rune(keys[j])) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeLiteral(b, readString(k, f))
			b.WriteByte(':')
			if err := writeJSON(b, x[k], depth+1, f); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		if depth >= maxDepth {
			return errUnreadable
		}
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJSON(b, item, depth+1, f); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	default:
		return writeReflected(b, v, depth, f)
	}
	return nil
}

// writeReflected writes the maps, slices and pointers of other Go types.
func writeReflected(b *strings.Builder, v any, depth int, f *readFlags) error {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		if depth >= maxDepth {
			return errUnreadable
		}
		return writeJSON(b, rv.Elem().Interface(), depth+1, f)
	case reflect.Map:
		m := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			m[nameOf(iter.Key().Interface())] = iter.Value().Interface()
		}
		return writeJSON(b, m, depth, f)
	case reflect.Slice, reflect.Array:
		l := make([]any, rv.Len())
		for i := range l {
			l[i] = rv.Index(i).Interface()
		}
		return writeJSON(b, l, depth, f)
	case reflect.String:
		writeLiteral(b, readString(rv.String(), f))
		return nil
	case reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return errUnreadable
	}
	writeLiteral(b, readString(fmt.Sprint(v), f))
	return nil
}

// nameOf writes a member name the way JSON writes a key that is not a string.
func nameOf(k any) string {
	switch x := k.(type) {
	case string:
		return x
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		var b strings.Builder
		if writeJSON(&b, x, 0, &readFlags{}) == nil {
			return b.String()
		}
	}
	return fmt.Sprint(k)
}

// writeLiteral writes a JSON string literal escaping only the quote, the
// backslash and the control characters.
func writeLiteral(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// numberLiteral writes a JSON number as its literal: an integer as its
// digits, another finite number as written, a number too large for a float
// as null.
func numberLiteral(s string) string {
	if strings.ContainsAny(s, ".eE") {
		f, err := strconv.ParseFloat(s, 64)
		if err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
			return s
		}
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			var b strings.Builder
			writeLiteral(&b, s)
			return b.String()
		}
		return "null"
	}
	digits := strings.TrimPrefix(s, "-")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		var b strings.Builder
		writeLiteral(&b, s)
		return b.String()
	}
	if strings.Trim(digits, "0") == "" {
		return "0"
	}
	return s
}

// floatText writes a float the shortest way that reads back the same, with
// non-finite values as null.
func floatText(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "null"
	}
	if a := math.Abs(f); a == 0 || (a >= 1e-4 && a < 1e16) {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return s
	}
	return strconv.FormatFloat(f, 'e', -1, 64)
}

// urlStarts gives the positions of http:// and https:// (ASCII case ignored).
func urlStarts(rs []rune) []int {
	var out []int
	for i := 0; i+7 <= len(rs); i++ {
		if !equalFoldASCII(rs[i:i+4], "http") {
			continue
		}
		k := i + 4
		if k < len(rs) && (rs[k] == 's' || rs[k] == 'S') && k+4 <= len(rs) && rs[k+1] == ':' && rs[k+2] == '/' && rs[k+3] == '/' {
			out = append(out, i)
			i = k + 3
			continue
		}
		if k+3 <= len(rs) && rs[k] == ':' && rs[k+1] == '/' && rs[k+2] == '/' {
			out = append(out, i)
			i = k + 2
		}
	}
	return out
}

func countURLs(rs []rune) int { return len(urlStarts(rs)) }

// chunks cuts a text into windows of at most limit characters and maxURLs URL
// starts. A window cut by size overlaps the next by min(256, limit/2)
// characters; a window cut by URLs ends right before the URL that would be one
// too many. Blank windows are dropped.
func chunks(text string, limit, urls int) ([]string, error) {
	if limit < 1 || urls < 1 {
		return nil, errors.New("limit and max_urls must be positive integers")
	}
	rs := []rune(text)
	out := []string{}
	if len(rs) == 0 {
		return out, nil
	}
	starts := urlStarts(rs)
	overlap := min(chunkOverlap, limit/2)
	start, u := 0, 0
	for {
		end := min(start+limit, len(rs))
		for u < len(starts) && starts[u] < start {
			u++
		}
		byURL := u+urls < len(starts) && starts[u+urls] < end
		if byURL {
			end = starts[u+urls]
		}
		window := rs[start:end]
		for _, r := range window {
			if !isWhite(r) {
				out = append(out, string(window))
				break
			}
		}
		if end >= len(rs) {
			return out, nil
		}
		if byURL {
			start = end
		} else {
			start = end - overlap
		}
	}
}

// fieldLimits holds the longest value Prisma AIRS accepts for each metadata
// field, in UTF-8 bytes. AIRS refuses a request with a longer one (HTTP 400),
// and a refusal blocks.
var fieldLimits = map[string]int{"app_user": 100, "app_name": 100, "ai_model": 100, "session_id": 100,
	"transaction_id": 100, "agent_id": 256, "agent_version": 50, "agent_arn": 2048}

// fitField gives a metadata value as Prisma AIRS accepts it, at most limit
// UTF-8 bytes. A value within the limit is unchanged; a longer one becomes its
// first limit-17 bytes, cut at a character boundary, then "~" and the first 16
// hex digits of the SHA-256 of its bytes, so it stays readable and distinct.
// A byte that is not UTF-8 counts as the U+FFFD it is sent as. The limit must
// be at least 18.
func fitField(value string, limit int) string {
	if limit < 18 {
		panic("prismaairs: a metadata field limit must be at least 18 bytes")
	}
	if !utf8.ValidString(value) {
		value = string([]rune(value)) // each byte that is not UTF-8 becomes U+FFFD, as the JSON encoder sends it
	}
	if len(value) <= limit {
		return value
	}
	cut := limit - 17
	for !utf8.RuneStart(value[cut]) {
		cut--
	}
	sum := sha256.Sum256([]byte(value))
	return value[:cut] + "~" + hex.EncodeToString(sum[:8])
}

// --------------------------------------------------------------------------
// shared plumbing
// --------------------------------------------------------------------------

// marshalJSON writes JSON with <, > and & as themselves.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func newBlockedError(leg string, verdict map[string]any, c *call, tool string) *BlockedError {
	return &BlockedError{
		Leg:           leg,
		Category:      stringField(verdict, "category"),
		ScanID:        stringField(verdict, "scan_id"),
		TransactionID: c.transactionID,
		Operation:     c.operation,
		ToolName:      tool,
		Verdict:       verdict,
	}
}

// newTransactionID returns a version-4 UUID from crypto/rand.
func newTransactionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails on supported platforms
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func stringField(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	if v, ok := m[key]; ok && v != nil {
		return fmt.Sprintf("%v", v)
	}
	return ""
}

func truthy(v any) bool {
	switch value := v.(type) {
	case nil:
		return false
	case bool:
		return value
	case string:
		return value != ""
	case float64:
		return value != 0
	default:
		return true
	}
}

// nonEmpty: a value Python would call true (an empty list, map or string is
// false).
func nonEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	case string:
		return x != ""
	case bool:
		return x
	case float64:
		return x != 0
	}
	return true
}

type logRecord struct {
	leg, action, operation, transactionID string
	ms                                    float64
	verdict                               map[string]any
	err, note, tool, scan                 string
	refusal                               bool
	chunks, cacheHits                     int
}

// writeLog writes one line per scan leg: `prisma_airs {json}` with the
// operation name, transaction id, detection flags, and latency.
func writeLog(l logRecord) {
	record := map[string]any{
		"leg":            l.leg,
		"action":         l.action,
		"transaction_id": l.transactionID,
		"ms":             math.Round(l.ms*10) / 10,
	}
	if l.note != "" {
		record["note"] = l.note
	}
	if l.operation != "" {
		record["operation"] = l.operation
	}
	if l.scan != "" {
		record["scan"] = l.scan
	}
	if l.tool != "" {
		record["tool"] = l.tool
	}
	if l.refusal {
		record["refusal"] = true
	}
	if l.chunks > 1 {
		record["chunks"] = l.chunks
	}
	if l.cacheHits > 0 {
		record["cache_hits"] = l.cacheHits
	}
	if v := l.verdict; v != nil {
		if _, ok := v["scan_id"]; ok || v["category"] != nil {
			record["category"] = v["category"]
			record["scan_id"] = v["scan_id"]
			record["report_id"] = v["report_id"]
		}
		detected := map[string][]string{}
		for _, side := range []string{"prompt_detected", "response_detected"} {
			if hits := hitsOf(v[side]); len(hits) > 0 {
				detected[side] = hits
			}
		}
		if td, ok := v["tool_detected"].(map[string]any); ok {
			if hits := hitsOf(mapOf(td["summary"])["detections"]); len(hits) > 0 {
				detected["tool_detected"] = hits
			}
		}
		if len(detected) > 0 {
			record["detected"] = detected
		}
		if truthy(v["timeout"]) {
			record["timeout"] = true
		}
		if truthy(v["error"]) {
			record["error_flag"] = true
		}
	}
	if l.err != "" {
		record["error"] = l.err
	}
	line, err := marshalJSON(record)
	if err != nil {
		line = []byte(fmt.Sprintf(`{"leg":%q,"action":%q,"transaction_id":%q}`, l.leg, l.action, l.transactionID))
	}
	log.Printf("prisma_airs %s", line)
}

func hitsOf(flags any) []string {
	m, ok := flags.(map[string]any)
	if !ok {
		return nil
	}
	var hits []string
	for name, value := range m {
		if truthy(value) {
			hits = append(hits, name)
		}
	}
	sort.Strings(hits)
	return hits
}

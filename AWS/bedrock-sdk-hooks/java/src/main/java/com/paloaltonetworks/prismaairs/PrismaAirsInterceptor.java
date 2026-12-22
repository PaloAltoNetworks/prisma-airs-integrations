package com.paloaltonetworks.prismaairs;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.LongSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.reactivestreams.Publisher;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.SdkField;
import software.amazon.awssdk.core.SdkNumber;
import software.amazon.awssdk.core.SdkPojo;
import software.amazon.awssdk.core.SdkRequest;
import software.amazon.awssdk.core.SdkResponse;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.core.interceptor.Context;
import software.amazon.awssdk.core.interceptor.ExecutionAttribute;
import software.amazon.awssdk.core.interceptor.ExecutionAttributes;
import software.amazon.awssdk.core.interceptor.ExecutionInterceptor;
import software.amazon.awssdk.core.util.SdkAutoConstructList;
import software.amazon.awssdk.core.util.SdkAutoConstructMap;
import software.amazon.awssdk.protocols.jsoncore.JsonNode;
import software.amazon.awssdk.services.bedrockruntime.model.ContentBlock;
import software.amazon.awssdk.services.bedrockruntime.model.ConversationRole;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseOutput;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseRequest;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseResponse;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseStreamRequest;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelRequest;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelResponse;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithBidirectionalStreamRequest;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamRequest;
import software.amazon.awssdk.services.bedrockruntime.model.Message;
import software.amazon.awssdk.services.bedrockruntime.model.StartAsyncInvokeRequest;
import software.amazon.awssdk.services.bedrockruntime.model.StopReason;

/**
 * Prisma AIRS scan hook for AWS SDK for Java v2 Bedrock Runtime clients.
 *
 * <p>An {@link ExecutionInterceptor} that scans the Bedrock model invocations made through a client it is
 * registered on, including calls a framework makes on the application's behalf: {@code Converse},
 * {@code ConverseStream}, {@code InvokeModel}, {@code InvokeModelWithResponseStream} and
 * {@code StartAsyncInvoke}. {@code InvokeModelWithBidirectionalStream} (two-way voice) is not scanned; each
 * such call logs one {@code skipped-operation} line. All other operations and services pass through untouched.
 *
 * <ul>
 *   <li>{@code beforeExecution}: the outbound prompt is scanned; a blocked prompt never leaves the process
 *       (the request is not marshalled, not signed, not sent, and never billed).</li>
 *   <li>{@code modifyResponse}: the model's reply is scanned before the application sees it, and every tool
 *       call the model writes is also scanned as a {@code tool_event}; a blocked reply is withheld (raised from
 *       {@code afterExecution}) or replaced with a well-formed {@code CONTENT_FILTERED} reply.</li>
 *   <li>{@code modifyAsyncHttpResponseContent}: on the async client, a streamed reply is read as its events
 *       arrive and scanned when the stream ends ({@link StreamMode#OBSERVE}, the default: the event that
 *       reports completion is held until the verdict, and a block ends the stream with
 *       {@link PrismaAirsBlockedException} in its place), or every event is held until the verdict
 *       ({@link StreamMode#HOLD}).</li>
 * </ul>
 *
 * <p>What reaches Prisma AIRS is the text as a model reads it: JSON escapes are read before a scan, binary
 * content (images, audio, long base64 runs) is never sent as text and follows the {@code onUnscannable}
 * posture, each piece of conversation history is scanned once per client (a verdict cache of clean allows),
 * and long text is sent in separate scans that stay inside the scan API's limits. The reading helper is
 * public as {@link AirsText}.
 *
 * <p>Environment variables (standard Prisma AIRS names):
 *
 * <pre>
 *   PRISMA_AIRS_API_KEY        required   API key from Strata Cloud Manager
 *   PRISMA_AIRS_PROFILE_NAME   required   security profile name (or set profileName/profileId)
 *   PRISMA_AIRS_URL            optional   regional endpoint, defaults to the US region
 * </pre>
 *
 * <p>Usage:
 *
 * <pre>{@code
 * BedrockRuntimeClient bedrock = BedrockRuntimeClient.builder()
 *     .overrideConfiguration(o -> o.addExecutionInterceptor(
 *         PrismaAirsInterceptor.builder().appName("support-chat").build()))
 *     .build();
 *
 * bedrock.converse(r -> r.modelId(modelId).messages(...)
 *     .overrideConfiguration(o -> o.putExecutionAttribute(PrismaAirsInterceptor.SESSION_ID, conversationId)));
 * }</pre>
 *
 * <p>Thread-safe: configuration is immutable, per-call state lives in the execution's
 * {@link ExecutionAttributes}, and the verdict cache is shared by the threads of one instance under a lock.
 * One instance can serve any number of clients, sync or async. On the async client the response leg runs on
 * the client's event loop; read the README's Limitations before pointing a high-concurrency async client at it.
 */
public final class PrismaAirsInterceptor implements ExecutionInterceptor {

    /** Default (US) Prisma AIRS API endpoint; override with PRISMA_AIRS_URL or {@link Builder#endpoint}. */
    public static final String DEFAULT_ENDPOINT = "https://service.api.aisecurity.paloaltonetworks.com";

    /**
     * The {@code server_name} sent with the {@code tool_event} of each tool call the model writes, unless
     * {@link Builder#toolServerName} sets another.
     */
    public static final String DEFAULT_TOOL_SERVER_NAME = "bedrock-tools";

    /**
     * Per-call {@code session_id}: put it on a request with
     * {@code overrideConfiguration(o -> o.putExecutionAttribute(PrismaAirsInterceptor.SESSION_ID, id))}.
     * It wins over {@link Builder#sessionId}, which is the per-client default.
     */
    public static final ExecutionAttribute<String> SESSION_ID = new ExecutionAttribute<>("PrismaAirsSessionId");

    /** Per-call {@code metadata.app_user}; wins over {@link Builder#appUser}, the per-client default. */
    public static final ExecutionAttribute<String> APP_USER = new ExecutionAttribute<>("PrismaAirsAppUser");

    private static final String SCAN_PATH = "/v1/scan/sync/request";

    // Repo convention: app_name identifies the integration, and users append their
    // own application name after it ("AWS-Bedrock-support-chat").
    private static final String APP_NAME_PREFIX = "AWS-Bedrock";

    private static final Logger LOGGER = Logger.getLogger("prisma_airs");

    /** An AIRS answer larger than this is not read; the scan follows {@code onError}. */
    static final int MAX_ANSWER_BYTES = 10 * 1024 * 1024;
    /** The newest user turn, sent beside each reply chunk as context, is cut to this many characters. */
    static final int CONTEXT_CHARS = 2000;
    /** ... and to this many URL starts, so a reply chunk keeps the rest of the scan API's URL budget. */
    static final int CONTEXT_URLS = 10;
    static final int REPLY_MAX_URLS = AirsText.MAX_URLS - CONTEXT_URLS;
    /** A leg longer than this many windows of the chunk size is too large to scan. */
    static final int MAX_LEG_WINDOWS = 21;
    /** ... and so is a leg whose read text needs more than this many scans. */
    static final int MAX_LEG_CHUNKS = 29;
    static final int MIN_CHUNK_CHARS = 1000;
    static final int MAX_CHUNK_CHARS = 90000;
    static final int CACHE_ENTRIES = 4096;
    static final long CACHE_TTL_MILLIS = 600_000L;
    /** Metadata strings ({@code server_name}, {@code tool_invoked}) are cut to this many characters. */
    static final int METADATA_CHARS = 128;

    /** Per-execution scan state, carried between hooks in the SDK's ExecutionAttributes. */
    private static final ExecutionAttribute<ScanState> SCAN_STATE =
        new ExecutionAttribute<>("PrismaAirsScanState");

    /** What a block does to the caller. */
    public enum OnBlock {
        /** Throw {@link PrismaAirsBlockedException} (default). Works on both legs. */
        RAISE,
        /**
         * Response leg: replace the model output with a well-formed {@code CONTENT_FILTERED} response instead
         * of throwing; a blocked stream ends with a notice and {@code content_filtered} (ConverseStream) or a
         * {@code {"prisma_airs_blocked": true}} chunk (InvokeModelWithResponseStream) instead of an error. Prompt
         * leg: {@code ExecutionInterceptor} has no seam that can short-circuit the HTTP call with a synthetic
         * response, so a blocked <em>prompt</em> still raises {@link PrismaAirsBlockedException} in this mode (see
         * README, "Two blocking styles").
         */
        RESPOND
    }

    /** Fail posture when a scan cannot produce a usable verdict, or content cannot be read as text. */
    public enum Posture {
        BLOCK,
        ALLOW
    }

    /** How a streamed reply (ConverseStream, InvokeModelWithResponseStream) meets its scan. */
    public enum StreamMode {
        /**
         * Default: events reach the application as they arrive; the reply is assembled and scanned when the
         * stream ends. The event that reports completion (messageStop, or the chunk that carries the stop reason)
         * and everything after it are held until the verdict, so a block ends the stream with
         * {@link PrismaAirsBlockedException} after the last content event and before completion.
         */
        OBSERVE,
        /** Events are held until the verdict, so nothing of a blocked reply is shown. */
        HOLD
    }

    private final String appName;
    private final String profileName;
    private final String profileId;
    private final String sessionId;
    private final String appUser;
    private final OnBlock onBlock;
    private final BiConsumer<String, JsonNode> onVerdict;
    private final Posture onError;
    private final Posture onUnscannable;
    private final boolean strictVerdict;
    private final boolean applyMaskedData;
    private final boolean scanPrompt;
    private final boolean scanResponse;
    private final boolean scanToolCalls;
    private final String toolServerName;
    private final StreamMode streamMode;
    private final int chunkChars;
    private final Duration timeout;
    private final String endpointOverride;
    private final java.util.function.UnaryOperator<String> environment;
    private final HttpClient httpClient;
    private final VerdictCache cache = new VerdictCache(CACHE_ENTRIES, CACHE_TTL_MILLIS, System::currentTimeMillis);

    /**
     * All-defaults constructor, required by the SDK's classpath auto-discovery: a class listed in
     * {@code software/amazon/awssdk/global/handlers/execution.interceptors} is instantiated via its default
     * constructor. Configuration then comes entirely from the environment variables.
     */
    public PrismaAirsInterceptor() {
        this(builder());
    }

    private PrismaAirsInterceptor(Builder b) {
        this.appName = b.appName;
        this.profileName = b.profileName;
        this.profileId = b.profileId;
        this.sessionId = b.sessionId;
        this.appUser = b.appUser;
        this.onBlock = b.onBlock;
        this.onVerdict = b.onVerdict;
        this.onError = b.onError;
        this.onUnscannable = b.onUnscannable;
        this.strictVerdict = b.strictVerdict;
        this.applyMaskedData = b.applyMaskedData;
        this.scanPrompt = b.scanPrompt;
        this.scanResponse = b.scanResponse;
        this.scanToolCalls = b.scanToolCalls;
        this.toolServerName = b.toolServerName;
        this.streamMode = b.streamMode;
        this.chunkChars = b.chunkChars;
        this.timeout = b.timeout;
        this.endpointOverride = b.endpoint;
        this.environment = b.environment;
        // A redirect would re-send x-pan-token to whatever host the 3xx names; refuse.
        this.httpClient = HttpClient.newBuilder()
                                    .followRedirects(HttpClient.Redirect.NEVER)
                                    .connectTimeout(this.timeout)
                                    .build();
    }

    public static Builder builder() {
        return new Builder();
    }

    // ----------------------------------------------------------------------
    // leg 1: before the request is marshalled, signed, or sent
    // ----------------------------------------------------------------------

    @Override
    public void beforeExecution(Context.BeforeExecution context, ExecutionAttributes executionAttributes) {
        SdkRequest request = context.request();
        String operation = operationOf(request);
        if (operation == null) {
            return; // not a Bedrock model invocation; stay out of the way
        }
        ScanState state = new ScanState(UUID.randomUUID().toString(), operation, modelIdOf(request),
                                        perCall(executionAttributes, SESSION_ID, sessionId),
                                        perCall(executionAttributes, APP_USER, appUser));
        if ("InvokeModelWithBidirectionalStream".equals(operation)) {
            // Two-way voice streams carry audio both ways; nothing of them can be scanned as text here.
            log(Level.INFO, "prompt", "skipped-operation", state, 0.0, null, null, null, null);
            return;
        }
        executionAttributes.putAttribute(SCAN_STATE, state);
        if (!scanPrompt) {
            return;
        }
        Walkers.PromptWalk walk;
        try {
            walk = Walkers.promptOf(request);
        } catch (RuntimeException | StackOverflowError e) {
            walk = Walkers.PromptWalk.unreadable("unreadable");
        }
        Block block = promptLeg(walk, state);
        if (block != null) {
            throw blockedException("prompt", block, state);
        }
    }

    // ----------------------------------------------------------------------
    // leg 2: after the response is unmarshalled, before the caller sees it
    //
    // Runs only for successful HTTP responses -- the SDK routes error responses
    // through its error handler without invoking afterUnmarshalling/modifyResponse,
    // so AWS errors (throttle, auth failure, validation) pass through untouched.
    // ----------------------------------------------------------------------

    @Override
    public SdkResponse modifyResponse(Context.ModifyResponse context, ExecutionAttributes executionAttributes) {
        SdkResponse response = context.response();
        ScanState state = executionAttributes.getAttribute(SCAN_STATE);
        if (state == null || (!scanResponse && !scanToolCalls)
            || !(response instanceof ConverseResponse || response instanceof InvokeModelResponse)) {
            return response; // streams, StartAsyncInvoke (output goes to S3) and anything else
        }
        Walkers.ReplyWalk walk;
        try {
            walk = Walkers.replyOf(response);
        } catch (RuntimeException | StackOverflowError e) {
            walk = Walkers.ReplyWalk.unreadable("unreadable");
        }
        if (walk.skip != null) {
            if (scanResponse) {
                log(Level.INFO, "response", "skipped-" + walk.skip, state, 0.0, null, null, null, null);
            }
            return response;
        }
        ReplyDecision decision = responseLeg(walk, state, false);
        if (decision.block != null) {
            return deliverResponseBlock(response, decision.block, state);
        }
        if (decision.maskedSources != null) {
            SdkResponse masked = null;
            try {
                masked = writeBack(response, walk, decision.maskedSources);
            } catch (RuntimeException e) {
                masked = null;
            }
            if (masked == null) {
                // Never deliver the unmasked original: withhold like a response-leg block.
                log(Level.WARNING, "response", "mask-unappliable", state, 0.0, null, null, null, null);
                return deliverResponseBlock(response, Block.of("mask_unappliable"), state);
            }
            log(Level.INFO, "response", "masked", state, decision.ms, decision.verdict, null, null, null);
            return masked;
        }
        return response;
    }

    /**
     * The async client's raw response body. For the two streaming operations the event stream is wrapped: its
     * events are read as they pass, the reply is assembled, and it is scanned when the stream ends. Every other
     * response passes through unchanged.
     */
    @Override
    public Optional<Publisher<ByteBuffer>> modifyAsyncHttpResponseContent(Context.ModifyHttpResponse context,
                                                                          ExecutionAttributes executionAttributes) {
        Optional<Publisher<ByteBuffer>> original = context.responsePublisher();
        ScanState state = executionAttributes.getAttribute(SCAN_STATE);
        if (state == null || (!scanResponse && !scanToolCalls) || !isStreamingOperation(state.operation)
            || !original.isPresent()
            || context.httpResponse() == null || !context.httpResponse().isSuccessful()) {
            return original;
        }
        state.streamWrapped = true;
        StreamCollector collector = new StreamCollector("ConverseStream".equals(state.operation));
        return Optional.of(new ScannedStream(original.get(), collector, state, streamMode == StreamMode.HOLD));
    }

    // ----------------------------------------------------------------------
    // leg 2 delivery for RAISE mode: afterExecution sits OUTSIDE the SDK's retry
    // loop and response handler, so an exception thrown here is never retried and
    // reaches the sync caller unwrapped. The async pipeline routes it through
    // ThrowableUtils.asSdkException, which is why PrismaAirsBlockedException extends
    // SdkClientException -- it is then returned unchanged (seam-notes.md, section (b)).
    // ----------------------------------------------------------------------

    @Override
    public void afterExecution(Context.AfterExecution context, ExecutionAttributes executionAttributes) {
        ScanState state = executionAttributes.getAttribute(SCAN_STATE);
        if (state == null) {
            return;
        }
        if ((scanResponse || scanToolCalls) && isStreamingOperation(state.operation) && !state.streamWrapped
            && state.loggedStreamSkip.compareAndSet(false, true)) {
            // The stream's body never passed through this interceptor (no seam was offered): say so.
            log(Level.WARNING, "response", "skipped-stream", state, 0.0, null, null, null, null);
        }
        if (state.pendingBlock != null) {
            PrismaAirsBlockedException blocked = state.pendingBlock;
            state.pendingBlock = null;
            throw blocked;
        }
    }

    // ----------------------------------------------------------------------
    // operation detection
    // ----------------------------------------------------------------------

    private static String operationOf(SdkRequest request) {
        if (request instanceof ConverseRequest) {
            return "Converse";
        }
        if (request instanceof ConverseStreamRequest) {
            return "ConverseStream";
        }
        if (request instanceof InvokeModelRequest) {
            return "InvokeModel";
        }
        if (request instanceof InvokeModelWithResponseStreamRequest) {
            return "InvokeModelWithResponseStream";
        }
        if (request instanceof StartAsyncInvokeRequest) {
            return "StartAsyncInvoke";
        }
        if (request instanceof InvokeModelWithBidirectionalStreamRequest) {
            return "InvokeModelWithBidirectionalStream";
        }
        return null;
    }

    private static boolean isStreamingOperation(String operation) {
        return "ConverseStream".equals(operation) || "InvokeModelWithResponseStream".equals(operation);
    }

    private static String modelIdOf(SdkRequest request) {
        if (request instanceof ConverseRequest) {
            return ((ConverseRequest) request).modelId();
        }
        if (request instanceof ConverseStreamRequest) {
            return ((ConverseStreamRequest) request).modelId();
        }
        if (request instanceof InvokeModelRequest) {
            return ((InvokeModelRequest) request).modelId();
        }
        if (request instanceof InvokeModelWithResponseStreamRequest) {
            return ((InvokeModelWithResponseStreamRequest) request).modelId();
        }
        if (request instanceof StartAsyncInvokeRequest) {
            return ((StartAsyncInvokeRequest) request).modelId();
        }
        if (request instanceof InvokeModelWithBidirectionalStreamRequest) {
            return ((InvokeModelWithBidirectionalStreamRequest) request).modelId();
        }
        return null;
    }

    private static String perCall(ExecutionAttributes attributes, ExecutionAttribute<String> attribute,
                                  String fallback) {
        String value = attributes.getAttribute(attribute);
        return isBlank(value) ? fallback : value;
    }

    // ----------------------------------------------------------------------
    // the prompt leg: segments, the verdict cache, chunks, one scan per chunk
    // ----------------------------------------------------------------------

    /** Why a leg blocks: a verdict, a scan failure under the fail-closed posture, or a category of ours. */
    static final class Block {
        final String category;
        final String scanId;
        final String reportId;
        final String rawJson;

        Block(String category, String scanId, String reportId, String rawJson) {
            this.category = category;
            this.scanId = scanId;
            this.reportId = reportId;
            this.rawJson = rawJson;
        }

        static Block of(String category) {
            return new Block(category, null, null, null);
        }

        static Block from(Answer a) {
            if ("block".equals(a.kind) && a.verdict != null) {
                return new Block(Verdicts.string(a.verdict, "category"), Verdicts.string(a.verdict, "scan_id"),
                                 Verdicts.string(a.verdict, "report_id"), a.raw);
            }
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("action", "block");
            err.put("category", "airs_error");
            err.put("error", a.error);
            return new Block("airs_error", null, null, Json.write(err));
        }
    }

    /** The response leg's outcome: a block, a masked copy to write back, or neither (allow). */
    static final class ReplyDecision {
        final Block block;
        final List<String> maskedSources;
        final Map<String, Object> verdict;
        final double ms;

        ReplyDecision(Block block, List<String> maskedSources, Map<String, Object> verdict, double ms) {
            this.block = block;
            this.maskedSources = maskedSources;
            this.verdict = verdict;
            this.ms = ms;
        }

        static final ReplyDecision ALLOW = new ReplyDecision(null, null, null, 0.0);

        static ReplyDecision blocked(Block b) {
            return new ReplyDecision(b, null, null, 0.0);
        }
    }

    /** What the scan needs from the configuration and the environment, read once per leg. */
    private final class Settings {
        final String apiKey = env("PRISMA_AIRS_API_KEY");
        final String profile = profileName != null ? profileName : env("PRISMA_AIRS_PROFILE_NAME");
        final String endpoint = endpointOverride != null ? endpointOverride
                                : Optional.ofNullable(env("PRISMA_AIRS_URL")).orElse(DEFAULT_ENDPOINT);

        /** Why no scan can be sent with these settings, or null. The reason never holds the key. */
        String problem() {
            if (isBlank(apiKey) || (isBlank(profile) && isBlank(profileId))) {
                return "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set";
            }
            if (!headerSafe(apiKey)) {
                return "PRISMA_AIRS_API_KEY holds a control character or another character an HTTP header cannot "
                       + "carry; nothing was sent";
            }
            return null;
        }

        /** True when a key is set but no HTTP header can carry it: Prisma AIRS would refuse it. */
        boolean keyRefused() {
            return !isBlank(apiKey) && !headerSafe(apiKey);
        }
    }

    /**
     * Settings that cannot be used, with one log line. A missing key or profile is an outage: the leg follows onError.
     * A key no HTTP header can carry is a refusal, like any request that cannot be built: it blocks whatever onError
     * says.
     */
    private Block settingsProblem(String leg, ScanState state, String reason, boolean refused) {
        log(Level.WARNING, leg, "error", state, 0.0, null, reason, null, null);
        return refused || onError == Posture.BLOCK ? Block.of("airs_error") : null;
    }

    /** True when an HTTP header can carry every character of a value: no control character, nothing past U+00FF. */
    static boolean headerSafe(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isISOControl(c) || c > 0xFF) {
                return false;
            }
        }
        return true;
    }

    /** What stands in a log line, an error or a verdict copy where the API key was. */
    static final String KEY_PLACEHOLDER = "[redacted API key]";

    /** A text with every copy of the key replaced, should anything have repeated it. */
    static String withoutKey(String text, String key) {
        return text == null || key == null || key.isEmpty() || !text.contains(key)
               ? text : text.replace(key, KEY_PLACEHOLDER);
    }

    /** A text with every copy of the API key in effect replaced. */
    private String withoutKey(String text) {
        return text == null ? null : withoutKey(text, env("PRISMA_AIRS_API_KEY"));
    }

    private Block promptLeg(Walkers.PromptWalk walk, ScanState state) {
        if (walk.unreadable && onUnscannable == Posture.BLOCK) {
            // Images, documents as bytes, binary runs or a shape this release cannot read ride in this request:
            // the fail-closed posture governs even when text is present.
            log(Level.WARNING, "prompt", "unscannable", state, 0.0, null, null, "unreadable content", null);
            return Block.of("unscannable");
        }
        List<String> segments = walk.segments;
        if (segments.isEmpty()) {
            boolean block = !walk.unreadable && onUnscannable == Posture.BLOCK;
            log(block ? Level.WARNING : Level.INFO, "prompt", "unscannable", state, 0.0, null, null, null, null);
            return block ? Block.of("unscannable") : null;
        }
        Settings s = new Settings();
        String problem = s.problem();
        if (problem != null) {
            return settingsProblem("prompt", state, problem, s.keyRefused());
        }
        boolean[] cached = new boolean[segments.size()];
        String[] keys = new String[segments.size()];
        int hits = 0;
        for (int i = 0; i < segments.size(); i++) {
            keys[i] = VerdictCache.key(s.apiKey, s.endpoint, s.profile, profileId, "prompt", segments.get(i));
            cached[i] = cache.contains(keys[i]);
            hits += cached[i] ? 1 : 0;
        }
        int[] sent = new int[walk.sent.size()];
        for (int i = 0; i < sent.length; i++) {
            sent[i] = walk.sent.get(i);
        }
        Plans.ScanPlan plan = Plans.plan(segments, cached, sent, chunkChars, AirsText.MAX_URLS);
        state.context = plan.context;
        state.promptRan = true;
        Map<String, Object> extras = new LinkedHashMap<>();
        extras.put("cache_hits", hits);
        if (plan.tooLarge) {
            log(Level.WARNING, "prompt", "too_large", state, 0.0, null, null, null, extras);
            return Block.of("too_large");
        }
        if (plan.chunks.isEmpty()) {
            extras.put("scans", 0);
            log(Level.INFO, "prompt", "allow", state, 0.0, null, null, null, extras);
            return null;
        }
        long started = System.nanoTime();
        List<Answer> answers = new ArrayList<>();
        for (String chunk : plan.chunks) {
            Map<String, Object> content = new LinkedHashMap<>();
            content.put("prompt", chunk);
            Answer a = scan(s, state, content, "prompt");
            answers.add(a);
            if (endsTheLeg(a)) {
                break;
            }
        }
        double ms = (System.nanoTime() - started) / 1_000_000.0;
        String decision = Outcomes.combine(kinds(answers), onError);
        if ("allow".equals(decision) && allCleanAllows(answers) && answers.size() == plan.chunks.size()) {
            for (int i = 0; i < keys.length; i++) {
                if (!cached[i]) {
                    cache.put(keys[i]);
                }
            }
        }
        extras.put("scans", answers.size());
        logLeg("prompt", decision, answers, state, ms, extras);
        if ("block".equals(decision)) {
            return Block.from(firstBlocking(answers));
        }
        return null;
    }

    /** A chunk's answer that decides the leg whatever the other chunks say: stop sending the rest. */
    private boolean endsTheLeg(Answer a) {
        return "block".equals(a.kind) || a.refusal() || (a.outage() && onError == Posture.BLOCK);
    }

    private static List<String> kinds(List<Answer> answers) {
        List<String> out = new ArrayList<>();
        for (Answer a : answers) {
            out.add(a.kind);
        }
        return out;
    }

    private static boolean allCleanAllows(List<Answer> answers) {
        for (Answer a : answers) {
            if (!"allow".equals(a.kind) || a.verdict == null || !Verdicts.cleanAllow(a.verdict)) {
                return false;
            }
        }
        return true;
    }

    /** The answer a block reports: the first blocking verdict, else the first refusal, else the first outage. */
    private static Answer firstBlocking(List<Answer> answers) {
        for (Answer a : answers) {
            if ("block".equals(a.kind)) {
                return a;
            }
        }
        for (Answer a : answers) {
            if (a.refusal()) {
                return a;
            }
        }
        for (Answer a : answers) {
            if (a.outage()) {
                return a;
            }
        }
        return answers.get(0);
    }

    /** The first answer that is a block verdict, or null. */
    private static Answer firstBlockVerdict(List<Answer> answers) {
        for (Answer a : answers) {
            if ("block".equals(a.kind)) {
                return a;
            }
        }
        return null;
    }

    // ----------------------------------------------------------------------
    // the response leg: the reply's pieces, the tool calls it writes, masking
    // ----------------------------------------------------------------------

    private ReplyDecision responseLeg(Walkers.ReplyWalk walk, ScanState state, boolean stream) {
        // With scanResponse off, only the tool calls the model wrote are scanned (when scanToolCalls is on).
        if (scanResponse && walk.unreadable && onUnscannable == Posture.BLOCK) {
            log(Level.WARNING, "response", "unscannable", state, 0.0, null, null, "unreadable content", null);
            return ReplyDecision.blocked(Block.of("unscannable"));
        }
        List<Walkers.Piece> pieces = scanResponse ? walk.pieces : Collections.emptyList();
        List<Walkers.ToolCall> calls = scanToolCalls ? walk.toolCalls : Collections.emptyList();
        if (scanToolCalls && onUnscannable == Posture.BLOCK) {
            // The tool calls follow the posture whatever scanResponse says: a reply that could not be read at all
            // may hold any tool call, and a call whose arguments cannot all be read is never sent as text alone.
            if (walk.failed) {
                log(Level.WARNING, "response", "unscannable", state, 0.0, null, null, "a reply that cannot be read",
                    null);
                return ReplyDecision.blocked(Block.of("unscannable"));
            }
            for (Walkers.ToolCall call : calls) {
                if (call.unreadable) {
                    log(Level.WARNING, "response", "unscannable", state, 0.0, null, null,
                        "tool-call arguments that cannot be read as text", toolExtras(call));
                    return ReplyDecision.blocked(Block.of("unscannable"));
                }
            }
        }
        if (pieces.isEmpty() && calls.isEmpty()) {
            if (!scanResponse) {
                return ReplyDecision.ALLOW;
            }
            boolean block = !walk.unreadable && onUnscannable == Posture.BLOCK;
            log(block ? Level.WARNING : Level.INFO, "response", "unscannable", state, 0.0, null, null, null, null);
            return block ? ReplyDecision.blocked(Block.of("unscannable")) : ReplyDecision.ALLOW;
        }
        Settings s = new Settings();
        String problem = s.problem();
        if (problem != null) {
            Block b = settingsProblem("response", state, problem, s.keyRefused());
            return b == null ? ReplyDecision.ALLOW : ReplyDecision.blocked(b);
        }
        List<String> texts = new ArrayList<>();
        long sent = Math.max(0, pieces.size() - 1);
        for (Walkers.Piece p : pieces) {
            texts.add(p.text);
            sent += p.sent;
        }
        List<String> replyChunks = Collections.emptyList();
        if (!pieces.isEmpty()) {
            Plans.ScanPlan plan = Plans.plan(List.of(String.join("\n", texts)), new boolean[] {false},
                                             new int[] {(int) Math.min(sent, Integer.MAX_VALUE)}, chunkChars,
                                             REPLY_MAX_URLS);
            if (plan.tooLarge) {
                log(Level.WARNING, "response", "too_large", state, 0.0, null, null, null, null);
                return ReplyDecision.blocked(Block.of("too_large"));
            }
            replyChunks = plan.chunks;
        }
        // Each tool call within the leg's size cap too, before anything is sent.
        List<List<String>> toolParts = new ArrayList<>();
        for (Walkers.ToolCall call : calls) {
            if (call.input == null) {
                toolParts.add(List.of());               // nothing of it can be read, and onUnscannable allows it
                continue;
            }
            List<String> parts = AirsText.chunks(call.input, chunkChars, AirsText.MAX_URLS);
            if (Plans.windows(Walkers.cpLength(call.input), chunkChars) > MAX_LEG_WINDOWS
                || parts.size() > MAX_LEG_CHUNKS) {
                log(Level.WARNING, "response", "too_large", state, 0.0, null, null, null, toolExtras(call));
                return ReplyDecision.blocked(Block.of("too_large"));
            }
            toolParts.add(parts);
        }
        String context = state.promptRan && !isBlank(state.context) ? state.context : null;
        // Every scan of the leg is sent, whatever the others answer: each chunk of the reply, then each tool call
        // the model wrote as a tool event, so every tool call gets its own verdict. The decision below reads them.
        long started = System.nanoTime();
        List<Answer> replyAnswers = new ArrayList<>();
        for (String chunk : replyChunks) {
            Map<String, Object> content = new LinkedHashMap<>();
            if (context != null) {
                content.put("prompt", context);
            }
            content.put("response", chunk);
            replyAnswers.add(scan(s, state, content, "response"));
        }
        double replyMs = (System.nanoTime() - started) / 1_000_000.0;
        List<Answer> toolAnswers = new ArrayList<>();
        for (int i = 0; i < calls.size(); i++) {
            Walkers.ToolCall call = calls.get(i);
            for (String part : toolParts.get(i)) {
                Map<String, Object> metadata = new LinkedHashMap<>();
                metadata.put("ecosystem", "mcp");
                metadata.put("method", "tools/call");
                metadata.put("server_name", cutMetadata(toolServerName));
                metadata.put("tool_invoked", cutMetadata(call.name));
                Map<String, Object> event = new LinkedHashMap<>();
                event.put("metadata", metadata);
                event.put("input", part);
                Map<String, Object> content = new LinkedHashMap<>();
                content.put("tool_event", event);
                long t0 = System.nanoTime();
                Answer a = scan(s, state, content, "response");
                toolAnswers.add(a);
                logLeg("response", Outcomes.combine(List.of(a.kind), onError), List.of(a), state,
                       (System.nanoTime() - t0) / 1_000_000.0, toolExtras(call));
            }
        }

        // Masking: only one scan of the reply, a verdict that is not degraded, a masked copy, and DLP alone.
        Answer reply = replyAnswers.size() == 1 ? replyAnswers.get(0) : null;
        String maskedCopy = null;
        for (Answer a : replyAnswers) {
            if (a.verdict != null && Verdicts.maskedResponse(a.verdict) != null) {
                maskedCopy = Verdicts.maskedResponse(a.verdict);
            }
        }
        boolean maskable = applyMaskedData && reply != null && replyChunks.size() == 1 && reply.verdict != null
                           && ("allow".equals(reply.kind) || "block".equals(reply.kind))
                           && !Verdicts.degraded(reply.verdict) && Verdicts.maskedResponse(reply.verdict) != null
                           && Verdicts.dlpOnly(reply.verdict, false);
        List<String> maskedSources = null;
        boolean maskFailed = false;
        String maskNote = null;
        if (maskable) {
            if (stream) {
                maskFailed = true;            // a streamed reply is never rewritten
            } else if (!walk.copies.isEmpty()) {
                // Another copy of the text stays in the reply whatever is written back: the reply is withheld.
                maskFailed = true;
                maskNote = "the reply holds another copy of its text that masking cannot rewrite: "
                           + String.join(", ", walk.copies);
            } else {
                List<String> sources = new ArrayList<>();
                for (Walkers.Piece p : pieces) {
                    sources.add(p.maskable ? p.source : null);
                }
                maskedSources = Masking.maskText(texts, sources, Verdicts.maskedResponse(reply.verdict));
                maskFailed = maskedSources == null;
            }
        }
        // The decision, in this order: a blocked tool call; a blocked reply that masking does not apply to; a
        // refused scan, or one that failed under onError=BLOCK; then masking.
        Answer toolBlock = firstBlockVerdict(toolAnswers);
        Answer replyBlock = maskable ? null : firstBlockVerdict(replyAnswers);
        List<Answer> failures = new ArrayList<>();
        for (List<Answer> answers : List.of(replyAnswers, toolAnswers)) {
            for (Answer a : answers) {
                if (a.outage() || a.refusal()) {
                    failures.add(a);
                }
            }
        }
        boolean failed = "block".equals(Outcomes.combine(kinds(failures), onError));
        Map<String, Object> extras = new LinkedHashMap<>();
        extras.put("scans", replyAnswers.size());
        if (maskFailed && toolBlock == null && !failed) {
            log(Level.WARNING, "response", "mask-unappliable", state, replyMs, reply.verdict, null, maskNote, extras);
            return ReplyDecision.blocked(Block.of("mask_unappliable"));
        }
        if (!replyAnswers.isEmpty() && maskedSources == null) {
            logLeg("response", Outcomes.combine(kinds(replyAnswers), onError), replyAnswers, state, replyMs, extras);
        }
        if (toolBlock != null) {
            return ReplyDecision.blocked(Block.from(toolBlock));
        }
        if (replyBlock != null) {
            return ReplyDecision.blocked(Block.from(replyBlock));
        }
        if (failed) {
            return ReplyDecision.blocked(Block.from(firstBlocking(failures)));
        }
        if (maskedSources != null) {
            return new ReplyDecision(null, maskedSources, reply.verdict, replyMs);
        }
        if (applyMaskedData && maskedCopy != null && !maskable) {
            // AIRS sent a masked copy this release cannot apply (more than DLP, a degraded verdict, a chunked
            // reply): the unmasked original is never delivered.
            log(Level.WARNING, "response", "mask-unappliable", state, replyMs, null, null, null, extras);
            return ReplyDecision.blocked(Block.of("mask_unappliable"));
        }
        return ReplyDecision.ALLOW;
    }

    /** What a tool call's log line says besides the leg: a tool event, and the tool it invokes. */
    private static Map<String, Object> toolExtras(Walkers.ToolCall call) {
        Map<String, Object> extras = new LinkedHashMap<>();
        extras.put("content", "tool_event");
        extras.put("tool_invoked", cutMetadata(call.name));
        return extras;
    }

    private static String cutMetadata(String value) {
        String s = AirsText.whole(value == null ? "unknown" : value);
        int n = s.codePointCount(0, s.length());
        return n <= METADATA_CHARS ? s : s.substring(0, s.offsetByCodePoints(0, METADATA_CHARS));
    }

    // ----------------------------------------------------------------------
    // masking write-back and block delivery
    // ----------------------------------------------------------------------

    /**
     * Writes the masked sources back where they came from: a Converse reply's top-level text blocks, or an
     * InvokeModel reply's strings in its own dialect (the parsed body, changed at those paths, written again).
     * Every other block, and stopReason, stay as they were. Returns null when the reply cannot take them.
     */
    private static SdkResponse writeBack(SdkResponse response, Walkers.ReplyWalk walk, List<String> sources) {
        if (response instanceof ConverseResponse) {
            ConverseResponse converse = (ConverseResponse) response;
            if (converse.output() == null || converse.output().message() == null) {
                return null;
            }
            Message message = converse.output().message();
            List<ContentBlock> content = new ArrayList<>(message.content());
            boolean changed = false;
            for (int i = 0; i < walk.pieces.size(); i++) {
                Walkers.Piece p = walk.pieces.get(i);
                String masked = sources.get(i);
                if (masked == null || masked.equals(p.source)) {
                    continue;
                }
                if (p.path == null || p.path.length != 5 || !(p.path[3] instanceof Integer)) {
                    return null;
                }
                int index = (Integer) p.path[3];
                if (index < 0 || index >= content.size() || content.get(index).text() == null) {
                    return null;
                }
                content.set(index, ContentBlock.fromText(masked));
                changed = true;
            }
            if (!changed) {
                return null;
            }
            return converse.toBuilder()
                           .output(ConverseOutput.builder().message(message.toBuilder().content(content).build()).build())
                           .build();
        }
        if (response instanceof InvokeModelResponse && walk.body != null) {
            boolean changed = false;
            for (int i = 0; i < walk.pieces.size(); i++) {
                Walkers.Piece p = walk.pieces.get(i);
                String masked = sources.get(i);
                if (masked == null || masked.equals(p.source)) {
                    continue;
                }
                if (p.path == null || !Walkers.setPath(walk.body, p.path, masked)) {
                    return null;
                }
                changed = true;
            }
            if (!changed) {
                return null;
            }
            return ((InvokeModelResponse) response).toBuilder()
                                                   .body(SdkBytes.fromUtf8String(Json.write(walk.body)))
                                                   .build();
        }
        return null;
    }

    private PrismaAirsBlockedException blockedException(String leg, Block block, ScanState state) {
        return new PrismaAirsBlockedException(leg, block.category, block.scanId, block.reportId,
                                              state.transactionId, state.operation, block.rawJson);
    }

    /**
     * modifyResponse cannot short-circuit; it blocks either by substituting a shaped response (RESPOND) or by
     * arming afterExecution to throw (RAISE -- the exception then reaches the caller as the declared type,
     * outside the retry loop and the response handler's exception wrapping).
     */
    private SdkResponse deliverResponseBlock(SdkResponse response, Block block, ScanState state) {
        if (onBlock == OnBlock.RAISE) {
            state.pendingBlock = blockedException("response", block, state);
            return response; // discarded: afterExecution throws before the caller sees it
        }
        String message = String.format(
            "The model response was withheld by Prisma AIRS (category=%s, scan_id=%s).", block.category, block.scanId);
        if (response instanceof ConverseResponse) {
            return ((ConverseResponse) response).toBuilder()
                .output(ConverseOutput.builder()
                                      .message(Message.builder()
                                                      .role(ConversationRole.ASSISTANT)
                                                      .content(ContentBlock.fromText(message))
                                                      .build())
                                      .build())
                .stopReason(StopReason.CONTENT_FILTERED)
                .build();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("prisma_airs_blocked", Boolean.TRUE);
        body.put("message", message);
        return ((InvokeModelResponse) response).toBuilder()
                                               .contentType("application/json")
                                               .body(SdkBytes.fromUtf8String(Json.write(body)))
                                               .build();
    }

    // ----------------------------------------------------------------------
    // one scan request (same hardened client posture as the other AWS integrations)
    // ----------------------------------------------------------------------

    /**
     * One scan's answer. {@code kind} is {@code allow} or {@code block} for a verdict, otherwise the class of the
     * failure: an outage ({@code timeout}, {@code connect}, {@code http_5xx}, {@code http_429}, {@code bad_answer},
     * {@code degraded}) follows {@code onError}; anything else ({@code http_4xx}, {@code http_3xx},
     * {@code encode}) is a refusal and blocks whatever {@code onError} says, because content can provoke it.
     */
    static final class Answer {
        final String kind;
        final Map<String, Object> verdict;
        final String raw;
        final String error;

        Answer(String kind, Map<String, Object> verdict, String raw, String error) {
            this.kind = kind;
            this.verdict = verdict;
            this.raw = raw;
            this.error = error;
        }

        boolean outage() {
            return Outcomes.OUTAGES.contains(kind);
        }

        boolean refusal() {
            return !"allow".equals(kind) && !"block".equals(kind) && !outage();
        }

        static Answer failed(String kind, String error) {
            return new Answer(kind, null, null, error);
        }

        /** This answer with every copy of the key replaced in its texts, should AIRS or a proxy repeat it. */
        Answer withoutKey(String key) {
            String e = PrismaAirsInterceptor.withoutKey(error, key);
            String r = PrismaAirsInterceptor.withoutKey(raw, key);
            return Objects.equals(e, error) && Objects.equals(r, raw) ? this : new Answer(kind, verdict, r, e);
        }
    }

    private Answer scan(Settings s, ScanState state, Map<String, Object> content, String leg) {
        byte[] payload;
        try {
            payload = buildScanPayload(s, state, content);
        } catch (RuntimeException e) {
            return Answer.failed("encode", "the scan request could not be written (" + e.getClass().getSimpleName()
                                           + ")");
        }
        Answer a = send(s.endpoint, s.apiKey, payload).withoutKey(s.apiKey);
        if (a.verdict != null && onVerdict != null) {
            try {
                onVerdict.accept(leg, JsonNode.parser().parse(a.raw));
            } catch (Exception exc) {
                warnCallbackFailed(exc);
            }
        }
        return a;
    }

    private byte[] buildScanPayload(Settings s, ScanState state, Map<String, Object> content) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("transaction_id", fitted("transaction_id", state.transactionId));
        if (!isBlank(state.sessionId)) {
            payload.put("session_id", fitted("session_id", state.sessionId));
        }
        Map<String, Object> profile = new LinkedHashMap<>();
        if (!isBlank(profileId)) {
            profile.put("profile_id", profileId);
        }
        if (!isBlank(s.profile)) {
            profile.put("profile_name", s.profile);
        }
        payload.put("ai_profile", profile);
        Map<String, Object> metadata = new LinkedHashMap<>();
        String name = isBlank(appName) ? APP_NAME_PREFIX : APP_NAME_PREFIX + "-" + appName;
        metadata.put("app_name", fitted("app_name", name));
        if (!isBlank(state.appUser)) {
            metadata.put("app_user", fitted("app_user", state.appUser));
        }
        if (state.modelId != null) {
            metadata.put("ai_model", fitted("ai_model", state.modelId));
        }
        payload.put("metadata", metadata);
        payload.put("contents", List.of(content));
        // Every string is written with lone surrogates replaced, so the UTF-8 body is always well formed;
        // non-ASCII is written as itself.
        return Json.write(payload).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * A metadata value fitted to the length AIRS accepts for its field. AIRS refuses a longer one, and a refusal
     * blocks, so one long user id or model id would otherwise block every call.
     */
    private static String fitted(String field, String value) {
        return AirsText.fitField(value, AirsText.FIELD_LIMITS.get(field));
    }

    /** Reads at most {@link #MAX_ANSWER_BYTES} of an answer; past that the body is abandoned. */
    private static final class CappedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        private long total;
        private boolean done;

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            s.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (done) {
                return;
            }
            for (ByteBuffer b : items) {
                total += b.remaining();
                if (total > MAX_ANSWER_BYTES) {
                    done = true;
                    subscription.cancel();
                    result.completeExceptionally(new AnswerTooLarge());
                    return;
                }
                byte[] chunk = new byte[b.remaining()];
                b.get(chunk);
                out.write(chunk, 0, chunk.length);
            }
        }

        @Override
        public void onError(Throwable t) {
            if (!done) {
                done = true;
                result.completeExceptionally(t);
            }
        }

        @Override
        public void onComplete() {
            if (!done) {
                done = true;
                result.complete(out.toByteArray());
            }
        }
    }

    private static final class AnswerTooLarge extends IOException {
        private static final long serialVersionUID = 1L;

        AnswerTooLarge() {
            super("the answer is larger than " + MAX_ANSWER_BYTES + " bytes");
        }
    }

    private Answer send(String endpoint, String apiKey, byte[] payload) {
        if (!endpoint.toLowerCase(Locale.ROOT).startsWith("https://")) {
            return Answer.failed("connect", "refusing non-HTTPS endpoint: " + endpoint);
        }
        String url = endpoint.replaceAll("/+$", "") + SCAN_PATH;
        HttpRequest request;
        try {
            request = HttpRequest.newBuilder(URI.create(url))
                                 .timeout(timeout)
                                 .header("Content-Type", "application/json")
                                 .header("x-pan-token", apiKey)
                                 .POST(HttpRequest.BodyPublishers.ofByteArray(payload))
                                 .build();
        } catch (RuntimeException exc) {
            // The JDK puts the value it rejects (the API key itself) in its message: that text never goes on.
            return Answer.failed("connect", "the scan request could not be built: the endpoint or the API key holds "
                                            + "characters an HTTP request cannot carry");
        }
        CompletableFuture<HttpResponse<byte[]>> pending = null;
        try {
            pending = httpClient.sendAsync(request, info -> new CappedBody());
            // A real deadline: the headers and the whole body inside one timeout.
            HttpResponse<byte[]> response = pending.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            int status = response.statusCode();
            byte[] body = response.body() == null ? new byte[0] : response.body();
            String text = AirsText.utf8OrNull(body);
            if (status == 429) {
                return Answer.failed("http_429", "HTTP 429 from AIRS");
            }
            if (status >= 500) {
                return Answer.failed("http_5xx", "HTTP " + status + " from AIRS: " + head(text));
            }
            if (status >= 300 && status < 400) {
                return Answer.failed("http_3xx", "HTTP " + status + " from AIRS");
            }
            if (status < 200 || status >= 300) {
                return Answer.failed("http_4xx", "HTTP " + status + " from AIRS: " + head(text));
            }
            Object parsed = text == null ? Json.NOT_JSON : Json.parse(text);
            if (!(parsed instanceof Map)) {
                return Answer.failed("bad_answer", "unexpected scan response shape");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> verdict = (Map<String, Object>) parsed;
            Object action = verdict.get("action");
            if (!(action instanceof String)) {
                return new Answer("bad_answer", null, text, "scan response carries no action verdict");
            }
            String kind = ((String) action).toLowerCase(Locale.ROOT);
            if (!"allow".equals(kind) && !"block".equals(kind)) {
                return new Answer("bad_answer", null, text, "unknown scan action \"" + kind + "\"");
            }
            if (strictVerdict && "allow".equals(kind) && Verdicts.degradedForStrict(verdict)) {
                return new Answer("degraded", verdict, text,
                                  "degraded scan under strictVerdict (timeout=" + Verdicts.flagged(verdict, "timeout")
                                  + " error=" + Verdicts.flagged(verdict, "error") + ")");
            }
            return new Answer(kind, verdict, text, null);
        } catch (TimeoutException exc) {
            pending.cancel(true);
            return Answer.failed("timeout", "no answer within " + timeout.toMillis() + " ms");
        } catch (ExecutionException exc) {
            Throwable cause = exc.getCause() == null ? exc : exc.getCause();
            if (cause instanceof AnswerTooLarge) {
                return Answer.failed("bad_answer", cause.getMessage());
            }
            if (cause instanceof HttpTimeoutException) {
                return Answer.failed("timeout", "timed out reaching AIRS: " + cause);
            }
            return Answer.failed("connect", "network error reaching AIRS: " + cause);
        } catch (InterruptedException exc) {
            Thread.currentThread().interrupt();
            if (pending != null) {
                pending.cancel(true);
            }
            return Answer.failed("timeout", "interrupted while scanning: " + exc);
        } catch (RuntimeException exc) {
            return Answer.failed("connect", "scan failed: " + exc);
        }
    }

    private static String head(String text) {
        if (text == null) {
            return "";
        }
        return text.length() <= 500 ? text : text.substring(0, 500);
    }

    // ----------------------------------------------------------------------
    // logging: one line per leg (and one per tool event)
    // ----------------------------------------------------------------------

    /** Outcomes that are routine on healthy traffic; everything else logs at WARNING. */
    private static final Set<String> NEUTRAL_ACTIONS =
        Set.of("allow", "masked", "skipped-embedding", "skipped-rerank", "skipped-operation");

    private void logLeg(String leg, String decision, List<Answer> answers, ScanState state, double ms,
                        Map<String, Object> extras) {
        Answer failed = null;
        Answer blocking = null;
        for (Answer a : answers) {
            if ("block".equals(a.kind) && blocking == null) {
                blocking = a;
            }
            if ((a.outage() || a.refusal()) && failed == null) {
                failed = a;
            }
        }
        String action;
        Answer shown;
        if (blocking != null) {
            action = "block";
            shown = blocking;
        } else if (failed != null) {
            action = "error";
            shown = failed;
        } else {
            action = decision;
            shown = answers.isEmpty() ? null : answers.get(0);
        }
        Level level = NEUTRAL_ACTIONS.contains(action) ? Level.INFO : Level.WARNING;
        log(level, leg, action, state, ms, shown == null ? null : shown.verdict,
            shown == null ? null : shown.error, null, extras);
    }

    private void log(Level level, String leg, String action, ScanState state, double elapsedMs,
                     Map<String, Object> verdict, String error, String note, Map<String, Object> extras) {
        if (!LOGGER.isLoggable(level)) {
            return;
        }
        error = withoutKey(error);
        note = withoutKey(note);
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("leg", leg);
        line.put("action", action);
        line.put("transaction_id", state.transactionId);
        line.put("ms", new Json.Raw(String.valueOf(Math.round(elapsedMs * 10.0) / 10.0)));
        if (state.operation != null) {
            line.put("operation", state.operation);
        }
        if (verdict != null) {
            for (String field : new String[] {"category", "scan_id", "report_id"}) {
                String value = Verdicts.string(verdict, field);
                if (value != null) {
                    line.put(field, value);
                }
            }
            Map<String, Object> detected = new LinkedHashMap<>();
            for (String side : new String[] {"prompt_detected", "response_detected"}) {
                List<String> hits = Verdicts.hits(verdict.get(side));
                if (!hits.isEmpty()) {
                    detected.put(side, hits);
                }
            }
            Object tool = verdict.get("tool_detected");
            if (tool instanceof Map) {
                Set<String> names = new java.util.TreeSet<>();
                Verdicts.trueNames(tool, names);
                if (!names.isEmpty()) {
                    detected.put("tool_detected", new ArrayList<>(names));
                }
            }
            if (!detected.isEmpty()) {
                line.put("detected", detected);
            }
            if (Verdicts.flagged(verdict, "timeout")) {
                line.put("timeout", Boolean.TRUE);
            }
            if (Verdicts.flagged(verdict, "error")) {
                line.put("error_flag", Boolean.TRUE);
            }
        }
        if (extras != null) {
            line.putAll(extras);
        }
        if (error != null) {
            line.put("error", error);
        }
        if (note != null) {
            line.put("note", note);
        }
        LOGGER.log(level, "prisma_airs " + Json.write(line));
    }

    private void warnCallbackFailed(Exception exc) {
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("warning", "onVerdict callback failed");
        line.put("error", withoutKey(String.valueOf(exc)));
        LOGGER.warning("prisma_airs " + Json.write(line));
    }

    // ----------------------------------------------------------------------
    // small helpers
    // ----------------------------------------------------------------------

    /**
     * An environment variable without the white space around it (a {@code .env} saved with CRLF, a secret file that
     * ends in a newline, a no-break space pasted with it), or null when it is unset or blank.
     */
    private String env(String name) {
        String value = environment.apply(name);
        if (value == null) {
            return null;
        }
        int start = 0;
        int end = value.length();
        while (start < end && AirsText.isWhite(value.charAt(start))) {
            start++;
        }
        while (end > start && AirsText.isWhite(value.charAt(end - 1))) {
            end--;
        }
        return start == end ? null : value.substring(start, end);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** Per-execution state carried between beforeExecution, modifyResponse, the stream, and afterExecution. */
    private static final class ScanState {
        final String transactionId;
        final String operation;
        final String modelId;
        final String sessionId;
        final String appUser;
        volatile String context;
        volatile boolean promptRan;
        volatile boolean streamWrapped;
        final AtomicBoolean loggedStreamSkip = new AtomicBoolean();
        volatile PrismaAirsBlockedException pendingBlock;

        ScanState(String transactionId, String operation, String modelId, String sessionId, String appUser) {
            this.transactionId = transactionId;
            this.operation = operation;
            this.modelId = modelId;
            this.sessionId = sessionId;
            this.appUser = appUser;
        }
    }

    // ----------------------------------------------------------------------
    // history and size: what a leg sends, in how many scans
    // ----------------------------------------------------------------------

    static final class Plans {
        private Plans() {
        }

        /** The scans of a leg: its chunks, whether it is too large to send, and the context for the reply. */
        static final class ScanPlan {
            final List<String> chunks;
            final boolean tooLarge;
            final String context;
            final boolean unscannable;

            ScanPlan(List<String> chunks, boolean tooLarge, String context, boolean unscannable) {
                this.chunks = chunks;
                this.tooLarge = tooLarge;
                this.context = context;
                this.unscannable = unscannable;
            }
        }

        /**
         * The segments the cache did not answer are joined with LF, in their order, and cut into chunks of at
         * most {@code limit} characters and {@code maxUrls} URL starts. A leg is too large when its text as sent
         * ({@code sent}, by default each segment's length) needs more than 21 windows of {@code limit}, or when
         * its read text needs more than 29 chunks. The context is the last segment, cut to 2,000 characters and
         * before its 11th URL start.
         */
        static ScanPlan plan(List<String> segments, boolean[] cached, int[] sent, int limit, int maxUrls) {
            List<Integer> todo = new ArrayList<>();
            for (int i = 0; i < segments.size(); i++) {
                if (!cached[i]) {
                    todo.add(i);
                }
            }
            StringBuilder text = new StringBuilder();
            long asSent = Math.max(0, todo.size() - 1);
            for (int k = 0; k < todo.size(); k++) {
                int i = todo.get(k);
                if (k > 0) {
                    text.append('\n');
                }
                text.append(segments.get(i));
                String s = segments.get(i);
                asSent += sent != null && sent.length == segments.size() ? sent[i] : s.codePointCount(0, s.length());
            }
            List<String> parts = text.length() == 0 ? List.of() : AirsText.chunks(text.toString(), limit, maxUrls);
            boolean tooLarge = !todo.isEmpty() && (windows(asSent, limit) > MAX_LEG_WINDOWS
                                                   || parts.size() > MAX_LEG_CHUNKS);
            return new ScanPlan(tooLarge ? List.of() : parts, tooLarge, context(segments), segments.isEmpty());
        }

        static long windows(long n, int limit) {
            long step = limit - Math.min(AirsText.OVERLAP, limit / 2);
            return n <= limit ? 1 : 1 + (n - limit + step - 1) / step;
        }

        static String context(List<String> segments) {
            if (segments.isEmpty()) {
                return "";
            }
            String last = segments.get(segments.size() - 1);
            int[] cps = last.codePoints().limit(CONTEXT_CHARS).toArray();
            List<Integer> starts = AirsText.urlStarts(cps);
            int end = starts.size() > CONTEXT_URLS ? starts.get(CONTEXT_URLS) : cps.length;
            return new String(cps, 0, end);
        }
    }

    // ----------------------------------------------------------------------
    // scan outcomes, verdicts, the verdict cache
    // ----------------------------------------------------------------------

    static final class Outcomes {
        /** Answers that follow onError; any other failure is a refusal and blocks. */
        static final Set<String> OUTAGES = Set.of("timeout", "connect", "http_5xx", "http_429", "bad_answer", "degraded");

        private Outcomes() {
        }

        /**
         * A leg's outcome from its answers ({@code allow}, {@code block}, or a failure class): block when any
         * verdict blocks; block when any answer was refused, whatever onError says; onError when any answer was an
         * outage; otherwise allow.
         */
        static String combine(List<String> answers, Posture onError) {
            for (String a : answers) {
                if ("block".equals(a)) {
                    return "block";
                }
            }
            for (String a : answers) {
                if (!"allow".equals(a) && !OUTAGES.contains(a)) {
                    return "block";
                }
            }
            for (String a : answers) {
                if (OUTAGES.contains(a)) {
                    return onError == Posture.BLOCK ? "block" : "allow";
                }
            }
            return "allow";
        }
    }

    static final class Verdicts {
        private Verdicts() {
        }

        static String string(Map<?, ?> verdict, String field) {
            Object v = verdict.get(field);
            return v instanceof String ? (String) v : null;
        }

        /** Truthiness of a verdict field: boolean true, a non-empty string, or any other non-null value. */
        static boolean flagged(Map<?, ?> verdict, String field) {
            Object v = verdict.get(field);
            if (v == null) {
                return false;
            }
            if (v instanceof Boolean) {
                return (Boolean) v;
            }
            if (v instanceof String) {
                return !((String) v).isEmpty();
            }
            return true;
        }

        private static boolean empty(Object v) {
            if (v == null || Boolean.FALSE.equals(v)) {
                return true;
            }
            if (v instanceof Collection) {
                return ((Collection<?>) v).isEmpty();
            }
            if (v instanceof Map) {
                return ((Map<?, ?>) v).isEmpty();
            }
            if (v instanceof String) {
                return ((String) v).isEmpty();
            }
            if (v instanceof Number) {
                return Json.isZero((Number) v);
            }
            return false;
        }

        /** A clean allow, the only answer the verdict cache keeps. */
        static boolean cleanAllow(Map<?, ?> v) {
            Object category = v.get("category");
            return "allow".equals(v.get("action")) && !Boolean.TRUE.equals(v.get("timeout"))
                   && !Boolean.TRUE.equals(v.get("error")) && empty(v.get("errors"))
                   && !"error".equals(category) && !"timeout".equals(category)
                   && !Boolean.TRUE.equals(v.get("masked")) && !v.containsKey("prompt_masked_data")
                   && !v.containsKey("response_masked_data");
        }

        /** Degraded for masking: a timeout or error flag, or errors listed. */
        static boolean degraded(Map<?, ?> v) {
            return Boolean.TRUE.equals(v.get("timeout")) || Boolean.TRUE.equals(v.get("error")) || !empty(v.get("errors"));
        }

        /** Degraded under strictVerdict (unchanged since the first release). */
        static boolean degradedForStrict(Map<?, ?> v) {
            String category = string(v, "category");
            String lowered = category == null ? "" : category.toLowerCase(Locale.ROOT);
            return flagged(v, "timeout") || flagged(v, "error") || "error".equals(lowered) || "timeout".equals(lowered);
        }

        static void trueNames(Object node, Set<String> found) {
            if (node instanceof Map) {
                for (Map.Entry<?, ?> e : ((Map<?, ?>) node).entrySet()) {
                    Object v = e.getValue();
                    if (Boolean.TRUE.equals(v)) {
                        found.add(String.valueOf(e.getKey()));
                    } else if (v instanceof Map || v instanceof List) {
                        trueNames(v, found);
                    }
                }
            } else if (node instanceof List) {
                for (Object item : (List<?>) node) {
                    trueNames(item, found);
                }
            }
        }

        /** DLP is the only detection: the names of the true members form exactly {dlp}. */
        static boolean dlpOnly(Map<?, ?> v, boolean outputOnly) {
            Set<String> found = new HashSet<>();
            if (outputOnly) {
                Object tool = v.get("tool_detected");
                trueNames(tool instanceof Map ? ((Map<?, ?>) tool).get("output_detected") : null, found);
            } else {
                for (String k : new String[] {"prompt_detected", "response_detected", "tool_detected"}) {
                    trueNames(v.get(k), found);
                }
            }
            return found.equals(Set.of("dlp"));
        }

        /** The masked copy of the reply the verdict carries, or null. */
        static String maskedResponse(Map<?, ?> v) {
            Object m = v.get("response_masked_data");
            if (!(m instanceof Map)) {
                return null;
            }
            Object data = ((Map<?, ?>) m).get("data");
            return data instanceof String && !((String) data).isEmpty() ? (String) data : null;
        }

        static List<String> hits(Object side) {
            List<String> out = new ArrayList<>();
            if (side instanceof Map) {
                for (Map.Entry<?, ?> e : ((Map<?, ?>) side).entrySet()) {
                    if (Boolean.TRUE.equals(e.getValue())) {
                        out.add(String.valueOf(e.getKey()));
                    }
                }
            }
            return out;
        }
    }

    /**
     * Per-interceptor cache of clean allows, keyed by what decides a verdict (API key, endpoint, profile, kind
     * of content and the text). Entries live 600 seconds and the cache keeps the 4,096 most recently used; a
     * blocked or degraded answer is never kept, so blocked text is scanned again on every call.
     */
    static final class VerdictCache {
        private final long ttlMillis;
        private final LongSupplier clock;
        private final LinkedHashMap<String, Long> entries;

        VerdictCache(int maxEntries, long ttlMillis, LongSupplier clock) {
            this.ttlMillis = ttlMillis;
            this.clock = clock;
            this.entries = new LinkedHashMap<>(16, 0.75f, true) {
                private static final long serialVersionUID = 1L;

                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                    return size() > maxEntries;
                }
            };
        }

        synchronized boolean contains(String key) {
            Long stored = entries.get(key);
            if (stored == null) {
                return false;
            }
            if (clock.getAsLong() - stored >= ttlMillis) {
                entries.remove(key);
                return false;
            }
            return true;
        }

        synchronized void put(String key) {
            entries.put(key, clock.getAsLong());
        }

        synchronized int size() {
            return entries.size();
        }

        /** Lowercase hex SHA-256 of api_key NUL endpoint NUL profile_name NUL profile_id NUL kind NUL text. */
        static String key(String apiKey, String endpoint, String profileName, String profileId, String kind,
                          String text) {
            String ep = endpoint == null ? "" : endpoint.replaceAll("/+$", "");
            String joined = String.join("\u0000", nz(apiKey), ep, nz(profileName), nz(profileId), nz(kind), nz(text));
            try {
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(joined.getBytes(StandardCharsets.UTF_8));
                StringBuilder b = new StringBuilder(64);
                for (byte x : digest) {
                    b.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
                }
                return b.toString();
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 is required by the Java platform", e);
            }
        }

        private static String nz(String s) {
            return s == null ? "" : s;
        }
    }

    // ----------------------------------------------------------------------
    // masking: a masked copy goes back only where every masked character maps to its source
    // ----------------------------------------------------------------------

    static final class Masking {
        private Masking() {
        }

        /**
         * Maps AIRS's masked copy of the text sent (the pieces joined with LF) back to the pieces' sources. A
         * source of {@code null} marks a piece that cannot take a masked copy. Returns the sources with the masked
         * ones replaced, or {@code null} when the copy must be withheld: its length differs, it differs by
         * anything but X, it changes nothing, an X falls on a separator or in a piece without a source or whose
         * text is not its source with spaces inserted, or a JSON source would stop being JSON.
         */
        static List<String> maskText(List<String> texts, List<String> sources, String masked) {
            int[] sent = AirsText.codePoints(String.join("\n", texts));
            int[] copy = AirsText.codePoints(masked);
            Set<Integer> marks = marksOf(sent, copy);
            if (marks == null) {
                return null;
            }
            List<String> out = new ArrayList<>();
            Set<Integer> covered = new HashSet<>();
            int start = 0;
            for (int k = 0; k < texts.size(); k++) {
                int[] text = AirsText.codePoints(texts.get(k));
                int end = start + text.length;
                List<Integer> inside = new ArrayList<>();
                for (int i : marks) {
                    if (i >= start && i < end) {
                        inside.add(i);
                    }
                }
                covered.addAll(inside);
                String src = sources.get(k);
                if (!inside.isEmpty()) {
                    int[] pos = src == null ? null : align(AirsText.codePoints(src), text);
                    if (pos == null) {
                        return null;
                    }
                    StringBuilder b = new StringBuilder();
                    for (int j : pos) {
                        b.appendCodePoint(copy[start + j]);
                    }
                    String replaced = b.toString();
                    if (isJson(src) && !isJson(replaced)) {
                        return null;
                    }
                    out.add(replaced);
                } else {
                    out.add(src);
                }
                start = end + 1;
            }
            if (!covered.equals(marks) || out.equals(sources)) {
                return null;
            }
            return out;
        }

        /** Where each character of src stands in text, when text is src with spaces only inserted; else null. */
        static int[] align(int[] src, int[] text) {
            int[] pos = new int[src.length];
            int j = 0;
            for (int i = 0; i < src.length; i++) {
                while (j < text.length && text[j] != src[i]) {
                    if (text[j] != ' ') {
                        return null;
                    }
                    j++;
                }
                if (j == text.length) {
                    return null;
                }
                pos[i] = j++;
            }
            for (; j < text.length; j++) {
                if (text[j] != ' ') {
                    return null;
                }
            }
            return pos;
        }

        private static Set<Integer> marksOf(int[] sent, int[] masked) {
            if (sent.length != masked.length) {
                return null;
            }
            Set<Integer> marks = new java.util.TreeSet<>();
            for (int i = 0; i < sent.length; i++) {
                if (sent[i] != masked[i]) {
                    if (masked[i] != 'X') {
                        return null;
                    }
                    marks.add(i);
                }
            }
            return marks.isEmpty() ? null : marks;
        }

        private static boolean isJson(String s) {
            if (s == null) {
                return false;
            }
            Object v = Json.parse(s);
            return v instanceof Map || v instanceof List || v instanceof String;
        }
    }

    // ----------------------------------------------------------------------
    // walkers: a request or a reply into pieces of text, plus one unreadable flag
    // ----------------------------------------------------------------------

    /**
     * Everything a walker meets is read (its pieces go to the scan), unreadable (the leg's unreadable flag is
     * set), skipped by name, or a label. Unions (Converse content blocks and their kin) and typed blocks are
     * closed: a member or type this release does not list is unreadable, and the listed members beside it are
     * still read. Assistant turns, tool definitions and inference parameters are not walked. The walkers work
     * on plain values (maps, lists, strings, numbers, booleans, null, byte arrays): SDK objects are turned into
     * their wire shape first, and InvokeModel bodies are parsed by a strict JSON reader.
     */
    static final class Walkers {
        private Walkers() {
        }

        /** One piece of text: its reading, whether it can take a masked copy, its source and where it sits. */
        static final class Piece {
            final String text;
            final boolean maskable;
            final String source;
            final int sent;
            final Object[] path;

            Piece(String text, boolean maskable, String source, int sent, Object[] path) {
                this.text = text;
                this.maskable = maskable;
                this.source = source;
                this.sent = sent;
                this.path = path;
            }
        }

        /**
         * A tool call the model wrote: its name, its arguments as our own JSON text (null when nothing of them can
         * be read), and whether anything of them could not be read (a binary run cut, a data URI, or all of it).
         */
        static final class ToolCall {
            final String name;
            final String input;
            final boolean unreadable;

            ToolCall(String name, String input, boolean unreadable) {
                this.name = name;
                this.input = input;
                this.unreadable = unreadable || input == null;
            }
        }

        static final class PromptWalk {
            final String dialect;
            final List<String> segments;
            final List<Integer> sent;
            final boolean unreadable;
            final String skip;

            PromptWalk(String dialect, List<String> segments, List<Integer> sent, boolean unreadable, String skip) {
                this.dialect = dialect;
                this.segments = segments;
                this.sent = sent;
                this.unreadable = unreadable;
                this.skip = skip;
            }

            static PromptWalk skip(String why) {
                return new PromptWalk(null, List.of(), List.of(), false, why);
            }

            static PromptWalk unreadable(String dialect) {
                return new PromptWalk(dialect, List.of(), List.of(), true, null);
            }
        }

        static final class ReplyWalk {
            final String dialect;
            final List<Piece> pieces;
            final boolean unreadable;
            final String skip;
            final List<ToolCall> toolCalls;
            final Object body;
            /**
             * Nothing of the reply could be read (bytes that are not text, a walk that failed): it may hold any tool
             * call.
             */
            final boolean failed;
            /** The members that hold another copy of the reply's text (see copiesOf): with any, nothing is masked. */
            final List<String> copies;

            ReplyWalk(String dialect, List<Piece> pieces, boolean unreadable, String skip, List<ToolCall> toolCalls,
                      Object body) {
                this(dialect, pieces, unreadable, skip, toolCalls, body, false, List.of());
            }

            ReplyWalk(String dialect, List<Piece> pieces, boolean unreadable, String skip, List<ToolCall> toolCalls,
                      Object body, List<String> copies) {
                this(dialect, pieces, unreadable, skip, toolCalls, body, false, copies);
            }

            private ReplyWalk(String dialect, List<Piece> pieces, boolean unreadable, String skip,
                              List<ToolCall> toolCalls, Object body, boolean failed, List<String> copies) {
                this.dialect = dialect;
                this.pieces = pieces;
                this.unreadable = unreadable;
                this.skip = skip;
                this.toolCalls = toolCalls;
                this.body = body;
                this.failed = failed;
                this.copies = copies;
            }

            static ReplyWalk skip(String why) {
                return new ReplyWalk(null, List.of(), false, why, List.of(), null);
            }

            static ReplyWalk unreadable(String dialect) {
                return new ReplyWalk(dialect, List.of(), true, null, List.of(), null, true, List.of());
            }
        }

        /** The pieces of one segment and the unreadable flag; a reply walk also collects the tool calls. */
        static final class Walk {
            final List<Piece> pieces = new ArrayList<>();
            final List<ToolCall> calls;
            boolean unreadable;

            Walk() {
                this(null);
            }

            Walk(List<ToolCall> calls) {
                this.calls = calls;
            }

            /** A member that must be a string. */
            void string(Object value) {
                string(value, null);
            }

            void string(Object value, Object[] path) {
                if (!(value instanceof String)) {
                    unreadable = true;
                    return;
                }
                value(value, false, path);
            }

            /** Any value: its flag sets the unreadable flag, its text is a piece unless blank. */
            void value(Object value, boolean asJson, Object[] path) {
                AirsText.Reading r = AirsText.readForAirs(value, asJson);
                if (r.unreadable()) {
                    unreadable = true;
                }
                String text = r.text();
                if (text == null || blank(text)) {
                    return;
                }
                int sent = value instanceof String && !asJson
                           ? Math.min(cpLength((String) value), cpLength(text)) : cpLength(text);
                boolean maskable = path != null && !r.unreadable();
                pieces.add(new Piece(text, maskable, value instanceof String ? (String) value : null, sent,
                                     maskable ? path : null));
            }

            void value(Object value) {
                value(value, false, null);
            }

            /** A JSON member (tool arguments, JSON tool results), read as our own decoded JSON text. */
            void json(Object value) {
                value(value, true, null);
            }

            void bad() {
                unreadable = true;
            }

            /** A tool call the model wrote (replies only); arguments given as text are JSON to parse. */
            void call(Object name, Object arguments, boolean asText) {
                if (calls == null) {
                    return;
                }
                Object args = arguments;
                if (args == null) {
                    args = new LinkedHashMap<String, Object>();
                } else if (asText && args instanceof String) {
                    String text = (String) args;
                    if (blank(text)) {
                        args = new LinkedHashMap<String, Object>();
                    } else {
                        Object parsed = Json.parse(text);
                        args = parsed == Json.NOT_JSON ? text : parsed;
                    }
                }
                AirsText.Reading r = AirsText.readForAirs(args, true);
                calls.add(new ToolCall(name instanceof String ? (String) name : "unknown", r.text(), r.unreadable()));
            }
        }

        static boolean blank(String text) {
            String t = text.replace(AirsText.BINARY, "");
            for (int i = 0; i < t.length(); ) {
                int cp = t.codePointAt(i);
                if (!AirsText.isWhite(cp)) {
                    return false;
                }
                i += Character.charCount(cp);
            }
            return true;
        }

        static int cpLength(String s) {
            return s.codePointCount(0, s.length());
        }

        private static Object[] path(Object[] base, Object... more) {
            Object[] p = Arrays.copyOf(base, base.length + more.length);
            System.arraycopy(more, 0, p, base.length, more.length);
            return p;
        }

        /** An optional member; null means the same as absent. */
        static boolean given(Object d, String k) {
            return d instanceof Map && ((Map<?, ?>) d).get(k) != null;
        }

        static Object get(Object d, String k) {
            return d instanceof Map ? ((Map<?, ?>) d).get(k) : null;
        }

        static boolean has(Object d, String k) {
            return d instanceof Map && ((Map<?, ?>) d).containsKey(k);
        }

        @SuppressWarnings("unchecked")
        static Map<String, Object> map(Object d) {
            return (Map<String, Object>) d;
        }

        @SuppressWarnings("unchecked")
        static List<Object> list(Object d) {
            return (List<Object>) d;
        }

        private static boolean onlyMembers(Object d, Set<String> allowed) {
            for (Object k : ((Map<?, ?>) d).keySet()) {
                if (!allowed.contains(k)) {
                    return false;
                }
            }
            return true;
        }

        /** An item that must be {"text": string} (citations, search results, document content). */
        private static void textItem(Walk w, Object item) {
            if (item instanceof Map && map(item).size() == 1 && map(item).containsKey("text")) {
                w.string(map(item).get("text"));
            } else {
                w.bad();
            }
        }

        // The members of each Converse union; a member the table does not list makes the leg unreadable.
        static final Set<String> CONTENT_BLOCK = Set.of("text", "toolUse", "toolResult", "document", "searchResult",
            "citationsContent", "reasoningContent", "guardContent", "toolAddition", "toolRemoval", "cachePoint",
            "image", "video", "audio");
        static final Set<String> SYSTEM_BLOCK = Set.of("text", "guardContent", "cachePoint");
        static final Set<String> TOOL_RESULT_BLOCK = Set.of("text", "json", "document", "searchResult", "image",
                                                            "video");
        static final Set<String> LOCATION = Set.of("web", "documentChar", "documentPage", "documentChunk",
                                                   "searchResultLocation");
        static final Set<String> TEXT_SOURCE = Set.of("text", "content");
        static final Set<String> REASONING = Set.of("reasoningText", "redactedContent");
        static final Set<String> CACHE_POINT = Set.of("type", "ttl");

        /** A Converse document: name, context, then the text source; bytes and other sources are unreadable. */
        private static void converseDocument(Walk w, Object d) {
            if (!(d instanceof Map)) {
                w.bad();
                return;
            }
            for (String k : new String[] {"name", "context"}) {
                if (given(d, k)) {
                    w.string(get(d, k));
                }
            }
            Object src = get(d, "source");
            if (!(src instanceof Map)) {
                w.bad();
                return;
            }
            if (!onlyMembers(src, TEXT_SOURCE)) {
                w.bad();                                  // bytes, s3Location, a member a newer API adds
            }
            if (given(src, "text")) {
                w.string(get(src, "text"));
            } else if (get(src, "content") instanceof List) {
                for (Object item : list(get(src, "content"))) {
                    textItem(w, item);
                }
            } else {
                w.bad();
            }
        }

        /** A Converse searchResult, or a Messages-API search_result (typed). */
        private static void searchResult(Walk w, Object sr, boolean typed) {
            if (!(sr instanceof Map)) {
                w.bad();
                return;
            }
            for (String k : new String[] {"title", "source"}) {
                if (given(sr, k)) {
                    w.string(get(sr, k));
                }
            }
            Object content = get(sr, "content");
            if (!(content instanceof List)) {
                w.bad();
                return;
            }
            for (Object item : list(content)) {
                if (typed) {
                    anyBlock(w, item, null);
                } else {
                    textItem(w, item);
                }
            }
        }

        private static void toolResultItem(Walk w, Object item) {
            if (!(item instanceof Map) || map(item).isEmpty()) {
                w.bad();
                return;
            }
            if (!onlyMembers(item, TOOL_RESULT_BLOCK)) {
                w.bad();
            }
            if (has(item, "text")) {
                w.string(get(item, "text"));
            } else if (has(item, "json")) {
                w.json(get(item, "json"));
            } else if (has(item, "document")) {
                converseDocument(w, get(item, "document"));
            } else if (has(item, "searchResult")) {
                searchResult(w, get(item, "searchResult"), false);
            } else {
                w.bad();                                  // image, video
            }
        }

        private static void citation(Walk w, Object c) {
            if (!(c instanceof Map)) {
                w.bad();
                return;
            }
            for (String k : new String[] {"title", "source"}) {
                if (given(c, k)) {
                    w.string(get(c, k));
                }
            }
            for (Object item : items(w, get(c, "sourceContent"))) {
                textItem(w, item);
            }
            Object loc = get(c, "location");
            if (loc == null) {
                return;
            }
            if (!(loc instanceof Map)) {
                w.bad();
                return;
            }
            if (!onlyMembers(loc, LOCATION)) {
                w.bad();
            }
            if (has(loc, "web")) {
                Object web = get(loc, "web");
                if (!(web instanceof Map)) {
                    w.bad();
                    return;
                }
                for (String k : new String[] {"url", "domain"}) {
                    if (given(web, k)) {
                        w.string(get(web, k));
                    }
                }
            }
        }

        /** A Converse block, discriminated by member name; the first member of the table decides. */
        private static void converseBlock(Walk w, Object b, Object[] top) {
            if (!(b instanceof Map) || map(b).isEmpty()) {
                w.bad();
                return;
            }
            if (!onlyMembers(b, CONTENT_BLOCK)) {
                w.bad();
            }
            if (has(b, "text")) {
                w.string(get(b, "text"), top == null ? null : path(top, "text"));
                return;
            }
            if (has(b, "toolUse")) {
                Object tu = get(b, "toolUse");
                if (!(tu instanceof Map) || !(given(tu, "name") || has(tu, "input"))) {
                    w.bad();
                    return;
                }
                if (given(tu, "name")) {
                    w.string(get(tu, "name"));
                }
                if (has(tu, "input")) {
                    w.json(get(tu, "input"));
                }
                w.call(get(tu, "name"), get(tu, "input"), false);
                return;
            }
            if (has(b, "toolResult")) {
                Object tr = get(b, "toolResult");
                if (!(tr instanceof Map) || !(get(tr, "content") instanceof List)) {
                    w.bad();
                    return;
                }
                for (Object item : list(get(tr, "content"))) {
                    toolResultItem(w, item);
                }
                return;
            }
            if (has(b, "document")) {
                converseDocument(w, get(b, "document"));
                return;
            }
            if (has(b, "searchResult")) {
                searchResult(w, get(b, "searchResult"), false);
                return;
            }
            if (has(b, "citationsContent")) {
                Object cc = get(b, "citationsContent");
                if (!(cc instanceof Map)) {
                    w.bad();
                    return;
                }
                for (Object item : items(w, get(cc, "content"))) {
                    textItem(w, item);
                }
                for (Object c : items(w, get(cc, "citations"))) {
                    citation(w, c);
                }
                return;
            }
            if (has(b, "reasoningContent")) {
                Object rc = get(b, "reasoningContent");
                if (!(rc instanceof Map) || !onlyMembers(rc, REASONING)) {
                    w.bad();
                    return;
                }
                if (has(rc, "reasoningText")) {
                    Object rt = get(rc, "reasoningText");
                    if (rt instanceof Map) {
                        w.string(get(rt, "text"));
                    } else {
                        w.bad();
                    }
                }
                return;                                   // redactedContent: ciphertext for the provider, skipped
            }
            if (has(b, "guardContent")) {
                Object gc = get(b, "guardContent");
                if (!(gc instanceof Map) || map(gc).size() != 1 || !(get(gc, "text") instanceof Map)) {
                    w.bad();
                    return;
                }
                w.string(get(get(gc, "text"), "text"));
                return;
            }
            for (String k : new String[] {"toolAddition", "toolRemoval"}) {
                if (has(b, k)) {
                    Object ref = get(get(b, k), "tool");
                    if (!(ref instanceof Map)) {
                        w.bad();
                        return;
                    }
                    for (String m : new String[] {"name", "serverName"}) {
                        if (given(ref, m)) {
                            w.string(get(ref, m));
                        }
                    }
                    return;
                }
            }
            if (has(b, "cachePoint")) {
                Object cp = get(b, "cachePoint");
                if (!(cp instanceof Map) || !onlyMembers(cp, CACHE_POINT)) {
                    w.bad();
                }
                return;
            }
            w.bad();                                      // image, video, audio
        }

        /** A typed block (Messages-API blocks and chat-completions content parts), discriminated by type. */
        private static void typedBlock(Walk w, Map<String, Object> b, Object[] top) {
            String kind = (String) b.get("type");
            switch (kind) {
                case "text":
                    w.string(b.get("text"), top == null ? null : path(top, "text"));
                    for (Object c : items(w, b.get("citations"))) {
                        if (!(c instanceof Map)) {
                            w.bad();
                        } else if (given(c, "cited_text")) {
                            w.string(get(c, "cited_text"));
                        }
                    }
                    return;
                case "thinking":
                    w.string(b.get("thinking"));
                    return;
                case "redacted_thinking":
                    return;
                case "tool_use":
                case "server_tool_use":
                case "mcp_tool_use":
                    if (!(given(b, "name") || b.containsKey("input"))) {
                        w.bad();
                        return;
                    }
                    if (given(b, "name")) {
                        w.string(b.get("name"));
                    }
                    if ("mcp_tool_use".equals(kind) && given(b, "server_name")) {
                        w.string(b.get("server_name"));
                    }
                    if (b.containsKey("input")) {
                        w.json(b.get("input"));
                    }
                    w.call(b.get("name"), b.get("input"), false);
                    return;
                case "tool_result":
                case "mcp_tool_result": {
                    Object c = b.get("content");
                    if (c instanceof String) {
                        w.string(c);
                    } else if (c instanceof List) {
                        for (Object item : list(c)) {
                            anyBlock(w, item, null);
                        }
                    } else if (c != null) {
                        w.bad();
                    }
                    return;
                }
                case "document": {
                    for (String k : new String[] {"title", "context"}) {
                        if (given(b, k)) {
                            w.string(b.get(k));
                        }
                    }
                    Object src = b.get("source");
                    if (!(src instanceof Map)) {
                        w.bad();
                        return;
                    }
                    Object type = get(src, "type");
                    if ("text".equals(type)) {
                        w.string(get(src, "data"));
                    } else if ("content".equals(type)) {
                        Object c = get(src, "content");
                        if (c instanceof String) {
                            w.string(c);
                        } else if (c instanceof List) {
                            for (Object item : list(c)) {
                                anyBlock(w, item, null);
                            }
                        } else {
                            w.bad();
                        }
                    } else {
                        w.bad();                          // base64, url, file and any other source
                    }
                    return;
                }
                case "search_result":
                    searchResult(w, b, true);
                    return;
                default:
                    w.bad();                              // image, image_url, input_audio, audio, video, file, ...
            }
        }

        static void anyBlock(Walk w, Object b, Object[] top) {
            if (b instanceof Map && map(b).get("type") instanceof String) {
                typedBlock(w, map(b), top);
            } else {
                converseBlock(w, b, top);
            }
        }

        /** Segments: the joined texts of the walks that yielded any, and the leg's unreadable flag. */
        static final class Segments {
            final List<String> list = new ArrayList<>();
            final List<Integer> sent = new ArrayList<>();
            boolean unreadable;

            void add(Walk w) {
                unreadable |= w.unreadable;
                if (w.pieces.isEmpty()) {
                    return;
                }
                StringBuilder b = new StringBuilder();
                int n = 0;
                for (Piece p : w.pieces) {
                    if (b.length() > 0) {
                        b.append('\n');
                        n++;
                    }
                    b.append(p.text);
                    n += p.sent;
                }
                list.add(b.toString());
                sent.add(n);
            }

            void addAll(Segments other) {
                list.addAll(other.list);
                sent.addAll(other.sent);
                unreadable |= other.unreadable;
            }

            void one(java.util.function.Consumer<Walk> fill) {
                Walk w = new Walk();
                fill.accept(w);
                add(w);
            }
        }

        /** Every message but the assistant's, one segment each. */
        private static void walkMessages(Segments s, Object messages) {
            if (!(messages instanceof List)) {
                s.unreadable = true;
                return;
            }
            for (Object m : list(messages)) {
                if (!(m instanceof Map)) {
                    s.unreadable = true;
                    continue;
                }
                if ("assistant".equals(get(m, "role"))) {
                    continue;
                }
                Walk w = new Walk();
                if (given(m, "name")) {                   // a chat-completions participant name
                    w.string(get(m, "name"));
                }
                Object content = get(m, "content");
                if (content instanceof String) {
                    w.string(content);
                } else if (content instanceof List) {
                    for (Object b : list(content)) {
                        anyBlock(w, b, null);
                    }
                } else {
                    w.bad();
                }
                s.add(w);
            }
        }

        /** A system prompt: a string, or blocks (an untyped one is a SystemContentBlock union). */
        private static void walkSystem(Segments s, Object system) {
            if (system == null) {
                return;
            }
            Walk w = new Walk();
            if (system instanceof String) {
                w.string(system);
            } else if (system instanceof List) {
                for (Object b : list(system)) {
                    if (b instanceof Map && !(get(b, "type") instanceof String) && !onlyMembers(b, SYSTEM_BLOCK)) {
                        w.bad();
                    }
                    anyBlock(w, b, null);
                }
            } else {
                w.bad();
            }
            s.add(w);
        }

        /** Converse and ConverseStream: system, prompt variables (by name), then every message but the assistant's. */
        static PromptWalk converseRequest(Object body) {
            Segments s = new Segments();
            walkSystem(s, get(body, "system"));
            Object pv = get(body, "promptVariables");
            if (pv != null) {
                if (!(pv instanceof Map)) {
                    s.unreadable = true;
                } else {
                    List<String> names = new ArrayList<>();
                    for (Object k : map(pv).keySet()) {
                        names.add(String.valueOf(k));
                    }
                    names.sort(AirsText::compareCodePoints);
                    for (String name : names) {
                        Object v = map(pv).get(name);
                        s.one(w -> {
                            if (v instanceof Map && map(v).size() == 1 && map(v).containsKey("text")) {
                                w.string(map(v).get("text"));
                            } else {
                                w.bad();
                            }
                        });
                    }
                }
            }
            if (has(body, "messages")) {
                walkMessages(s, get(body, "messages"));
            }
            return new PromptWalk("converse", s.list, s.sent, s.unreadable, null);
        }

        // The binary sweep leaves out what walkers skip on purpose: the skip-listed members, redacted reasoning,
        // and (in requests) the turns that are not walked.
        static final Set<String> SKIP_LISTED = Set.of("redactedContent", "toolUseId", "type", "status", "signature",
            "qualifiers", "format", "citations", "cache_control", "id", "tool_use_id", "is_error");

        /** True when a string the sweep looks at holds a binary run or starts with a data URI. */
        static boolean swept(Object value, boolean request) {
            if (value instanceof String) {
                return AirsText.readForAirs(value, false).unreadable();
            }
            if (value instanceof Map) {
                if ("redacted_thinking".equals(get(value, "type"))) {
                    return false;
                }
                Object role = get(value, "role");
                if (request && ("assistant".equals(role) || "CHATBOT".equals(role))) {
                    return false;
                }
                for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
                    if (!SKIP_LISTED.contains(e.getKey()) && swept(e.getValue(), request)) {
                        return true;
                    }
                }
                return false;
            }
            if (value instanceof List) {
                for (Object item : list(value)) {
                    if (swept(item, request)) {
                        return true;
                    }
                }
            }
            return false;
        }

        static final Set<String> IMAGES = Set.of("image", "images", "inputImage", "conditionImage", "maskImage",
                                                 "referenceImage", "sourceImage", "video");

        static boolean present(Object v) {
            if (v == null) {
                return false;
            }
            if (v instanceof String) {
                return !((String) v).isEmpty();
            }
            if (v instanceof List) {
                return !((List<?>) v).isEmpty();
            }
            if (v instanceof Map) {
                return !((Map<?, ?>) v).isEmpty();
            }
            return true;
        }

        private static List<String> sortedKeys(Map<?, ?> m) {
            List<String> keys = new ArrayList<>();
            for (Object k : m.keySet()) {
                keys.add(String.valueOf(k));
            }
            keys.sort(AirsText::compareCodePoints);
            return keys;
        }

        /** Image and video generation (a taskType): members in name order, list items in order. */
        private static void taskWalk(Segments s, Object node) {
            if (node instanceof Map) {
                for (String k : sortedKeys((Map<?, ?>) node)) {
                    Object v = map(node).get(k);
                    if (("text".equals(k) || "negativeText".equals(k) || "maskPrompt".equals(k)) && v instanceof String) {
                        s.one(w -> w.string(v));
                    } else if (IMAGES.contains(k)) {
                        if (present(v)) {
                            s.unreadable = true;
                        }
                    } else {
                        taskWalk(s, v);
                    }
                }
            } else if (node instanceof List) {
                for (Object item : list(node)) {
                    taskWalk(s, item);
                }
            }
        }

        /** The Messages-API and chat-completions dialects: the top-level system, then every message. */
        private static void messagesWalk(Segments s, Map<String, Object> body) {
            walkSystem(s, body.get("system"));
            walkMessages(s, body.get("messages"));
        }

        /** A body with a message string: preamble, documents, the history but the model's turns, tool results. */
        private static void messageWalk(Segments s, Map<String, Object> body) {
            if (body.containsKey("preamble")) {
                s.one(w -> w.string(body.get("preamble")));
            }
            Map<String, Object> b = body;
            for (String key : new String[] {"documents", "chat_history", "tool_results"}) {
                if (b.get(key) != null && !(b.get(key) instanceof List)) {
                    s.unreadable = true;
                    b = new LinkedHashMap<>(b);
                    b.put(key, new ArrayList<>());
                }
            }
            for (Object item : listOrEmpty(b.get("documents"))) {
                s.one(w -> w.json(item));
            }
            for (Object turn : listOrEmpty(b.get("chat_history"))) {
                if (!(turn instanceof Map)) {
                    s.unreadable = true;
                    continue;
                }
                if ("CHATBOT".equals(get(turn, "role"))) {
                    continue;
                }
                Walk w = new Walk();
                if (given(turn, "message")) {
                    w.string(get(turn, "message"));
                }
                if (has(turn, "tool_results")) {
                    w.json(get(turn, "tool_results"));
                }
                s.add(w);
            }
            for (Object item : listOrEmpty(b.get("tool_results"))) {
                s.one(w -> w.json(item));
            }
            Map<String, Object> last = b;
            s.one(w -> w.string(last.get("message")));
        }

        private static List<Object> listOrEmpty(Object v) {
            return v instanceof List ? list(v) : List.of();
        }

        /**
         * The items of a member that must be a list when it holds anything: a list is itself; an empty value (null,
         * false, 0, "", {}) holds nothing; any other value runs bad (it is unreadable) and holds nothing.
         */
        static List<Object> listed(Object v, Runnable bad) {
            if (v instanceof List) {
                return list(v);
            }
            if (!falsy(v)) {
                bad.run();
            }
            return List.of();
        }

        private static List<Object> items(Walk w, Object v) {
            return listed(v, w::bad);
        }

        private static List<Object> items(Segments s, Object v) {
            return listed(v, () -> s.unreadable = true);
        }

        static boolean falsy(Object v) {
            return v == null || Boolean.FALSE.equals(v) || !present(v)
                   || (v instanceof Number && Json.isZero((Number) v));
        }

        /** Embedding requests: texts; inputs, objects by their content parts and strings as themselves. */
        private static void embedWalk(Segments s, Map<String, Object> body) {
            for (Object t : items(s, body.get("texts"))) {
                s.one(w -> w.string(t));
            }
            for (Object inp : items(s, body.get("inputs"))) {
                Walk w = new Walk();
                if (inp instanceof String) {
                    w.string(inp);
                } else {
                    Object content = inp instanceof Map ? get(inp, "content") : null;
                    if (!(content instanceof List)) {
                        w.bad();
                    }
                    for (Object part : listOrEmpty(content)) {
                        anyBlock(w, part, null);
                    }
                }
                s.add(w);
            }
            if (present(body.get("images"))) {
                s.unreadable = true;
            }
        }

        /** Bodies with an inputText: the text, and an image beside it is unreadable. */
        private static void inputTextWalk(Segments s, Map<String, Object> body) {
            s.one(w -> w.string(body.get("inputText")));
            if (present(body.get("inputImage"))) {
                s.unreadable = true;
            }
        }

        /** Text-completion bodies: prompt, then every other string member whose name ends in "prompt". */
        private static void promptWalk(Segments s, Map<String, Object> body) {
            s.one(w -> w.string(body.get("prompt")));
            for (String name : sortedKeys(body)) {
                Object v = body.get(name);
                if (!"prompt".equals(name) && name.endsWith("prompt") && v instanceof String) {
                    s.one(w -> w.string(v));
                }
            }
            for (String k : new String[] {"images", "image", "init_image", "mask"}) {
                if (present(body.get(k))) {
                    s.unreadable = true;
                }
            }
        }

        private interface Dialect {
            boolean test(Map<String, Object> body);

            void walk(Segments s, Map<String, Object> body);
        }

        private static final String[] REQUEST_NAMES = {"task", "messages", "message", "texts", "input-text", "prompt"};
        private static final Dialect[] REQUEST_DIALECTS = {
            new Dialect() {
                public boolean test(Map<String, Object> b) {
                    return b.get("taskType") instanceof String;
                }

                public void walk(Segments s, Map<String, Object> b) {
                    taskWalk(s, b);
                }
            },
            new Dialect() {
                public boolean test(Map<String, Object> b) {
                    return b.get("messages") instanceof List;
                }

                public void walk(Segments s, Map<String, Object> b) {
                    messagesWalk(s, b);
                }
            },
            new Dialect() {
                public boolean test(Map<String, Object> b) {
                    return b.get("message") instanceof String;
                }

                public void walk(Segments s, Map<String, Object> b) {
                    messageWalk(s, b);
                }
            },
            new Dialect() {
                public boolean test(Map<String, Object> b) {
                    return b.get("texts") instanceof List || b.get("inputs") instanceof List;
                }

                public void walk(Segments s, Map<String, Object> b) {
                    embedWalk(s, b);
                }
            },
            new Dialect() {
                public boolean test(Map<String, Object> b) {
                    return b.get("inputText") instanceof String;
                }

                public void walk(Segments s, Map<String, Object> b) {
                    inputTextWalk(s, b);
                }
            },
            new Dialect() {
                public boolean test(Map<String, Object> b) {
                    return b.get("prompt") instanceof String;
                }

                public void walk(Segments s, Map<String, Object> b) {
                    promptWalk(s, b);
                }
            },
        };

        /**
         * An InvokeModel body (or StartAsyncInvoke modelInput): every dialect whose test holds is walked and their
         * segments joined; when none yields a segment or anything unreadable, the fallback gives the raw reading.
         */
        static PromptWalk invokeRequest(Map<String, Object> body, java.util.function.Supplier<PromptWalk> fallback) {
            Segments s = new Segments();
            List<String> names = new ArrayList<>();
            for (int i = 0; i < REQUEST_DIALECTS.length; i++) {
                if (REQUEST_DIALECTS[i].test(body)) {
                    Segments part = new Segments();
                    REQUEST_DIALECTS[i].walk(part, body);
                    if (!part.list.isEmpty() || part.unreadable) {
                        names.add(REQUEST_NAMES[i]);
                        s.addAll(part);
                    }
                }
            }
            if (names.isEmpty()) {
                return fallback.get();
            }
            return new PromptWalk(String.join("+", names), s.list, s.sent, s.unreadable || swept(body, true), null);
        }

        /** The raw reading of a body no dialect matched: one segment, plus the sweep when it parses as JSON. */
        static PromptWalk rawRequest(byte[] raw, Object parsed, boolean request) {
            AirsText.Reading r = AirsText.readForAirs(raw, false);
            boolean unreadable = r.unreadable();
            if (parsed != Json.NOT_JSON && swept(parsed, request)) {
                unreadable = true;
            }
            List<String> segments = new ArrayList<>();
            List<Integer> sent = new ArrayList<>();
            if (r.text() != null && !blank(r.text())) {
                segments.add(r.text());
                String original = AirsText.utf8OrNull(raw);
                sent.add(original == null ? cpLength(r.text()) : Math.min(cpLength(original), cpLength(r.text())));
            }
            return new PromptWalk("raw", segments, sent, unreadable, null);
        }

        /** An InvokeModel request body, as bytes. */
        @SuppressWarnings("unchecked")
        static PromptWalk invokeRequestBytes(byte[] raw) {
            String text = AirsText.utf8OrNull(raw);
            if (text == null) {
                return PromptWalk.unreadable("raw");      // not UTF-8: unreadable, nothing is sent
            }
            Object parsed = Json.parse(text);
            if (!(parsed instanceof Map)) {
                return rawRequest(raw, parsed, true);
            }
            return invokeRequest((Map<String, Object>) parsed, () -> rawRequest(raw, parsed, true));
        }

        /** StartAsyncInvoke: its modelInput as an InvokeModel body; the raw reading is our own JSON of it. */
        @SuppressWarnings("unchecked")
        static PromptWalk startAsyncInvoke(Object modelInput) {
            java.util.function.Supplier<PromptWalk> fallback = () -> {
                AirsText.Reading r = AirsText.readForAirs(modelInput, true);
                List<String> segments = new ArrayList<>();
                List<Integer> sent = new ArrayList<>();
                if (r.text() != null && !blank(r.text())) {
                    segments.add(r.text());
                    sent.add(cpLength(r.text()));
                }
                return new PromptWalk("raw", segments, sent, r.unreadable(), null);
            };
            return modelInput instanceof Map ? invokeRequest((Map<String, Object>) modelInput, fallback)
                                             : fallback.get();
        }

        /** The prompt walk of an operation, from plain values: a Converse body, or a raw InvokeModel body. */
        static PromptWalk prompt(String operation, Object body, String raw) {
            switch (operation) {
                case "Converse":
                case "ConverseStream":
                    return converseRequest(body);
                case "InvokeModel":
                case "InvokeModelWithResponseStream":
                    return invokeRequestBytes(raw == null ? new byte[0] : raw.getBytes(StandardCharsets.UTF_8));
                case "StartAsyncInvoke":
                    return startAsyncInvoke(get(body, "modelInput"));
                case "InvokeModelWithBidirectionalStream":
                    return PromptWalk.skip("operation");
                default:
                    return PromptWalk.skip("untouched");
            }
        }

        /** The prompt walk of an SDK request. */
        static PromptWalk promptOf(SdkRequest request) {
            if (request instanceof ConverseRequest || request instanceof ConverseStreamRequest) {
                return converseRequest(Plain.of(request));
            }
            if (request instanceof InvokeModelRequest) {
                SdkBytes body = ((InvokeModelRequest) request).body();
                return invokeRequestBytes(body == null ? new byte[0] : body.asByteArrayUnsafe());
            }
            if (request instanceof InvokeModelWithResponseStreamRequest) {
                SdkBytes body = ((InvokeModelWithResponseStreamRequest) request).body();
                return invokeRequestBytes(body == null ? new byte[0] : body.asByteArrayUnsafe());
            }
            if (request instanceof StartAsyncInvokeRequest) {
                Document input = ((StartAsyncInvokeRequest) request).modelInput();
                return startAsyncInvoke(input == null ? null : Plain.of(input));
            }
            return PromptWalk.skip("untouched");
        }

        // ------------------------------------------------------------------ replies

        private static ReplyWalk pieces(String dialect, Walk w, boolean extraUnreadable, Object body) {
            return new ReplyWalk(dialect, w.pieces, w.unreadable || extraUnreadable, null, w.calls, body,
                                 copiesOf(dialect, body));
        }

        /**
         * The members of a reply that hold another copy of its text, by name: token lists with each token's
         * probability (a choice's logprobs, a generation's token likelihoods, a completion's tokens), an audio
         * transcript (a message's audio), the spans a text reply cites and the conversation it repeats (citations,
         * chat_history), a guardrail's trace of what it matched and of the model's output, and the model's own
         * members a Converse caller asked for. Masking cannot rewrite them, so a reply that holds one is withheld
         * rather than masked, whether or not the copy holds the sensitive text. A member that is null or empty holds
         * nothing.
         */
        static List<String> copiesOf(String dialect, Object body) {
            List<String> found = new ArrayList<>();
            if (!(body instanceof Map) || dialect == null) {
                return found;
            }
            if ("converse".equals(dialect)) {
                copy(found, List.of(body), "additionalModelResponseFields", "additionalModelResponseFields");
                copy(found, Collections.singletonList(get(body, "trace")), "guardrail", "trace.guardrail");
                return found;
            }
            copy(found, Collections.singletonList(get(body, "amazon-bedrock-trace")), "guardrail",
                 "amazon-bedrock-trace.guardrail");
            switch (dialect) {
                case "choices":
                    copy(found, objects(get(body, "choices"), null), "logprobs", "choices[].logprobs");
                    copy(found, objects(get(body, "choices"), "message"), "audio", "choices[].message.audio");
                    break;
                case "generations":
                    copy(found, objects(get(body, "generations"), null), "token_likelihoods",
                         "generations[].token_likelihoods");
                    break;
                case "completions":
                    copy(found, objects(get(body, "completions"), "data"), "tokens", "completions[].data.tokens");
                    break;
                case "text":
                    copy(found, List.of(body), "citations", "citations");
                    copy(found, List.of(body), "chat_history", "chat_history");
                    break;
                default:
                    break;
            }
            return found;
        }

        /** Adds name when one of the containers holds member, not null or empty. */
        private static void copy(List<String> found, List<Object> containers, String member, String name) {
            if (found.contains(name)) {
                return;
            }
            for (Object c : containers) {
                if (present(get(c, member))) {
                    found.add(name);
                    return;
                }
            }
        }

        /** The objects of a list (each one's member, when one is named); anything else is left out. */
        private static List<Object> objects(Object items, String member) {
            List<Object> out = new ArrayList<>();
            if (items instanceof List) {
                for (Object item : list(items)) {
                    if (item instanceof Map) {
                        out.add(member == null ? item : get(item, member));
                    }
                }
            }
            return out;
        }

        /** A non-empty list of objects that each hold one of these members. */
        private static boolean allHold(Object items, String... names) {
            if (!(items instanceof List) || list(items).isEmpty()) {
                return false;
            }
            for (Object i : list(items)) {
                if (!(i instanceof Map)) {
                    return false;
                }
                boolean any = false;
                for (String n : names) {
                    any |= map(i).containsKey(n);
                }
                if (!any) {
                    return false;
                }
            }
            return true;
        }

        /**
         * Every string a value holds, each read as reply text: an object's members in name order, a list's items in
         * order. Member names, numbers, true, false and null hold no text. A value nested more than MAX_DEPTH levels
         * deep is unreadable. The walk keeps its own stack, so no nesting can exhaust the thread's.
         */
        static void stringsHeld(Walk w, Object value) {
            List<Iterator<?>> stack = new ArrayList<>();
            stack.add(Collections.singletonList(value).iterator());
            while (!stack.isEmpty()) {
                Iterator<?> top = stack.get(stack.size() - 1);
                if (!top.hasNext()) {
                    stack.remove(stack.size() - 1);
                    continue;
                }
                if (stack.size() - 1 > AirsText.MAX_DEPTH) {
                    w.bad();
                    return;
                }
                Object node = top.next();
                if (node instanceof String) {
                    w.value(node);
                } else if (node instanceof Map) {
                    List<Object> values = new ArrayList<>();
                    for (Object k : new TreeMap<>(map(node)).keySet()) {
                        values.add(map(node).get(k));
                    }
                    stack.add(values.iterator());
                } else if (node instanceof List) {
                    stack.add(list(node).iterator());
                }
            }
        }

        /**
         * A message's audio (Chat Completions style): its transcript is reply text; its data, the audio itself, cannot
         * be read as text, like other binary content.
         */
        private static void audio(Walk w, Object audio) {
            if (audio == null) {
                return;
            }
            if (!(audio instanceof Map)) {
                w.bad();
                return;
            }
            if (given(audio, "transcript")) {
                w.string(get(audio, "transcript"));
            }
            if (present(get(audio, "data"))) {
                w.bad();
            }
        }

        /** A chat-completions function call (tool_calls[].function, function_call): name, then the arguments. */
        private static void function(Walk w, Object fn) {
            if (given(fn, "name")) {
                w.string(get(fn, "name"));
            }
            if (given(fn, "arguments")) {
                w.value(get(fn, "arguments"));
            }
            w.call(get(fn, "name"), get(fn, "arguments"), true);
        }

        private static void choice(Walk w, Object ch, int i) {
            if (!(ch instanceof Map)) {
                w.bad();
                return;
            }
            Object[] base = {"choices", i};
            Object msg = get(ch, "message");
            if (msg instanceof Map) {
                Object c = get(msg, "content");
                if (c instanceof String) {
                    w.string(c, path(base, "message", "content"));
                } else if (c instanceof List) {
                    for (Object part : list(c)) {
                        anyBlock(w, part, null);
                    }
                } else if (c != null) {                   // null is the same as absent
                    w.bad();
                }
                for (String k : new String[] {"reasoning_content", "reasoning", "refusal"}) {
                    if (get(msg, k) != null) {
                        w.value(get(msg, k));
                    }
                }
                audio(w, get(msg, "audio"));
                for (Object tc : items(w, get(msg, "tool_calls"))) {
                    Object fn = get(tc, "function");
                    if (fn instanceof Map) {
                        function(w, fn);
                    } else {
                        w.bad();
                    }
                }
                if (get(msg, "function_call") != null) {
                    if (get(msg, "function_call") instanceof Map) {
                        function(w, get(msg, "function_call"));
                    } else {
                        w.bad();
                    }
                }
                for (Object a : items(w, get(msg, "annotations"))) {
                    Object cite = get(a, "url_citation");
                    if (!(cite instanceof Map)) {
                        w.bad();
                        continue;
                    }
                    for (String k : new String[] {"title", "url"}) {
                        if (given(cite, k)) {
                            w.string(get(cite, k));
                        }
                    }
                }
            } else if (msg != null) {
                w.bad();
            }
            if (given(ch, "text")) {
                w.string(get(ch, "text"), path(base, "text"));
            }
        }

        /** An InvokeModel reply body (parsed); the first matching dialect decides. */
        @SuppressWarnings("unchecked")
        static ReplyWalk invokeReplyTree(Object parsed, byte[] raw) {
            if (!(parsed instanceof Map)) {
                return rawReply(raw, parsed);
            }
            Map<String, Object> body = (Map<String, Object>) parsed;
            Walk w = new Walk(new ArrayList<>());
            if (body.get("images") instanceof List && !list(body.get("images")).isEmpty()) {
                return new ReplyWalk("image", List.of(), true, null, List.of(), body);
            }
            if (body.containsKey("embedding") || body.containsKey("embeddings") || body.containsKey("embeddingsByType")) {
                return ReplyWalk.skip("embedding");
            }
            boolean sweep = swept(body, false);
            if (body.get("choices") instanceof List) {
                List<Object> choices = list(body.get("choices"));
                for (int i = 0; i < choices.size(); i++) {
                    choice(w, choices.get(i), i);
                }
                return pieces("choices", w, sweep, body);
            }
            if (body.get("content") instanceof List) {
                List<Object> content = list(body.get("content"));
                for (int i = 0; i < content.size(); i++) {
                    anyBlock(w, content.get(i), new Object[] {"content", i});
                }
                return pieces("content", w, sweep, body);
            }
            Object out = body.get("output");
            if (out instanceof Map && get(out, "message") instanceof Map
                && get(get(out, "message"), "content") instanceof List) {
                List<Object> content = list(get(get(out, "message"), "content"));
                for (int i = 0; i < content.size(); i++) {
                    anyBlock(w, content.get(i), new Object[] {"output", "message", "content", i});
                }
                return pieces("output", w, sweep, body);
            }
            if (body.get("results") instanceof List && allHold(body.get("results"), "relevance_score", "relevanceScore")) {
                return ReplyWalk.skip("rerank");
            }
            if (body.get("results") instanceof List && allHold(body.get("results"), "outputText")) {
                each(w, body, "results", "outputText");
                return pieces("results", w, sweep, body);
            }
            if (body.get("generation") instanceof String) {
                w.string(body.get("generation"), new Object[] {"generation"});
                return pieces("generation", w, sweep, body);
            }
            if (body.get("outputs") instanceof List) {
                each(w, body, "outputs", "text");
                return pieces("outputs", w, sweep, body);
            }
            if (body.get("generations") instanceof List) {
                each(w, body, "generations", "text");
                return pieces("generations", w, sweep, body);
            }
            if (body.get("text") instanceof String || body.get("tool_calls") instanceof List) {
                if (body.get("text") instanceof String) {
                    w.string(body.get("text"), new Object[] {"text"});
                }
                for (Object tc : items(w, body.get("tool_calls"))) {
                    if (!(tc instanceof Map)) {
                        w.bad();
                        continue;
                    }
                    if (given(tc, "name")) {
                        w.string(get(tc, "name"));
                    }
                    if (has(tc, "parameters")) {
                        w.json(get(tc, "parameters"));
                    }
                    w.call(get(tc, "name"), get(tc, "parameters"), false);
                }
                if (given(body, "search_queries")) {          // the queries the model wrote
                    stringsHeld(w, body.get("search_queries"));
                }
                return pieces("text", w, sweep, body);
            }
            if (body.get("completions") instanceof List) {
                List<Object> items = list(body.get("completions"));
                for (int i = 0; i < items.size(); i++) {
                    Object data = get(items.get(i), "data");
                    if (data instanceof Map) {
                        w.string(get(data, "text"), new Object[] {"completions", i, "data", "text"});
                    } else {
                        w.bad();
                    }
                }
                return pieces("completions", w, sweep, body);
            }
            if (body.get("completion") instanceof String) {
                w.string(body.get("completion"), new Object[] {"completion"});
                return pieces("completion", w, sweep, body);
            }
            return rawReply(raw, parsed);
        }

        private static void each(Walk w, Map<String, Object> body, String key, String member) {
            List<Object> items = list(body.get(key));
            for (int i = 0; i < items.size(); i++) {
                Object item = items.get(i);
                if (item instanceof Map) {
                    w.string(get(item, member), new Object[] {key, i, member});
                } else {
                    w.bad();
                }
            }
        }

        private static ReplyWalk rawReply(byte[] raw, Object parsed) {
            PromptWalk r = rawRequest(raw, parsed, false);
            List<Piece> pieces = new ArrayList<>();
            for (int i = 0; i < r.segments.size(); i++) {
                pieces.add(new Piece(r.segments.get(i), false, null, r.sent.get(i), null));
            }
            return new ReplyWalk("raw", pieces, r.unreadable, null, List.of(), null);
        }

        /** An InvokeModel reply, as bytes. */
        static ReplyWalk invokeReplyBytes(byte[] raw) {
            String text = AirsText.utf8OrNull(raw);
            if (text == null) {
                return ReplyWalk.unreadable("raw");
            }
            return invokeReplyTree(Json.parse(text), raw);
        }

        /**
         * A Converse reply: the content blocks of its message, then the strings of additionalModelResponseFields (the
         * model's own members the caller asked for); a top-level text block can take a masked copy.
         */
        static ReplyWalk converseReply(Object body) {
            Walk w = new Walk(new ArrayList<>());
            Object out = get(body, "output");
            Object msg = out instanceof Map ? get(out, "message") : null;
            Object content = msg instanceof Map ? get(msg, "content") : null;
            if (content instanceof List) {
                List<Object> blocks = list(content);
                for (int i = 0; i < blocks.size(); i++) {
                    anyBlock(w, blocks.get(i), new Object[] {"output", "message", "content", i});
                }
            }
            if (given(body, "additionalModelResponseFields")) {
                stringsHeld(w, get(body, "additionalModelResponseFields"));
            }
            return pieces("converse", w, false, body);
        }

        /** The reply walk of an operation, from plain values. */
        static ReplyWalk reply(String operation, Object body, String raw) {
            switch (operation) {
                case "ConverseStream":
                case "InvokeModelWithResponseStream":
                    return ReplyWalk.skip("stream");      // a stream is assembled from its events (StreamCollector)
                case "StartAsyncInvoke":
                    return ReplyWalk.skip("no-response");
                case "InvokeModelWithBidirectionalStream":
                    return ReplyWalk.skip("operation");
                case "Converse":
                    return converseReply(body);
                default:
                    return invokeReplyBytes(raw == null ? new byte[0] : raw.getBytes(StandardCharsets.UTF_8));
            }
        }

        static ReplyWalk replyOf(SdkResponse response) {
            if (response instanceof ConverseResponse) {
                return converseReply(Plain.of(response));
            }
            SdkBytes body = ((InvokeModelResponse) response).body();
            return invokeReplyBytes(body == null ? new byte[0] : body.asByteArrayUnsafe());
        }

        /** Sets a string at a path of a parsed body (maps by member, lists by index). */
        static boolean setPath(Object root, Object[] path, String value) {
            Object node = root;
            for (int i = 0; i < path.length - 1; i++) {
                node = step(node, path[i]);
                if (node == null) {
                    return false;
                }
            }
            Object last = path[path.length - 1];
            if (node instanceof Map && last instanceof String && map(node).get(last) instanceof String) {
                map(node).put((String) last, value);
                return true;
            }
            if (node instanceof List && last instanceof Integer && list(node).get((Integer) last) instanceof String) {
                list(node).set((Integer) last, value);
                return true;
            }
            return false;
        }

        private static Object step(Object node, Object key) {
            if (node instanceof Map && key instanceof String) {
                return map(node).get(key);
            }
            if (node instanceof List && key instanceof Integer) {
                int i = (Integer) key;
                return i >= 0 && i < list(node).size() ? list(node).get(i) : null;
            }
            return null;
        }
    }

    /**
     * SDK model objects in their wire shape: every member by its wire name, unset lists and maps left out,
     * documents as plain values, blobs as byte arrays. A union that holds a member this SDK version does not
     * know (or none) gets a marker member, so the closed walkers see it as unreadable.
     */
    static final class Plain {
        static final String UNKNOWN_MEMBER = "memberUnknownToThisRelease";
        private static final Object ABSENT = new Object();
        private static final ClassValue<java.lang.reflect.Method> UNION_TYPE = new ClassValue<>() {
            @Override
            protected java.lang.reflect.Method computeValue(Class<?> c) {
                try {
                    java.lang.reflect.Method m = c.getMethod("type");
                    Class<?> r = m.getReturnType();
                    if (r.isEnum() && r.getDeclaringClass() == c) {
                        for (Object k : r.getEnumConstants()) {
                            if ("UNKNOWN_TO_SDK_VERSION".equals(((Enum<?>) k).name())) {
                                return m;
                            }
                        }
                    }
                } catch (NoSuchMethodException | SecurityException e) {
                    return null;
                }
                return null;
            }
        };

        private Plain() {
        }

        static Object of(Object value) {
            Object v = of(value, 0);
            return v == ABSENT ? null : v;
        }

        private static Object of(Object v, int depth) {
            if (depth > 600) {
                throw new IllegalStateException("nested too deeply");
            }
            if (v == null) {
                return null;
            }
            if (v instanceof SdkAutoConstructList || v instanceof SdkAutoConstructMap) {
                return ABSENT;
            }
            if (v instanceof String || v instanceof Boolean) {
                return v;
            }
            if (v instanceof SdkNumber) {
                return new Json.JsonNumber(((SdkNumber) v).stringValue());
            }
            if (v instanceof Number) {
                return v;
            }
            if (v instanceof SdkBytes) {
                return ((SdkBytes) v).asByteArray();
            }
            if (v instanceof Document) {
                return document((Document) v, depth);
            }
            if (v instanceof SdkPojo) {
                Map<String, Object> out = new LinkedHashMap<>();
                for (SdkField<?> f : ((SdkPojo) v).sdkFields()) {
                    Object value = f.getValueOrDefault(v);
                    if (value == null) {
                        continue;
                    }
                    Object p = of(value, depth + 1);
                    if (p != ABSENT) {
                        out.put(f.locationName(), p);
                    }
                }
                java.lang.reflect.Method type = UNION_TYPE.get(v.getClass());
                if (type != null) {
                    try {
                        Object t = type.invoke(v);
                        if (t != null && "UNKNOWN_TO_SDK_VERSION".equals(((Enum<?>) t).name())) {
                            out.put(UNKNOWN_MEMBER, Boolean.TRUE);
                        }
                    } catch (ReflectiveOperationException e) {
                        out.put(UNKNOWN_MEMBER, Boolean.TRUE);
                    }
                }
                return out;
            }
            if (v instanceof List) {
                List<Object> out = new ArrayList<>();
                for (Object item : (List<?>) v) {
                    Object p = of(item, depth + 1);
                    out.add(p == ABSENT ? null : p);
                }
                return out;
            }
            if (v instanceof Map) {
                Map<String, Object> out = new LinkedHashMap<>();
                for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                    Object p = of(e.getValue(), depth + 1);
                    out.put(String.valueOf(e.getKey()), p == ABSENT ? null : p);
                }
                return out;
            }
            if (v instanceof Instant) {
                return v.toString();
            }
            return String.valueOf(v);
        }

        static Object document(Document d, int depth) {
            if (depth > 600) {
                throw new IllegalStateException("nested too deeply");
            }
            if (d == null || d.isNull()) {
                return null;
            }
            if (d.isString()) {
                return d.asString();
            }
            if (d.isBoolean()) {
                return d.asBoolean();
            }
            if (d.isNumber()) {
                return new Json.JsonNumber(d.asNumber().stringValue());
            }
            if (d.isList()) {
                List<Object> out = new ArrayList<>();
                for (Document item : d.asList()) {
                    out.add(document(item, depth + 1));
                }
                return out;
            }
            if (d.isMap()) {
                Map<String, Object> out = new LinkedHashMap<>();
                for (Map.Entry<String, Document> e : d.asMap().entrySet()) {
                    out.put(e.getKey(), document(e.getValue(), depth + 1));
                }
                return out;
            }
            return null;
        }
    }

    // ----------------------------------------------------------------------
    // streamed replies: the event stream is read as it passes, the reply assembled, then scanned
    // ----------------------------------------------------------------------

    /** Decodes AWS event-stream frames from the body's bytes, however the bytes are split. */
    static final class FrameDecoder {
        interface Sink {
            void frame(Map<String, String> headers, byte[] payload, byte[] raw);
        }

        private static final int MAX_FRAME = 24 * 1024 * 1024;
        private byte[] buf = new byte[1024];
        private int len;

        void feed(ByteBuffer bytes, Sink sink) {
            int n = bytes.remaining();
            if (len + n > buf.length) {
                buf = Arrays.copyOf(buf, Math.max(buf.length * 2, len + n));
            }
            bytes.get(buf, len, n);
            len += n;
            int pos = 0;
            try {
                while (len - pos >= 12) {
                    int total = intAt(pos);
                    int headers = intAt(pos + 4);
                    if (total < 16 || total > MAX_FRAME || headers < 0 || headers > total - 16) {
                        throw new IllegalStateException("not an event-stream frame");
                    }
                    if (len - pos < total) {
                        break;
                    }
                    Map<String, String> h = headers(pos + 12, headers);
                    byte[] payload = Arrays.copyOfRange(buf, pos + 12 + headers, pos + total - 4);
                    byte[] raw = Arrays.copyOfRange(buf, pos, pos + total);
                    pos += total;
                    sink.frame(h, payload, raw);
                }
            } finally {
                if (pos > 0) {
                    System.arraycopy(buf, pos, buf, 0, len - pos);
                    len -= pos;
                }
            }
        }

        /** The bytes not yet decoded (an incomplete or unreadable frame), handed over and forgotten. */
        byte[] drain() {
            byte[] rest = Arrays.copyOf(buf, len);
            len = 0;
            return rest;
        }

        private int intAt(int i) {
            return ((buf[i] & 0xff) << 24) | ((buf[i + 1] & 0xff) << 16) | ((buf[i + 2] & 0xff) << 8) | (buf[i + 3] & 0xff);
        }

        private int shortAt(int i) {
            return ((buf[i] & 0xff) << 8) | (buf[i + 1] & 0xff);
        }

        private Map<String, String> headers(int start, int length) {
            Map<String, String> out = new LinkedHashMap<>();
            int i = start;
            int end = start + length;
            while (i < end) {
                int nameLen = buf[i] & 0xff;
                String name = new String(buf, i + 1, nameLen, StandardCharsets.UTF_8);
                i += 1 + nameLen;
                int type = buf[i++] & 0xff;
                String value = null;
                switch (type) {
                    case 0:
                    case 1:
                        break;
                    case 2:
                        i += 1;
                        break;
                    case 3:
                        i += 2;
                        break;
                    case 4:
                        i += 4;
                        break;
                    case 5:
                    case 8:
                        i += 8;
                        break;
                    case 9:
                        i += 16;
                        break;
                    case 6:
                    case 7: {
                        int n = shortAt(i);
                        if (type == 7) {
                            value = new String(buf, i + 2, n, StandardCharsets.UTF_8);
                        }
                        i += 2 + n;
                        break;
                    }
                    default:
                        throw new IllegalStateException("unknown header type " + type);
                }
                if (i > end) {
                    throw new IllegalStateException("header runs past its frame");
                }
                out.put(name, value);
            }
            return out;
        }

        /** An event frame with a JSON payload, as AWS writes them (the SDK checks both checksums). */
        static byte[] event(String type, Map<String, Object> payload) {
            ByteArrayOutputStream h = new ByteArrayOutputStream();
            String[][] headers = {{":message-type", "event"}, {":event-type", type}, {":content-type", "application/json"}};
            for (String[] kv : headers) {
                byte[] name = kv[0].getBytes(StandardCharsets.UTF_8);
                byte[] value = kv[1].getBytes(StandardCharsets.UTF_8);
                h.write(name.length);
                h.write(name, 0, name.length);
                h.write(7);
                h.write((value.length >> 8) & 0xff);
                h.write(value.length & 0xff);
                h.write(value, 0, value.length);
            }
            byte[] hb = h.toByteArray();
            byte[] body = Json.write(payload).getBytes(StandardCharsets.UTF_8);
            int total = 12 + hb.length + body.length + 4;
            ByteBuffer b = ByteBuffer.allocate(total);
            b.putInt(total);
            b.putInt(hb.length);
            java.util.zip.CRC32 prelude = new java.util.zip.CRC32();
            prelude.update(b.array(), 0, 8);
            b.putInt((int) prelude.getValue());
            b.put(hb);
            b.put(body);
            java.util.zip.CRC32 message = new java.util.zip.CRC32();
            message.update(b.array(), 0, total - 4);
            b.putInt((int) message.getValue());
            return b.array();
        }
    }

    /**
     * Collects a streamed reply frame by frame: ConverseStream events, or InvokeModelWithResponseStream chunks
     * (each a piece of the model's own streaming dialect), and says which frame reports completion. Never throws:
     * anything it cannot read makes the reply unreadable, which the leg then hands to the unscannable posture.
     */
    static final class StreamCollector {
        private final boolean converse;
        private final ConverseAssembler converseEvents = new ConverseAssembler();
        private final ChunkAssembler chunks = new ChunkAssembler();
        private boolean unreadable;

        StreamCollector(boolean converse) {
            this.converse = converse;
        }

        boolean converse() {
            return converse;
        }

        int maxIndex() {
            return converseEvents.maxIndex;
        }

        void markUnreadable() {
            unreadable = true;
        }

        /** One frame; true when it is the event that reports completion (and holding should start). */
        boolean frame(Map<String, String> headers, byte[] payload) {
            try {
                if (!"event".equals(headers.get(":message-type"))) {
                    return false;                         // errors and exceptions: the SDK raises them itself
                }
                String event = headers.get(":event-type");
                if ("initial-response".equals(event)) {
                    return false;
                }
                String text = AirsText.utf8OrNull(payload);
                Object body = text == null ? Json.NOT_JSON : Json.parse(text);
                if (!(body instanceof Map)) {
                    unreadable = true;
                    return false;
                }
                if (converse) {
                    return converseEvents.event(event, Walkers.map(body));
                }
                if ("chunk".equals(event)) {
                    return chunks.chunk(Walkers.map(body));
                }
                unreadable = true;
                return false;
            } catch (RuntimeException | StackOverflowError e) {
                unreadable = true;
                return false;
            }
        }

        /**
         * The assembled reply. A frame the collector could not take (an event of a type this release does not know, a
         * payload that is not an object, an assembly that failed, bytes that stopped reading as frames) makes it
         * unreadable and failed (its tool calls are unknown), and what was assembled is still read: under
         * onUnscannable=ALLOW the readable text is scanned rather than nothing.
         */
        Walkers.ReplyWalk walk() {
            Walkers.ReplyWalk w;
            if (converse) {
                Walkers.ReplyWalk c = Walkers.converseReply(converseEvents.reply());
                w = new Walkers.ReplyWalk("stream", c.pieces, c.unreadable || converseEvents.unreadable, null,
                                          c.toolCalls, null);
            } else {
                w = chunks.walk();
            }
            if (!unreadable) {
                return w;
            }
            return new Walkers.ReplyWalk("stream", w.pieces, true, null, w.toolCalls, null, true, List.of());
        }
    }

    /**
     * A member Bedrock adds to a model's stream chunk (invocation metrics, a guardrail's action, its trace), not
     * part of the reply the model wrote.
     */
    static boolean bedrockMember(String name) {
        return name.startsWith("amazon-bedrock-");
    }

    private static Integer integer(Object v) {
        if (v instanceof Json.JsonNumber && ((Json.JsonNumber) v).isInteger()) {
            String literal = ((Json.JsonNumber) v).literal;
            if (literal.length() > 11) {
                return null;                              // longer than any int ("-2147483648"); never parsed
            }
            try {
                return new BigInteger(literal).intValueExact();
            } catch (ArithmeticException e) {
                return null;
            }
        }
        if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte) {
            return ((Number) v).intValue();
        }
        return null;
    }

    /** Assembles Converse-shaped events into the reply a non-streamed call would have returned. */
    static final class ConverseAssembler {
        static final Set<String> EVENTS = Set.of("messageStart", "contentBlockStart", "contentBlockDelta",
                                                 "contentBlockStop", "messageStop", "metadata");
        /** The members of a reasoning delta. */
        private static final Set<String> REASONING_MEMBERS = Set.of("text", "redactedContent", "signature");
        private final TreeMap<Integer, StreamBlock> blocks = new TreeMap<>();
        /** The additionalModelResponseFields a ConverseStream messageStop event carries. */
        private final List<Object> fields = new ArrayList<>();
        boolean unreadable;
        int maxIndex = -1;

        private static final class StreamBlock {
            String kind;
            final StringBuilder text = new StringBuilder();
            final StringBuilder input = new StringBuilder();
            final List<Object> results = new ArrayList<>();
            final StringBuilder reasoning = new StringBuilder();
            final List<Object> citations = new ArrayList<>();
            Map<String, Object> start = new LinkedHashMap<>();
        }

        /** A ConverseStream event by its type; true when it reports completion. */
        boolean event(String type, Map<String, Object> payload) {
            if (type == null || !EVENTS.contains(type)) {
                unreadable = true;                        // an event this release does not know
                return false;
            }
            if ("contentBlockStart".equals(type)) {
                start(payload);
            } else if ("contentBlockDelta".equals(type)) {
                delta(payload);
            } else if ("messageStop".equals(type) && payload.get("additionalModelResponseFields") != null) {
                fields.add(payload.get("additionalModelResponseFields"));
            }
            return "messageStop".equals(type);
        }

        /** A Converse-shaped chunk (its members are event names); true when it reports completion. */
        boolean events(Map<String, Object> chunk) {
            boolean complete = false;
            for (Map.Entry<String, Object> e : chunk.entrySet()) {
                if (bedrockMember(e.getKey())) {
                    continue;
                }
                if (!EVENTS.contains(e.getKey())) {
                    unreadable = true;
                    continue;
                }
                if (!(e.getValue() instanceof Map)) {
                    if (!"messageStop".equals(e.getKey()) && !"metadata".equals(e.getKey())) {
                        unreadable = true;
                    }
                } else if ("contentBlockStart".equals(e.getKey())) {
                    start(Walkers.map(e.getValue()));
                } else if ("contentBlockDelta".equals(e.getKey())) {
                    delta(Walkers.map(e.getValue()));
                }
                complete |= "messageStop".equals(e.getKey());
            }
            return complete;
        }

        private StreamBlock block(Map<String, Object> payload) {
            Integer index = integer(payload.get("contentBlockIndex"));
            if (index == null) {
                unreadable = true;
                return null;
            }
            maxIndex = Math.max(maxIndex, index);
            return blocks.computeIfAbsent(index, k -> new StreamBlock());
        }

        private boolean kind(StreamBlock b, String kind) {
            if (b.kind == null || b.kind.equals(kind)) {
                b.kind = kind;
                return true;
            }
            unreadable = true;                            // two kinds of content in one block
            return false;
        }

        private void start(Map<String, Object> payload) {
            StreamBlock b = block(payload);
            if (b == null) {
                return;
            }
            Object start = payload.get("start");
            if (!(start instanceof Map) || Walkers.map(start).size() != 1) {
                unreadable = true;
                return;
            }
            Map.Entry<String, Object> only = Walkers.map(start).entrySet().iterator().next();
            String kind = only.getKey();
            if (("toolUse".equals(kind) || "toolResult".equals(kind)) && only.getValue() instanceof Map
                && kind(b, kind)) {
                b.start = Walkers.map(only.getValue());
            } else {
                b.kind = "unreadable";                    // an image, or a member this release does not know
                unreadable = true;
            }
        }

        private void delta(Map<String, Object> payload) {
            StreamBlock b = block(payload);
            if (b == null) {
                return;
            }
            Object delta = payload.get("delta");
            if (!(delta instanceof Map)) {
                unreadable = true;
                return;
            }
            for (Map.Entry<String, Object> e : Walkers.map(delta).entrySet()) {
                String kind = e.getKey();
                Object v = e.getValue();
                Object input = Walkers.get(v, "input");
                if ("text".equals(kind) && v instanceof String && kind(b, "text")) {
                    b.text.append((String) v);
                } else if ("toolUse".equals(kind) && v instanceof Map && (input == null || input instanceof String)
                           && kind(b, "toolUse")) {
                    b.input.append(input == null ? "" : (String) input);
                } else if ("toolResult".equals(kind) && v instanceof List && kind(b, "toolResult")) {
                    b.results.addAll(Walkers.list(v));
                } else if ("reasoningContent".equals(kind) && v instanceof Map && kind(b, "reasoning")) {
                    Object text = Walkers.get(v, "text");
                    if (text instanceof String) {
                        b.reasoning.append((String) text);
                    } else if (text != null) {
                        unreadable = true;                // a reasoning text that is not a string
                    }
                    if (!REASONING_MEMBERS.containsAll(Walkers.map(v).keySet())) {
                        unreadable = true;                // a reasoning member this release does not know
                    }
                } else if ("citation".equals(kind) && v instanceof Map && kind(b, "text")) {
                    b.citations.add(v);
                } else {
                    unreadable = true;                    // an image delta, or a member this release does not know
                }
            }
        }

        List<Object> content() {
            List<Object> out = new ArrayList<>();
            for (StreamBlock b : blocks.values()) {
                if ("text".equals(b.kind)) {
                    String text = b.text.toString();
                    if (b.citations.isEmpty()) {
                        out.add(Map.of("text", text));
                    } else {
                        Map<String, Object> cc = new LinkedHashMap<>();
                        cc.put("content", text.isEmpty() ? List.of() : List.of(Map.of("text", text)));
                        cc.put("citations", b.citations);
                        out.add(Map.of("citationsContent", cc));
                    }
                } else if ("toolUse".equals(b.kind)) {
                    Map<String, Object> tu = new LinkedHashMap<>();
                    tu.put("toolUseId", b.start.get("toolUseId"));
                    tu.put("name", b.start.get("name"));
                    tu.put("input", joinedInput(b.input.toString()));
                    out.add(Map.of("toolUse", tu));
                } else if ("toolResult".equals(b.kind)) {
                    List<Object> items = new ArrayList<>();
                    StringBuilder texts = null;
                    for (Object item : b.results) {
                        if (item instanceof Map && Walkers.map(item).size() == 1
                            && Walkers.get(item, "text") instanceof String) {
                            texts = texts == null ? new StringBuilder() : texts;
                            texts.append((String) Walkers.get(item, "text"));
                            continue;
                        }
                        if (texts != null) {
                            items.add(Map.of("text", texts.toString()));
                            texts = null;
                        }
                        items.add(item);
                    }
                    if (texts != null) {
                        items.add(Map.of("text", texts.toString()));
                    }
                    Map<String, Object> tr = new LinkedHashMap<>();
                    tr.put("toolUseId", b.start.get("toolUseId"));
                    tr.put("content", items);
                    out.add(Map.of("toolResult", tr));
                } else if ("reasoning".equals(b.kind) && b.reasoning.length() > 0) {
                    out.add(Map.of("reasoningContent", Map.of("reasoningText", Map.of("text", b.reasoning.toString()))));
                }
            }
            return out;
        }

        /**
         * The reply: {"output": {"message": {"role": "assistant", "content": [...]}}}, and the
         * additionalModelResponseFields of a ConverseStream messageStop, read like the same member of a Converse reply.
         */
        Map<String, Object> reply() {
            Map<String, Object> message = new LinkedHashMap<>();
            message.put("role", "assistant");
            message.put("content", content());
            Map<String, Object> reply = new LinkedHashMap<>();
            reply.put("output", Map.of("message", message));
            if (!fields.isEmpty()) {
                reply.put("additionalModelResponseFields", fields.size() == 1 ? fields.get(0) : new ArrayList<>(fields));
            }
            return reply;
        }
    }

    /** The tool input a stream sent in pieces: parsed JSON, an empty object when there is none, else the text. */
    static Object joinedInput(String raw) {
        if (Walkers.blank(raw)) {
            return new LinkedHashMap<String, Object>();
        }
        Object parsed = Json.parse(raw);
        return parsed == Json.NOT_JSON ? raw : parsed;
    }

    /**
     * A member a stream sends in pieces (a tool call's name or arguments), as the reply not streamed holds it: its
     * strings joined; a piece of another type is kept as it came (alone, it is the value; beside text, the joined text
     * comes first, then each such piece), so the walker reads it, or finds it unreadable, as it does in that reply.
     */
    static final class Streamed {
        private final StringBuilder text = new StringBuilder();
        private final List<Object> values = new ArrayList<>();

        void add(Object v) {
            if (v instanceof String) {
                text.append((String) v);
            } else if (v != null) {
                values.add(v);
            }
        }

        Object value() {
            if (values.isEmpty()) {
                return text.toString();
            }
            if (values.size() == 1 && text.length() == 0) {
                return values.get(0);
            }
            List<Object> all = new ArrayList<>();
            if (text.length() > 0) {
                all.add(text.toString());
            }
            all.addAll(values);
            return all;
        }
    }

    /**
     * Assembles InvokeModelWithResponseStream chunks, whatever the model's streaming dialect: Messages-API
     * events, chat-completions deltas, Converse-shaped events, or the text pieces of the other dialects. Each
     * dialect seen is assembled into the reply body it streams and read like a non-streamed reply; a stream that
     * mixes dialects is unreadable, and a chunk of no known shape is read as it is.
     */
    static final class ChunkAssembler {
        /** Members of a chunk that report progress, usage or completion and carry no text. */
        private static final Set<String> LABELS = Set.of("is_finished", "event_type", "finish_reason", "stop_reason",
            "completionReason", "usage", "index", "id", "object", "created", "model", "system_fingerprint",
            "generation_id", "prompt_token_count", "generation_token_count", "inputTextTokenCount",
            "totalOutputTextTokenCount");

        /**
         * Members of a chunk whose text repeats what the reply holds anyway: the citations of the reply text, the
         * search results and the documents they found (the request's documents), and the pieces of the tool calls
         * that the event closing them carries whole. They are not read again, as in a reply that is not streamed,
         * and the binary sweep looks at them as it does there (the pieces of tool calls aside: the tool calls they
         * build are read). Search queries are gathered and read with the reply, as in the reply not streamed.
         */
        private static final Set<String> REPEATED = Set.of("citations", "search_results", "documents",
                                                           "tool_call_delta");

        /** The members of a streamed choice that are read, or that carry no text. */
        private static final Set<String> CHOICE_MEMBERS = Set.of("index", "delta", "message", "text", "finish_reason",
                                                                 "stop_reason", "logprobs");

        /**
         * True for a piece of a choice's obfuscation member that holds no free text (a string of at most 256
         * characters without white space or "://"): random letters and digits some model services add to every chunk
         * to even out chunk sizes. It carries no text, and its pieces joined can make one run long enough to read as
         * binary, so it is not read. Any other value is read like any other member of the choice.
         */
        static boolean padding(String name, Object value) {
            if (!"obfuscation".equals(name) || !(value instanceof String)) {
                return false;
            }
            String s = (String) value;
            return !s.contains("://") && s.codePointCount(0, s.length()) <= 256
                   && s.codePoints().noneMatch(AirsText::isWhite);
        }

        boolean unreadable;
        private final List<String> kinds = new ArrayList<>();
        private final ConverseAssembler converse = new ConverseAssembler();
        private final TreeMap<Integer, Map<String, Object>> blocks = new TreeMap<>();
        private final Map<Integer, StringBuilder> partialJson = new LinkedHashMap<>();
        private final Map<Integer, StringBuilder> partialText = new LinkedHashMap<>();
        private final Map<Integer, StringBuilder> partialThinking = new LinkedHashMap<>();
        private final TreeMap<Integer, Map<String, Object>> choices = new TreeMap<>();
        private final Map<String, StringBuilder> joined = new LinkedHashMap<>();
        private final Map<String, TreeMap<Integer, StringBuilder>> indexed = new LinkedHashMap<>();
        private final List<Object> toolCalls = new ArrayList<>();
        /** The search queries of a text stream, as each chunk carried them. */
        private final List<Object> searchQueries = new ArrayList<>();
        private final List<byte[]> raw = new ArrayList<>();
        /** The text a model streams before its tool calls, in the pieces of a tool-calls-chunk event. */
        private final StringBuilder toolPlan = new StringBuilder();
        /** A chunk carried a list of tool calls: the event that closes them. */
        private boolean toolCallList;
        /** ... and it repeated the plan's text exactly, so the pieces are not read twice. */
        private boolean planRepeated;
        /** A chunk carried a piece of a tool call. */
        private boolean toolCallPieces;

        private void seen(String kind) {
            if (!kinds.contains(kind)) {
                kinds.add(kind);
            }
        }

        /** One chunk event ({"bytes": base64}); true when its chunk reports completion. */
        boolean chunk(Map<String, Object> event) {
            Object b64 = event.get("bytes");
            if (!(b64 instanceof String)) {
                unreadable = true;
                return false;
            }
            byte[] data;
            try {
                data = Base64.getDecoder().decode((String) b64);
            } catch (IllegalArgumentException e) {
                unreadable = true;
                return false;
            }
            String text = AirsText.utf8OrNull(data);
            Object parsed = text == null ? Json.NOT_JSON : Json.parse(text);
            if (!(parsed instanceof Map)) {
                if (text == null) {
                    unreadable = true;
                } else {
                    seen("raw");
                    raw.add(data);
                }
                return false;
            }
            Map<String, Object> obj = new LinkedHashMap<>(Walkers.map(parsed));
            boolean complete = obj.get("amazon-bedrock-invocationMetrics") != null;
            obj.keySet().removeIf(PrismaAirsInterceptor::bedrockMember);
            if (obj.isEmpty()) {
                return complete;
            }
            if (obj.get("type") instanceof String) {
                seen("messages");
                return messageEvent(obj) || complete;
            }
            if (!Collections.disjoint(obj.keySet(), ConverseAssembler.EVENTS)) {
                seen("converse");
                return converse.events(obj) || complete;
            }
            if (obj.get("choices") instanceof List) {
                seen("choices");
                return choiceDeltas(Walkers.list(obj.get("choices"))) || complete;
            }
            boolean known = false;
            boolean planPiece = "tool-calls-chunk".equals(obj.get("event_type"));
            for (String key : new String[] {"generation", "outputText", "completion", "text"}) {
                if (obj.get(key) instanceof String) {
                    seen(key);
                    if (planPiece && "text".equals(key)) {
                        toolPlan.append((String) obj.get(key));
                    } else {
                        joined.computeIfAbsent(key, k -> new StringBuilder()).append((String) obj.get(key));
                    }
                    known = true;
                }
            }
            for (String key : new String[] {"outputs", "generations"}) {
                if (obj.get(key) instanceof List) {
                    seen(key);
                    List<Object> items = Walkers.list(obj.get(key));
                    for (int position = 0; position < items.size(); position++) {
                        Object item = items.get(position);
                        Integer index = integer(Walkers.get(item, "index"));
                        Object t = Walkers.get(item, "text");
                        if (t instanceof String) {
                            indexed.computeIfAbsent(key, k -> new TreeMap<>())
                                   .computeIfAbsent(index == null ? position : index, k -> new StringBuilder())
                                   .append((String) t);
                        } else {
                            unreadable = true;
                        }
                        if (Walkers.get(item, "stop_reason") != null || Walkers.get(item, "finish_reason") != null) {
                            complete = true;
                        }
                    }
                    known = true;
                }
            }
            if (obj.get("tool_calls") instanceof List) {
                seen("text");
                toolCalls.addAll(Walkers.list(obj.get("tool_calls")));
                toolCallList = true;
                planRepeated |= toolPlan.length() > 0 && toolPlan.toString().equals(obj.get("text"));
                known = true;
            } else {
                Walkers.listed(obj.get("tool_calls"), () -> unreadable = true);   // tool calls that are not a list
            }
            toolCallPieces |= obj.get("tool_call_delta") != null;
            if (obj.get("search_queries") != null) {         // the queries the model wrote, read with the reply's text
                seen("text");
                searchQueries.add(obj.get("search_queries"));
            }
            Map<String, Object> repeated = new LinkedHashMap<>();
            for (String key : new String[] {"citations", "search_results", "documents"}) {
                if (obj.containsKey(key)) {
                    repeated.put(key, obj.get(key));
                }
            }
            if (Walkers.swept(repeated, false)) {
                unreadable = true;
            }
            boolean streamEnd = "stream-end".equals(obj.get("event_type"));
            Set<String> rest = new HashSet<>(obj.keySet());
            rest.removeAll(LABELS);
            rest.removeAll(REPEATED);
            rest.remove("search_queries");                   // read with the reply's text (above)
            if (streamEnd) {
                rest.remove("response");                  // a final event repeats the whole reply there
            }
            if (!known && !rest.isEmpty()) {
                seen("raw");
                raw.add(data);
            }
            return complete || obj.get("stop_reason") != null || obj.get("completionReason") != null
                   || obj.get("finish_reason") != null || Boolean.TRUE.equals(obj.get("is_finished"));
        }

        private boolean messageEvent(Map<String, Object> obj) {
            String kind = (String) obj.get("type");
            if ("message_start".equals(kind)) {
                Object message = obj.get("message");
                if (message != null && !(message instanceof Map)) {
                    unreadable = true;                    // a message that is not an object
                }
                List<Object> list = Walkers.listed(Walkers.get(message, "content"), () -> unreadable = true);
                for (int i = 0; i < list.size(); i++) {
                    Object b = list.get(i);
                    Map<String, Object> block = new LinkedHashMap<>();
                    if (b instanceof Map) {
                        block.putAll(Walkers.map(b));
                    } else {
                        block.put("type", null);
                    }
                    blocks.put(i, block);
                }
                return false;
            }
            Integer index = integer(obj.get("index"));
            if ("content_block_start".equals(kind)) {
                Object block = obj.get("content_block");
                if (block instanceof Map && index != null) {
                    blocks.put(index, new LinkedHashMap<>(Walkers.map(block)));
                } else {
                    unreadable = true;
                }
                return false;
            }
            if ("content_block_delta".equals(kind)) {
                Object delta = obj.get("delta");
                if (!(delta instanceof Map) || index == null) {
                    unreadable = true;
                    return false;
                }
                Object dtype = Walkers.get(delta, "type");
                if ("text_delta".equals(dtype) && Walkers.get(delta, "text") instanceof String) {
                    blocks.computeIfAbsent(index, k -> typedBlock("text", "text"));
                    partialText.computeIfAbsent(index, k -> new StringBuilder()).append((String) Walkers.get(delta, "text"));
                } else if ("input_json_delta".equals(dtype) && Walkers.get(delta, "partial_json") instanceof String) {
                    blocks.computeIfAbsent(index, k -> typedBlock("tool_use", null));
                    partialJson.computeIfAbsent(index, k -> new StringBuilder())
                               .append((String) Walkers.get(delta, "partial_json"));
                } else if ("thinking_delta".equals(dtype) && Walkers.get(delta, "thinking") instanceof String) {
                    blocks.computeIfAbsent(index, k -> typedBlock("thinking", "thinking"));
                    partialThinking.computeIfAbsent(index, k -> new StringBuilder())
                                   .append((String) Walkers.get(delta, "thinking"));
                } else if ("signature_delta".equals(dtype)) {
                    return false;
                } else if ("citations_delta".equals(dtype) && Walkers.get(delta, "citation") instanceof Map) {
                    Map<String, Object> block = blocks.computeIfAbsent(index, k -> typedBlock("text", "text"));
                    List<Object> citations = new ArrayList<>(Walkers.listed(block.get("citations"),
                                                                            () -> unreadable = true));
                    citations.add(Walkers.get(delta, "citation"));
                    block.put("citations", citations);
                } else {
                    unreadable = true;
                }
                return false;
            }
            if ("content_block_stop".equals(kind) || "ping".equals(kind) || "error".equals(kind)) {
                return false;
            }
            if ("message_delta".equals(kind) || "message_stop".equals(kind)) {
                return true;
            }
            unreadable = true;
            return false;
        }

        private static Map<String, Object> typedBlock(String type, String textMember) {
            Map<String, Object> block = new LinkedHashMap<>();
            block.put("type", type);
            if (textMember != null) {
                block.put(textMember, "");
            }
            return block;
        }

        private boolean choiceDeltas(List<Object> items) {
            boolean complete = false;
            for (int position = 0; position < items.size(); position++) {
                Object ch = items.get(position);
                if (!(ch instanceof Map)) {
                    unreadable = true;
                    continue;
                }
                Integer index = integer(Walkers.get(ch, "index"));
                Map<String, Object> state = choices.computeIfAbsent(index == null ? position : index,
                                                                    k -> new LinkedHashMap<>());
                @SuppressWarnings("unchecked")
                Map<String, List<Object>> other = (Map<String, List<Object>>) state.computeIfAbsent("$other",
                    k -> new LinkedHashMap<String, List<Object>>());
                // Some models stream each piece as a whole message: it is read as the delta. A message beside a delta
                // is read too, whole, after the pieces (its text may be read twice, and its tool calls are scanned).
                // A delta or message that is not an object makes the reply unreadable, and its text is still read.
                List<Object> parts = new ArrayList<>();
                for (String key : new String[] {"delta", "message"}) {
                    Object value = Walkers.get(ch, key);
                    if (value instanceof Map) {
                        parts.add(value);
                    } else if (value != null) {
                        unreadable = true;
                        other.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
                    }
                }
                if (parts.size() == 2) {
                    @SuppressWarnings("unchecked")
                    List<Object> beside = (List<Object>) state.computeIfAbsent("$beside", k -> new ArrayList<>());
                    beside.add(parts.get(1));
                }
                for (Map.Entry<String, Object> e : Walkers.map(ch).entrySet()) {
                    if (e.getValue() != null && !CHOICE_MEMBERS.contains(e.getKey())
                        && !padding(e.getKey(), e.getValue())) {
                        other.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).add(e.getValue());   // read too
                    }
                }
                Object delta = parts.isEmpty() ? null : parts.get(0);
                if (delta instanceof Map) {
                    for (String key : new String[] {"content", "reasoning_content", "reasoning", "refusal"}) {
                        Object v = Walkers.get(delta, key);
                        if (v instanceof String) {
                            state.put(key, String.valueOf(state.getOrDefault(key, "")) + v);
                        } else if (v != null) {
                            unreadable = true;
                        }
                    }
                    List<Object> callList = Walkers.listed(Walkers.get(delta, "tool_calls"), () -> unreadable = true);
                    for (int spot = 0; spot < callList.size(); spot++) {
                        Object tc = callList.get(spot);
                        Object fn = Walkers.get(tc, "function");
                        if (!(fn instanceof Map)) {
                            unreadable = true;
                            continue;
                        }
                        @SuppressWarnings("unchecked")
                        TreeMap<Integer, Map<String, Streamed>> byIndex = (TreeMap<Integer, Map<String, Streamed>>)
                            state.computeIfAbsent("$tool_calls", k -> new TreeMap<Integer, Map<String, Streamed>>());
                        Integer at = integer(Walkers.get(tc, "index"));
                        Map<String, Streamed> call = byIndex.computeIfAbsent(at == null ? spot : at,
                                                                             k -> streamedCall());
                        for (String part : new String[] {"name", "arguments"}) {
                            call.get(part).add(Walkers.get(fn, part));   // a piece that is not a string is kept
                        }
                    }
                    Object fc = Walkers.get(delta, "function_call");
                    if (fc instanceof Map) {
                        @SuppressWarnings("unchecked")
                        Map<String, Streamed> call = (Map<String, Streamed>) state.computeIfAbsent("$function_call",
                            k -> streamedCall());
                        for (String part : new String[] {"name", "arguments"}) {
                            call.get(part).add(Walkers.get(fc, part));
                        }
                    } else if (fc != null) {
                        unreadable = true;                // a function call that is not an object
                    }
                    List<Object> notes = Walkers.listed(Walkers.get(delta, "annotations"), () -> unreadable = true);
                    if (Walkers.get(delta, "annotations") instanceof List) {
                        @SuppressWarnings("unchecked")
                        List<Object> into = (List<Object>) state.computeIfAbsent("$annotations", k -> new ArrayList<>());
                        into.addAll(notes);
                    }
                    Object audio = Walkers.get(delta, "audio");   // an audio reply streams its transcript in pieces
                    if (audio instanceof Map) {
                        Object transcript = Walkers.get(audio, "transcript");
                        if (transcript instanceof String) {
                            state.put("$transcript", String.valueOf(state.getOrDefault("$transcript", "")) + transcript);
                        } else if (transcript != null) {
                            unreadable = true;
                        }
                        if (Walkers.present(Walkers.get(audio, "data"))) {
                            unreadable = true;                // the audio itself, like other binary content
                        }
                    } else if (audio != null) {
                        unreadable = true;
                    }
                }
                Object text = Walkers.get(ch, "text");
                if (text instanceof String) {
                    state.put("$text", String.valueOf(state.getOrDefault("$text", "")) + text);
                } else if (text != null) {
                    unreadable = true;                    // a text that is not a string, like a delta that is not an object
                    other.computeIfAbsent("text", k -> new ArrayList<>()).add(text);
                }
                if (Walkers.get(ch, "finish_reason") != null) {
                    complete = true;
                }
            }
            return complete;
        }

        /** A streamed tool call or function call: its name and its arguments, each gathered across deltas. */
        private static Map<String, Streamed> streamedCall() {
            Map<String, Streamed> call = new LinkedHashMap<>();
            call.put("name", new Streamed());
            call.put("arguments", new Streamed());
            return call;
        }

        /** A streamed call as the reply not streamed holds it: {"name": ..., "arguments": ...}. */
        private static Map<String, Object> function(Map<String, Streamed> call) {
            Map<String, Object> function = new LinkedHashMap<>();
            function.put("name", call.get("name").value());
            function.put("arguments", call.get("arguments").value());
            return function;
        }

        /**
         * The text or the thinking a block started with, before the pieces its deltas streamed: a value that is not a
         * string (null aside) makes the reply unreadable, and the pieces are still read.
         */
        private String started(Object start) {
            if (start instanceof String) {
                return (String) start;
            }
            if (start != null) {
                unreadable = true;
            }
            return "";
        }

        /**
         * The members of a streamed choice outside its delta and message, one per line: the pieces of a member
         * streamed as strings joined in order (like a delta), any other value as JSON text.
         */
        private static String otherText(Map<String, List<Object>> other) {
            List<String> lines = new ArrayList<>();
            for (List<Object> values : other.values()) {
                if (values.stream().allMatch(v -> v instanceof String)) {
                    StringBuilder joinedText = new StringBuilder();
                    values.forEach(joinedText::append);
                    lines.add(joinedText.toString());
                } else {
                    for (Object v : values) {
                        lines.add(v instanceof String ? (String) v : Json.write(v));
                    }
                }
            }
            return String.join("\n", lines);
        }

        @SuppressWarnings("unchecked")
        private List<Object> bodies() {
            List<Object> out = new ArrayList<>();
            for (String kind : kinds) {
                switch (kind) {
                    case "messages": {
                        List<Object> content = new ArrayList<>();
                        for (Map.Entry<Integer, Map<String, Object>> e : blocks.entrySet()) {
                            Map<String, Object> block = new LinkedHashMap<>(e.getValue());
                            if (partialJson.containsKey(e.getKey())) {
                                block.put("input", joinedInput(partialJson.get(e.getKey()).toString()));
                            }
                            if (partialText.containsKey(e.getKey())) {
                                block.put("text", started(block.get("text")) + partialText.get(e.getKey()));
                            }
                            if (partialThinking.containsKey(e.getKey())) {
                                block.put("thinking", started(block.get("thinking")) + partialThinking.get(e.getKey()));
                            }
                            content.add(block);
                        }
                        out.add(Map.of("content", content));
                        break;
                    }
                    case "converse":
                        out.add(converse.reply());
                        unreadable |= converse.unreadable;
                        break;
                    case "choices": {
                        List<Object> list = new ArrayList<>();
                        for (Map<String, Object> state : choices.values()) {
                            Map<String, Object> message = new LinkedHashMap<>();
                            for (String key : new String[] {"content", "reasoning_content", "reasoning", "refusal"}) {
                                if (state.get(key) instanceof String && !((String) state.get(key)).isEmpty()) {
                                    message.put(key, state.get(key));
                                }
                            }
                            if (state.containsKey("$tool_calls")) {
                                List<Object> calls = new ArrayList<>();
                                for (Map<String, Streamed> call
                                     : ((TreeMap<Integer, Map<String, Streamed>>) state.get("$tool_calls")).values()) {
                                    calls.add(Map.of("function", function(call)));
                                }
                                message.put("tool_calls", calls);
                            }
                            if (state.containsKey("$function_call")) {
                                Map<String, Streamed> call = (Map<String, Streamed>) state.get("$function_call");
                                message.put("function_call", function(call));
                            }
                            if (state.containsKey("$annotations")) {
                                message.put("annotations", state.get("$annotations"));
                            }
                            if (state.containsKey("$transcript")) {
                                message.put("audio", Map.of("transcript", state.get("$transcript")));
                            }
                            Map<String, Object> choice = new LinkedHashMap<>();
                            choice.put("message", message);
                            if (state.containsKey("$text")) {
                                choice.put("text", state.get("$text"));
                            }
                            list.add(choice);
                            for (Object beside : (List<Object>) state.getOrDefault("$beside", List.of())) {
                                list.add(Map.of("message", beside));
                            }
                            Map<String, List<Object>> other = (Map<String, List<Object>>) state.get("$other");
                            if (other != null && !other.isEmpty()) {
                                list.add(Map.of("text", otherText(other)));
                            }
                        }
                        out.add(Map.of("choices", list));
                        break;
                    }
                    case "generation":
                    case "completion":
                        out.add(Map.of(kind, joined.get(kind).toString()));
                        break;
                    case "outputText":
                        out.add(Map.of("results", List.of(Map.of("outputText", joined.get(kind).toString()))));
                        break;
                    case "outputs":
                    case "generations": {
                        List<Object> items = new ArrayList<>();
                        for (StringBuilder b : indexed.getOrDefault(kind, new TreeMap<>()).values()) {
                            items.add(Map.of("text", b.toString()));
                        }
                        out.add(Map.of(kind, items));
                        break;
                    }
                    case "text": {
                        Map<String, Object> body = new LinkedHashMap<>();
                        body.put("tool_calls", toolCalls);
                        // The plan's pieces are read unless the event with the calls repeated the plan exactly.
                        String plan = planRepeated ? "" : toolPlan.toString();
                        String said = joined.containsKey("text") ? joined.get("text").toString() : null;
                        if (said != null || !plan.isEmpty()) {
                            body.put("text", (said == null ? "" : said) + plan);
                        }
                        if (!searchQueries.isEmpty()) {
                            List<Object> queries = new ArrayList<>();
                            for (Object q : searchQueries) {
                                if (q instanceof List) {
                                    queries.addAll(Walkers.list(q));
                                } else {
                                    queries.add(q);
                                }
                            }
                            body.put("search_queries", queries);
                        }
                        out.add(body);
                        break;
                    }
                    default:
                        break;                            // raw chunks are read on their own below
                }
            }
            return out;
        }

        Walkers.ReplyWalk walk() {
            List<Walkers.Piece> pieces = new ArrayList<>();
            List<Walkers.ToolCall> calls = new ArrayList<>();
            // Pieces of tool calls with no event carrying the calls whole: the calls cannot be read.
            boolean flag = unreadable || kinds.size() > 1 || (toolCallPieces && !toolCallList);
            for (Object body : bodies()) {
                Walkers.ReplyWalk w = Walkers.invokeReplyTree(body, Json.write(body).getBytes(StandardCharsets.UTF_8));
                if (w.skip != null) {
                    continue;                             // an embedding or a rerank result has nothing to read
                }
                pieces.addAll(w.pieces);
                calls.addAll(w.toolCalls);
                flag |= w.unreadable;
            }
            for (byte[] data : raw) {
                AirsText.Reading r = AirsText.readForAirs(data, false);
                flag |= r.unreadable();
                if (r.text() != null && !Walkers.blank(r.text())) {
                    String source = AirsText.utf8OrNull(data);
                    int sent = source == null ? Walkers.cpLength(r.text())
                                              : Math.min(Walkers.cpLength(source), Walkers.cpLength(r.text()));
                    pieces.add(new Walkers.Piece(r.text(), false, null, sent, null));
                }
            }
            return new Walkers.ReplyWalk("stream", pieces, flag || unreadable, null, calls, null);
        }
    }

    /** How a stream ends after its scan: completion, the blocked error, or (RESPOND) a notice. */
    static final class StreamEnd {
        static final StreamEnd COMPLETE = new StreamEnd(null, null);
        final Block block;
        final Throwable error;

        StreamEnd(Block block, Throwable error) {
            this.block = block;
            this.error = error;
        }
    }

    /**
     * The async body of a streamed reply, wrapped and read frame by frame. OBSERVE passes every frame through as
     * it arrives, up to the event that reports completion (messageStop, or the chunk that carries the stop
     * reason), which is held with everything after it until the verdict: on an allow the held frames follow and
     * the stream completes; on a block the stream ends with the blocked error once the application has taken
     * every event it was sent. HOLD keeps every frame until the verdict. Under RESPOND a block ends the stream
     * with a notice in place of the reply instead of an error. One item goes downstream for each item from
     * upstream (possibly empty), so demand passes through unchanged.
     */
    final class ScannedStream implements Publisher<ByteBuffer> {
        private final Publisher<ByteBuffer> upstream;
        private final StreamCollector collector;
        private final ScanState state;
        private final boolean hold;

        ScannedStream(Publisher<ByteBuffer> upstream, StreamCollector collector, ScanState state, boolean hold) {
            this.upstream = upstream;
            this.collector = collector;
            this.state = state;
            this.hold = hold;
        }

        @Override
        public void subscribe(Subscriber<? super ByteBuffer> downstream) {
            upstream.subscribe(new Relay(downstream));
        }

        private final class Relay implements Subscriber<ByteBuffer>, Subscription {
            private final Subscriber<? super ByteBuffer> down;
            private volatile Subscription up;
            private final FrameDecoder frames = new FrameDecoder();
            private final List<byte[]> heldFrames = new ArrayList<>();
            private final List<String> heldTypes = new ArrayList<>();
            private boolean holding = hold;
            private boolean passthrough;
            private final AtomicLong outstanding = new AtomicLong();
            private final AtomicBoolean terminated = new AtomicBoolean();
            private final AtomicBoolean ended = new AtomicBoolean();
            private volatile Runnable ending;

            Relay(Subscriber<? super ByteBuffer> down) {
                this.down = down;
            }

            @Override
            public void onSubscribe(Subscription s) {
                up = s;
                down.onSubscribe(this);
            }

            @Override
            public void request(long n) {
                if (ending != null) {
                    end();
                    return;
                }
                if (n > 0) {
                    outstanding.getAndAccumulate(n, (a, b) -> a + b < 0 ? Long.MAX_VALUE : a + b);
                }
                up.request(n);
                if (ending != null && outstanding.get() > 0) {
                    end();
                }
            }

            @Override
            public void cancel() {
                terminated.set(true);
                up.cancel();
            }

            @Override
            public void onNext(ByteBuffer bytes) {
                outstanding.decrementAndGet();
                if (passthrough) {
                    down.onNext(bytes);
                    return;
                }
                ByteArrayOutputStream forward = new ByteArrayOutputStream();
                try {
                    frames.feed(bytes.duplicate(), (headers, payload, raw) -> {
                        if (collector.frame(headers, payload)) {
                            holding = true;
                        }
                        if (holding) {
                            heldFrames.add(raw);
                            heldTypes.add(headers.get(":event-type"));
                        } else {
                            forward.write(raw, 0, raw.length);
                        }
                    });
                } catch (RuntimeException e) {
                    // The bytes stopped reading as frames: hand everything on as it is, and let the scan follow
                    // the unscannable posture.
                    collector.markUnreadable();
                    passthrough = true;
                    for (byte[] f : heldFrames) {
                        forward.write(f, 0, f.length);
                    }
                    heldFrames.clear();
                    heldTypes.clear();
                    byte[] rest = frames.drain();
                    forward.write(rest, 0, rest.length);
                }
                down.onNext(ByteBuffer.wrap(forward.toByteArray()));
            }

            @Override
            public void onError(Throwable t) {
                if (terminated.compareAndSet(false, true)) {
                    down.onError(t);
                }
            }

            @Override
            public void onComplete() {
                if (terminated.get()) {
                    return;
                }
                StreamEnd end = finishStream(state, collector);
                ByteArrayOutputStream tail = new ByteArrayOutputStream();
                if (end.block == null) {
                    for (byte[] f : heldFrames) {
                        tail.write(f, 0, f.length);
                    }
                    if (!passthrough) {
                        byte[] rest = frames.drain();
                        tail.write(rest, 0, rest.length);
                    }
                    finish(tail.size() == 0 ? null : tail.toByteArray(), null);
                } else if (end.error != null) {
                    finish(null, end.error);
                } else {
                    byte[] notice = noticeFrames(collector, end.block, !hold);
                    tail.write(notice, 0, notice.length);
                    for (int i = 0; i < heldFrames.size(); i++) {
                        if (collector.converse() && "metadata".equals(heldTypes.get(i))) {
                            tail.write(heldFrames.get(i), 0, heldFrames.get(i).length);
                        }
                    }
                    finish(tail.toByteArray(), null);
                }
            }

            /** Completion with nothing left to send goes now; anything else once the application asks for more. */
            private void finish(byte[] tail, Throwable error) {
                Runnable r = () -> {
                    if (!terminated.compareAndSet(false, true)) {
                        return;
                    }
                    if (error != null) {
                        down.onError(error);
                        return;
                    }
                    if (tail != null) {
                        down.onNext(ByteBuffer.wrap(tail));
                    }
                    down.onComplete();
                };
                if (tail == null && error == null) {
                    r.run();
                    return;
                }
                ending = r;
                if (outstanding.get() > 0) {
                    end();
                }
            }

            private void end() {
                Runnable r = ending;
                if (r != null && ended.compareAndSet(false, true)) {
                    r.run();
                }
            }
        }
    }

    /** The scan at the end of a stream, and how the stream then ends. Never throws. */
    private StreamEnd finishStream(ScanState state, StreamCollector collector) {
        Block block;
        try {
            Walkers.ReplyWalk walk = collector.walk();
            if (walk.skip != null) {
                log(Level.INFO, "response", "skipped-" + walk.skip, state, 0.0, null, null, null, null);
                return StreamEnd.COMPLETE;
            }
            block = responseLeg(walk, state, true).block;
        } catch (RuntimeException | StackOverflowError e) {
            log(Level.WARNING, "response", "unscannable", state, 0.0, null, String.valueOf(e), null, null);
            block = onUnscannable == Posture.BLOCK ? Block.of("unscannable") : null;
        }
        if (block == null) {
            return StreamEnd.COMPLETE;
        }
        return onBlock == OnBlock.RESPOND ? new StreamEnd(block, null)
                                          : new StreamEnd(block, blockedException("response", block, state));
    }

    /** RESPOND on a stream: a notice in place of the reply, in the stream's own events. */
    static byte[] noticeFrames(StreamCollector collector, Block block, boolean delivered) {
        String notice = String.format("The model response was withheld by Prisma AIRS (category=%s, scan_id=%s).",
                                      block.category, block.scanId);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        List<byte[]> frames = new ArrayList<>();
        if (collector.converse()) {
            int index = delivered ? collector.maxIndex() + 1 : 0;
            if (!delivered) {
                frames.add(FrameDecoder.event("messageStart", Map.of("role", "assistant")));
            }
            Map<String, Object> delta = new LinkedHashMap<>();
            delta.put("contentBlockIndex", index);
            delta.put("delta", Map.of("text", notice));
            frames.add(FrameDecoder.event("contentBlockDelta", delta));
            frames.add(FrameDecoder.event("contentBlockStop", Map.of("contentBlockIndex", index)));
            frames.add(FrameDecoder.event("messageStop", Map.of("stopReason", "content_filtered")));
        } else {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("prisma_airs_blocked", Boolean.TRUE);
            body.put("message", notice);
            String bytes = Base64.getEncoder().encodeToString(Json.write(body).getBytes(StandardCharsets.UTF_8));
            frames.add(FrameDecoder.event("chunk", Map.of("bytes", bytes)));
        }
        for (byte[] f : frames) {
            out.write(f, 0, f.length);
        }
        return out.toByteArray();
    }

    // ----------------------------------------------------------------------
    // decoded text: the reading shared by the Prisma AIRS integrations for AWS
    // ----------------------------------------------------------------------

    /**
     * Decoded text for Prisma AIRS scans, the same reading the other integrations of this family use.
     *
     * <p>Prisma AIRS reads a text exactly as it is written and decodes no JSON escape: a word written right after
     * an escaped line break runs into the letter n, and characters written as backslash-u escapes are not read as
     * those characters. These functions give AIRS the text as a model reads it: JSON is read in place, the places
     * around escapes (and around terminal colour codes) are read once more, and binary content (a long base64 run,
     * NUL bytes) is cut out and shown as {@code [binary]}. {@link #readForAirs} says when anything could not be
     * read, so the caller can apply its unscannable posture. Lengths, limits and offsets count characters as
     * Unicode code points, except the metadata field limits of {@link #fitField}, which count UTF-8 bytes as AIRS
     * does.
     */
    public static final class AirsText {

        /** Default chunk size, in characters. */
        public static final int CHUNK_CHARS = 20000;
        /** At most this many URL starts in one chunk. */
        public static final int MAX_URLS = 100;
        /** What a binary run, or a run of NUL bytes, becomes in the text sent. */
        public static final String BINARY = "[binary]";

        static final int AROUND = 256;
        static final int PASSES = 4;
        static final int MAX_DEPTH = 512;
        static final int BINARY_RUN = 1024;
        static final int OVERLAP = 256;
        private static final int ESC = 0x1B;
        private static final int CSI = 0x9B;

        /**
         * The longest value AIRS accepts for each metadata field, in UTF-8 bytes; it refuses a longer one with HTTP
         * 400. {@code agent_id}, {@code agent_version} and {@code agent_arn} are members of {@code agent_meta}.
         */
        public static final Map<String, Integer> FIELD_LIMITS = fieldLimits();
        /** What {@link #fitField} appends to a value it shortens: {@code "~"} and 16 hex digits. */
        private static final int SUFFIX_BYTES = 17;

        private AirsText() {
        }

        private static Map<String, Integer> fieldLimits() {
            Map<String, Integer> m = new LinkedHashMap<>();
            m.put("app_user", 100);
            m.put("app_name", 100);
            m.put("ai_model", 100);
            m.put("session_id", 100);
            m.put("transaction_id", 100);
            m.put("agent_id", 256);
            m.put("agent_version", 50);
            m.put("agent_arn", 2048);
            return Collections.unmodifiableMap(m);
        }

        /** {@link #fitField(String, int)} with a limit of 100 bytes, the limit of most metadata fields. */
        public static String fitField(String value) {
            return fitField(value, 100);
        }

        /**
         * A metadata value as AIRS accepts it: at most {@code limit} UTF-8 bytes. A value within the limit is
         * returned unchanged, with its surrogate pairs joined and a lone surrogate as U+FFFD. A longer one becomes
         * its first {@code limit - 17} bytes, cut between characters, then {@code "~"} and the first 16 lowercase
         * hex digits of the SHA-256 of all its UTF-8 bytes: still readable, and two long values stay distinct.
         *
         * @throws IllegalArgumentException when {@code value} is null or {@code limit} is under 18
         */
        public static String fitField(String value, int limit) {
            if (value == null) {
                throw new IllegalArgumentException("fitField takes a string");
            }
            if (limit <= SUFFIX_BYTES) {
                throw new IllegalArgumentException("limit must be an integer of at least 18");
            }
            String text = whole(value);
            byte[] data = text.getBytes(StandardCharsets.UTF_8);
            if (data.length <= limit) {
                return text;
            }
            int end = limit - SUFFIX_BYTES;
            while (end > 0 && (data[end] & 0xC0) == 0x80) {
                end--;          // data[end] continues a character that would not fit whole: leave it out
            }
            byte[] digest;
            try {
                digest = MessageDigest.getInstance("SHA-256").digest(data);
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 is required by the Java platform", e);
            }
            StringBuilder b = new StringBuilder(new String(data, 0, end, StandardCharsets.UTF_8)).append('~');
            for (int i = 0; i < 8; i++) {           // eight bytes: the first 16 hex digits
                b.append(Character.forDigit((digest[i] >> 4) & 0xf, 16));
                b.append(Character.forDigit(digest[i] & 0xf, 16));
            }
            return b.toString();
        }

        /** A reading: the text AIRS gets (null when nothing could be read) and whether anything was cut. */
        public static final class Reading {
            private final String text;
            private final boolean unreadable;

            Reading(String text, boolean unreadable) {
                this.text = text;
                this.unreadable = unreadable;
            }

            /** The text, or {@code null} when nothing of the value can be read as text. */
            public String text() {
                return text;
            }

            /** True when any part of the value could not be read: a binary run, NUL bytes, a data URI, or all. */
            public boolean unreadable() {
                return unreadable;
            }
        }

        /** The reading of a value as {@link #textForAirs} gives it, with its unreadable flag. Never throws. */
        public static Reading readForAirs(Object value) {
            return readForAirs(value, false);
        }

        /**
         * The text of a value and whether anything of it could not be read. With {@code asJson} the text is what
         * {@link #jsonTextForAirs} writes. Never throws.
         */
        public static Reading readForAirs(Object value, boolean asJson) {
            Cut cut = new Cut();
            String text;
            try {
                text = asJson ? jsonText(value, cut) : text(value, cut);
            } catch (RuntimeException | StackOverflowError e) {
                return new Reading(null, true);
            }
            return new Reading(text, text == null || cut.any);
        }

        /**
         * The text AIRS reads for any value: a string is decoded ({@link #decodeJsonText}), bytes must be UTF-8,
         * null is empty, a boolean, number, map or list is written as our own JSON. Binary runs are shown as
         * {@code [binary]}. Returns {@code null} when nothing of the value can be read. Never throws.
         */
        public static String textForAirs(Object value) {
            return readForAirs(value, false).text();
        }

        /**
         * Our own JSON text of a value, for tool_event input and output: members sorted by code point, no spaces,
         * non-ASCII as itself, every string replaced by its reading, then read in place.
         *
         * @throws IllegalArgumentException when nothing of the value can be read (nested more than 512 deep,
         *     holding itself, or an object without a text)
         */
        public static String jsonTextForAirs(Object value) {
            String text = readForAirs(value, true).text();
            if (text == null) {
                throw new IllegalArgumentException("a value that cannot be read as text");
            }
            return text;
        }

        /**
         * A text that may hold JSON, as AIRS should read it. JSON text is read in place and stays JSON, followed by
         * the readings of its strings that still hold escapes; any other text goes as written, followed by the
         * places around its escapes, read.
         */
        public static String decodeJsonText(String text) {
            if (text == null) {
                throw new IllegalArgumentException("decodeJsonText takes a string");
            }
            if (!hasMark(text)) {
                return whole(text);
            }
            if (text.indexOf('\\') >= 0) {
                List<String> strings = Json.strings(text);
                if (strings != null) {
                    StringBuilder marked = new StringBuilder();
                    for (String s : strings) {
                        if (hasMark(s)) {
                            if (marked.length() > 0) {
                                marked.append('\n');
                            }
                            marked.append(s);
                        }
                    }
                    String head = legible(text);
                    String more = readings(marked.toString());
                    return more.isEmpty() ? head : head + "\n" + more;
                }
            }
            String more = readings(text);
            String head = whole(text);
            return more.isEmpty() ? head : head + "\n" + more;
        }

        /** Chunks of at most 20,000 characters and 100 URL starts. */
        public static List<String> chunks(String text) {
            return chunks(text, CHUNK_CHARS, MAX_URLS);
        }

        /** Chunks of at most {@code limit} characters and 100 URL starts. */
        public static List<String> chunks(String text, int limit) {
            return chunks(text, limit, MAX_URLS);
        }

        /**
         * Windows of at most {@code limit} characters and {@code maxUrls} URL starts, left to right. A window cut
         * by size overlaps the next by {@code min(256, limit / 2)} characters; a window cut by URLs ends right
         * before the URL that would be one too many. Blank windows are dropped.
         *
         * @throws IllegalArgumentException when {@code limit} or {@code maxUrls} is not positive
         */
        public static List<String> chunks(String text, int limit, int maxUrls) {
            if (limit < 1 || maxUrls < 1) {
                throw new IllegalArgumentException("limit and maxUrls must be positive integers");
            }
            if (text == null || text.isEmpty()) {
                return new ArrayList<>();
            }
            int[] cps = codePoints(text);
            List<Integer> urls = urlStarts(cps);
            int overlap = Math.min(OVERLAP, limit / 2);
            List<String> out = new ArrayList<>();
            int start = 0;
            int u = 0;
            while (true) {
                int end = (int) Math.min((long) start + limit, cps.length);
                while (u < urls.size() && urls.get(u) < start) {
                    u++;
                }
                boolean byUrl = u + maxUrls < urls.size() && urls.get(u + maxUrls) < end;
                if (byUrl) {
                    end = urls.get(u + maxUrls);
                }
                boolean blank = true;
                for (int i = start; i < end; i++) {
                    if (!isWhite(cps[i])) {
                        blank = false;
                        break;
                    }
                }
                if (!blank) {
                    out.add(new String(cps, start, end - start));
                }
                if (end >= cps.length) {
                    return out;
                }
                start = byUrl ? end : end - overlap;
            }
        }

        // ------------------------------------------------------------------ characters

        static int[] codePoints(String s) {
            return s.codePoints().toArray();
        }

        /** White space: exactly the characters Python's str.isspace() accepts. */
        static boolean isWhite(int cp) {
            return (cp >= 0x09 && cp <= 0x0D) || (cp >= 0x1C && cp <= 0x20) || cp == 0x85 || cp == 0xA0
                   || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200A) || cp == 0x2028 || cp == 0x2029 || cp == 0x202F
                   || cp == 0x205F || cp == 0x3000;
        }

        /** Compares two strings by code point, not by UTF-16 unit. */
        static int compareCodePoints(String a, String b) {
            int i = 0;
            int j = 0;
            while (i < a.length() && j < b.length()) {
                int ca = a.codePointAt(i);
                int cb = b.codePointAt(j);
                if (ca != cb) {
                    return Integer.compare(ca, cb);
                }
                i += Character.charCount(ca);
                j += Character.charCount(cb);
            }
            return Integer.compare(a.length() - i, b.length() - j);
        }

        /** A surrogate pair stays its character; a lone surrogate becomes U+FFFD. */
        static String whole(String s) {
            StringBuilder b = null;
            int n = s.length();
            for (int i = 0; i < n; i++) {
                char c = s.charAt(i);
                boolean lone = false;
                if (Character.isHighSurrogate(c)) {
                    if (i + 1 < n && Character.isLowSurrogate(s.charAt(i + 1))) {
                        if (b != null) {
                            b.append(c).append(s.charAt(i + 1));
                        }
                        i++;
                        continue;
                    }
                    lone = true;
                } else if (Character.isLowSurrogate(c)) {
                    lone = true;
                }
                if (lone && b == null) {
                    b = new StringBuilder(n);
                    b.append(s, 0, i);
                }
                if (b != null) {
                    b.append(lone ? '�' : c);
                }
            }
            return b == null ? s : b.toString();
        }

        static List<Integer> urlStarts(int[] cps) {
            List<Integer> out = new ArrayList<>();
            int i = 0;
            while (i + 7 <= cps.length) {
                int len = urlAt(cps, i);
                if (len > 0) {
                    out.add(i);
                    i += len;
                } else {
                    i++;
                }
            }
            return out;
        }

        private static int urlAt(int[] c, int i) {
            if (!(lower(c[i]) == 'h' && lower(c[i + 1]) == 't' && lower(c[i + 2]) == 't' && lower(c[i + 3]) == 'p')) {
                return 0;
            }
            int j = i + 4;
            if (j < c.length && lower(c[j]) == 's') {
                j++;
            }
            if (j + 3 <= c.length && c[j] == ':' && c[j + 1] == '/' && c[j + 2] == '/') {
                return j + 3 - i;
            }
            return 0;
        }

        private static int lower(int cp) {
            return cp >= 'A' && cp <= 'Z' ? cp + 32 : cp;
        }

        private static boolean hasMark(String s) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '\\' || c == ESC || c == CSI) {
                    return true;
                }
            }
            return false;
        }

        private static boolean isHex(int c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        private static boolean asciiLetter(int c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        }

        private static boolean asciiDigit(int c) {
            return c >= '0' && c <= '9';
        }

        /** A character the escape before it would run into: it exists, and is not white space, a quote or a backslash. */
        private static boolean runsInto(int[] c, int j) {
            return j < c.length && !isWhite(c[j]) && c[j] != '"' && c[j] != '\\';
        }

        // ------------------------------------------------------------------ reading JSON in place

        /**
         * JSON text with its escapes read in place. It stays JSON: a quote, a backslash and a control character stay
         * escapes, and a space follows an escaped control character (or an escaped terminal colour code) that the
         * next character would run into.
         */
        static String legible(String text) {
            StringBuilder b = new StringBuilder(text.length());
            int n = text.length();
            for (int i = 0; i < n; ) {
                char c = text.charAt(i);
                if (c != '\\' || i + 1 >= n) {
                    b.append(c);
                    i++;
                    continue;
                }
                char d = text.charAt(i + 1);
                if (d == 'u' && i + 6 <= n && isHex(text.charAt(i + 2)) && isHex(text.charAt(i + 3))
                    && isHex(text.charAt(i + 4)) && isHex(text.charAt(i + 5))) {
                    int v = Integer.parseInt(text.substring(i + 2, i + 6), 16);
                    if (v < 0x20) {
                        b.append(text, i, i + 6);
                    } else if (v == '"') {
                        b.append("\\\"");
                    } else if (v == '\\') {
                        b.append("\\\\");
                    } else {
                        b.append((char) v);
                    }
                    i += 6;
                    continue;
                }
                if (d == '/') {
                    b.append('/');
                } else {
                    b.append(c).append(d);
                }
                i += 2;
            }
            return spaced(whole(b.toString()));
        }

        /** A space right after each escape of a control character the next character would run into. */
        private static String spaced(String s) {
            int[] c = codePoints(s);
            StringBuilder out = new StringBuilder(s.length() + 16);
            int i = 0;
            while (i < c.length) {
                if (c[i] != '\\' || (i > 0 && c[i - 1] == '\\')) {
                    out.appendCodePoint(c[i++]);
                    continue;
                }
                int j = i;
                while (j < c.length && c[j] == '\\') {
                    j++;
                }
                int end = -1;
                if (((j - i) & 1) == 1 && j < c.length) {
                    int e = c[j];
                    if (e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
                        if (runsInto(c, j + 1)) {
                            end = j + 1;
                        }
                    } else if (e == 'u' && j + 5 <= c.length && c[j + 1] == '0' && c[j + 2] == '0'
                               && (c[j + 3] == '0' || c[j + 3] == '1') && isHex(c[j + 4])) {
                        boolean bracket = j + 5 < c.length && c[j + 5] == '[';
                        if (!bracket) {
                            if (runsInto(c, j + 5)) {
                                end = j + 5;
                            }
                        } else if (c[j + 3] == '1' && (c[j + 4] == 'b' || c[j + 4] == 'B')) {
                            // an escaped terminal colour code: ESC [ parameters and a final letter
                            int p = j + 6;
                            int q = p;
                            while (q < c.length && c[q] >= '0' && c[q] <= '?') {
                                q++;
                            }
                            if (q > p) {
                                if (q < c.length && asciiLetter(c[q]) && runsInto(c, q + 1)) {
                                    end = q + 1;
                                }
                            } else if (p + 1 < c.length && asciiLetter(c[p]) && asciiDigit(c[p + 1])) {
                                end = p + 1;
                            }
                        }
                    }
                }
                if (end > 0) {
                    for (int k = i; k < end; k++) {
                        out.appendCodePoint(c[k]);
                    }
                    out.append(' ');
                    i = end;
                } else {
                    for (int k = i; k < j; k++) {
                        out.append('\\');
                    }
                    i = j;
                }
            }
            return out.toString();
        }

        // ------------------------------------------------------------------ readings of escapes and colour codes

        /**
         * The end of the readable escape whose backslash run is {@code [i, j)}, or -1: four hex digits after a
         * {@code u}; one of {@code b f n r t} that the next character would run into (or followed by another run
         * of backslashes and a {@code u}); or a slash.
         */
        private static int escapeEnd(int[] c, int j) {
            if (j >= c.length) {
                return -1;
            }
            int e = c[j];
            if (e == 'u') {
                if (j + 5 <= c.length && isHex(c[j + 1]) && isHex(c[j + 2]) && isHex(c[j + 3]) && isHex(c[j + 4])) {
                    return j + 5;
                }
                return -1;
            }
            if (e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
                if (runsInto(c, j + 1)) {
                    return j + 1;
                }
                int k = j + 1;
                while (k < c.length && c[k] == '\\') {
                    k++;
                }
                return k > j + 1 && k < c.length && c[k] == 'u' ? j + 1 : -1;
            }
            return e == '/' ? j + 1 : -1;
        }

        private static int escapeChar(int[] c, int j) {
            switch (c[j]) {
                case 'u':
                    return Integer.parseInt(new String(c, j + 1, 4), 16);
                case 'b':
                    return '\b';
                case 'f':
                    return '\f';
                case 'n':
                    return '\n';
                case 'r':
                    return '\r';
                case 't':
                    return '\t';
                default:
                    return '/';
            }
        }

        /** The end of a terminal control sequence starting at i (ESC [ ... or CSI ..., or ESC and a final), or -1. */
        static int sequenceEnd(int[] c, int i) {
            int start = -1;
            if (c[i] == ESC && i + 1 < c.length && c[i + 1] == '[') {
                start = i + 2;
            } else if (c[i] == CSI) {
                start = i + 1;
            }
            if (start >= 0) {
                int j = start;
                while (j < c.length && c[j] >= 0x30 && c[j] <= 0x3F) {
                    j++;
                }
                while (j < c.length && c[j] >= 0x20 && c[j] <= 0x2F) {
                    j++;
                }
                if (j < c.length && c[j] >= 0x40 && c[j] <= 0x7E) {
                    return j + 1;
                }
            }
            if (c[i] == ESC) {
                int j = i + 1;
                while (j < c.length && c[j] >= 0x21 && c[j] <= 0x2F) {
                    j++;
                }
                if (j < c.length && c[j] >= 0x30 && c[j] <= 0x7E) {
                    return j + 1;
                }
            }
            return -1;
        }

        /**
         * The places around the escapes and colour codes of a text (256 characters on each side; places that meet
         * are one), read pass after pass with every pass kept, then once more with the colour codes taken out (a
         * space stays between a word and a number). "" when there is nothing to read.
         */
        static String readings(String text) {
            int[] c = codePoints(text);
            List<int[]> places = new ArrayList<>();
            int i = 0;
            while (i < c.length) {
                if (c[i] == '\\') {
                    if (i > 0 && c[i - 1] == '\\') {
                        i++;
                        continue;
                    }
                    int j = i;
                    while (j < c.length && c[j] == '\\') {
                        j++;
                    }
                    int end = escapeEnd(c, j);
                    if (end < 0) {
                        i = j;
                        continue;
                    }
                    place(places, i, end);
                    i = end;
                    continue;
                }
                if (c[i] == ESC || c[i] == CSI) {
                    int end = sequenceEnd(c, i);
                    if (end > 0) {
                        place(places, i, end);
                        i = end;
                        continue;
                    }
                }
                i++;
            }
            if (places.isEmpty()) {
                return "";
            }
            StringBuilder near = new StringBuilder();
            for (int[] p : places) {
                if (near.length() > 0) {
                    near.append('\n');
                }
                near.append(new String(c, p[0], Math.min(p[1], c.length) - p[0]));
            }
            List<String> out = new ArrayList<>();
            String current = near.toString();
            for (int pass = 0; pass < PASSES; pass++) {
                int[] found = {0};
                String next = readEscapes(current, found);
                if (found[0] == 0) {
                    break;
                }
                current = next;
                out.add(current);
            }
            String withoutCodes = withoutSequences(current);
            if (withoutCodes != null) {
                out.add(withoutCodes);
            }
            return whole(String.join("\n", out));
        }

        private static void place(List<int[]> places, int start, int end) {
            int a = Math.max(0, start - AROUND);
            int b = end + AROUND;
            if (!places.isEmpty() && a <= places.get(places.size() - 1)[1]) {
                places.get(places.size() - 1)[1] = b;
            } else {
                places.add(new int[] {a, b});
            }
        }

        /** One pass: every readable escape replaced by the character it stands for. */
        private static String readEscapes(String text, int[] found) {
            int[] c = codePoints(text);
            StringBuilder out = new StringBuilder(text.length());
            int i = 0;
            while (i < c.length) {
                if (c[i] == '\\' && (i == 0 || c[i - 1] != '\\')) {
                    int j = i;
                    while (j < c.length && c[j] == '\\') {
                        j++;
                    }
                    int end = escapeEnd(c, j);
                    if (end > 0) {
                        int n = j - i;
                        if ((n & (n - 1)) != 0) {
                            out.append('\\');      // one backslash is the text's own
                        }
                        out.appendCodePoint(escapeChar(c, j));
                        found[0]++;
                        i = end;
                        continue;
                    }
                    for (int k = i; k < j; k++) {
                        out.append('\\');
                    }
                    i = j;
                    continue;
                }
                out.appendCodePoint(c[i++]);
            }
            return out.toString();
        }

        /** The text with its terminal control sequences taken out, or null when it holds none. */
        private static String withoutSequences(String text) {
            int[] c = codePoints(text);
            int[] t = new int[c.length];
            int n = 0;
            boolean any = false;
            int i = 0;
            while (i < c.length) {
                if (c[i] == ESC || c[i] == CSI) {
                    int end = sequenceEnd(c, i);
                    if (end > 0) {
                        t[n++] = CSI;
                        any = true;
                        i = end;
                        continue;
                    }
                }
                t[n++] = c[i++];
            }
            if (!any) {
                return null;
            }
            StringBuilder out = new StringBuilder(n);
            int k = 0;
            while (k < n) {
                if (t[k] != CSI) {
                    out.appendCodePoint(t[k++]);
                    continue;
                }
                int run = k;
                while (k < n && t[k] == CSI) {
                    k++;
                }
                int before = run > 0 ? t[run - 1] : -1;
                int after = k < n ? t[k] : -1;
                // ASCII letters, digits and underscore only, so every language reads the same text.
                if ((letterOrUnderscore(before) && asciiDigit(after))
                    || (asciiDigit(before) && letterOrUnderscore(after))) {
                    out.append(' ');
                }
            }
            return out.toString();
        }

        private static boolean letterOrUnderscore(int cp) {
            return asciiLetter(cp) || cp == '_';
        }

        // ------------------------------------------------------------------ values, binary and our own JSON

        /** What a reading cut: any binary run, NUL bytes, data URI or bytes that are not UTF-8. */
        static final class Cut {
            boolean any;
        }

        private static final class Unreadable extends RuntimeException {
            private static final long serialVersionUID = 1L;

            Unreadable() {
                super(null, null, false, false);
            }
        }

        /** SDK values as plain ones: documents, numbers, blobs and buffers. */
        private static Object plain(Object v) {
            if (v instanceof Document) {
                return Plain.document((Document) v, 0);
            }
            if (v instanceof SdkNumber) {
                return new Json.JsonNumber(((SdkNumber) v).stringValue());
            }
            if (v instanceof SdkBytes) {
                return ((SdkBytes) v).asByteArray();
            }
            if (v instanceof ByteBuffer) {
                ByteBuffer d = ((ByteBuffer) v).duplicate();
                byte[] b = new byte[d.remaining()];
                d.get(b);
                return b;
            }
            if (v instanceof Optional) {
                return ((Optional<?>) v).orElse(null);
            }
            return v;
        }

        private static String text(Object value, Cut cut) {
            Object v = plain(value);
            if (v == null) {
                return "";
            }
            if (v instanceof byte[]) {
                String s = bytesText((byte[]) v, cut);
                return s == null ? null : cutText(decodeJsonText(s), cut);
            }
            if (v instanceof CharSequence) {
                return cutText(decodeJsonText(v.toString()), cut);
            }
            if (v instanceof Boolean || v instanceof Number || v instanceof Map || v instanceof List
                || v instanceof Object[]) {
                return jsonText(v, cut);
            }
            String s;
            try {
                s = String.valueOf(v);
            } catch (RuntimeException e) {
                throw new Unreadable();
            }
            return cutText(decodeJsonText(s), cut);
        }

        private static String jsonText(Object value, Cut cut) {
            StringBuilder out = new StringBuilder();
            write(value, out, 0, cut);
            return legible(out.toString());
        }

        /** Strict UTF-8 (no replacement), or null. */
        static String utf8OrNull(byte[] bytes) {
            try {
                return StandardCharsets.UTF_8.newDecoder()
                                             .onMalformedInput(CodingErrorAction.REPORT)
                                             .onUnmappableCharacter(CodingErrorAction.REPORT)
                                             .decode(ByteBuffer.wrap(bytes))
                                             .toString();
            } catch (CharacterCodingException e) {
                return null;
            }
        }

        /** Bytes are text when they are valid UTF-8; each run of NUL characters is binary. */
        private static String bytesText(byte[] data, Cut cut) {
            String text = utf8OrNull(data);
            if (text == null) {
                return null;
            }
            if (text.indexOf('\u0000') < 0) {
                return text;
            }
            cut.any = true;
            StringBuilder b = new StringBuilder(text.length());
            int i = 0;
            while (i < text.length()) {
                if (text.charAt(i) == '\u0000') {
                    while (i < text.length() && text.charAt(i) == '\u0000') {
                        i++;
                    }
                    b.append(BINARY);
                } else {
                    b.append(text.charAt(i++));
                }
            }
            return b.toString();
        }

        private static boolean base64Unit(int[] c, int i) {
            int x = c[i];
            return (x >= 'A' && x <= 'Z') || (x >= 'a' && x <= 'z') || (x >= '0' && x <= '9') || x == '+' || x == '/'
                   || x == '=' || x == '-' || x == '_' || (x == '\\' && i + 1 < c.length && c[i + 1] == '/');
        }

        private static boolean alnum(int x) {
            return (x >= 'A' && x <= 'Z') || (x >= 'a' && x <= 'z') || (x >= '0' && x <= '9');
        }

        /**
         * Each run of 1,024 or more base64 characters that holds a letter or digit becomes {@code [binary]}; a text
         * that starts with a base64 data URI is unreadable (its payload is cut only as a run).
         */
        static String cutText(String text, Cut cut) {
            int[] c = codePoints(text);
            if (dataUri(c)) {
                cut.any = true;
            }
            StringBuilder out = null;
            int i = 0;
            int copied = 0;
            while (i < c.length) {
                if (!base64Unit(c, i)) {
                    i++;
                    continue;
                }
                int j = i;
                boolean letters = false;
                while (j < c.length && base64Unit(c, j)) {
                    letters |= alnum(c[j]);
                    j++;
                }
                if (j - i >= BINARY_RUN && letters) {
                    if (out == null) {
                        out = new StringBuilder(text.length());
                    }
                    out.append(new String(c, copied, i - copied)).append(BINARY);
                    copied = j;
                    cut.any = true;
                }
                i = j;
            }
            if (out == null) {
                return text;
            }
            out.append(new String(c, copied, c.length - copied));
            return out.toString();
        }

        private static boolean dataUri(int[] c) {
            int i = 0;
            while (i < c.length && isWhite(c[i])) {
                i++;
            }
            String head = "data:";
            for (int k = 0; k < head.length(); k++) {
                if (i + k >= c.length || lower(c[i + k]) != head.charAt(k)) {
                    return false;
                }
            }
            int p = i + head.length();
            int comma = -1;
            for (int k = p; k < c.length && k <= p + 200 + 8; k++) {
                if (c[k] == ',') {
                    comma = k;
                    break;
                }
            }
            if (comma < 0 || comma - 7 < p || comma - 7 - p > 200) {
                return false;
            }
            String mark = ";base64";
            for (int k = 0; k < mark.length(); k++) {
                if (lower(c[comma - 7 + k]) != mark.charAt(k)) {
                    return false;
                }
            }
            return true;
        }

        private static void write(Object value, StringBuilder out, int depth, Cut cut) {
            Object v = plain(value);
            if (v == null) {
                out.append("null");
            } else if (v instanceof Boolean) {
                out.append((Boolean) v ? "true" : "false");
            } else if (v instanceof Number) {
                out.append(Json.number((Number) v));
            } else if (v instanceof CharSequence) {
                out.append(literal(v.toString(), cut));
            } else if (v instanceof byte[]) {
                String s = bytesText((byte[]) v, cut);
                if (s == null) {                          // bytes that are not UTF-8 inside a value: one binary run
                    cut.any = true;
                    s = BINARY;
                }
                out.append(literal(s, cut));
            } else if (v instanceof Map || v instanceof List || v instanceof Object[]) {
                if (depth >= MAX_DEPTH) {
                    throw new Unreadable();
                }
                if (v instanceof Map) {
                    List<Map.Entry<String, Object>> members = new ArrayList<>();
                    for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                        members.add(new java.util.AbstractMap.SimpleEntry<>(name(e.getKey()), e.getValue()));
                    }
                    members.sort((x, y) -> compareCodePoints(x.getKey(), y.getKey()));
                    out.append('{');
                    for (int i = 0; i < members.size(); i++) {
                        if (i > 0) {
                            out.append(',');
                        }
                        out.append(literal(members.get(i).getKey(), cut)).append(':');
                        write(members.get(i).getValue(), out, depth + 1, cut);
                    }
                    out.append('}');
                } else {
                    List<?> items = v instanceof List ? (List<?>) v : Arrays.asList((Object[]) v);
                    out.append('[');
                    for (int i = 0; i < items.size(); i++) {
                        if (i > 0) {
                            out.append(',');
                        }
                        write(items.get(i), out, depth + 1, cut);
                    }
                    out.append(']');
                }
            } else {
                String s;
                try {
                    s = String.valueOf(v);
                } catch (RuntimeException e) {
                    throw new Unreadable();
                }
                out.append(literal(s, cut));
            }
        }

        /** A member name as JSON writes it: a string as it is (lone surrogates replaced), other keys as JSON. */
        private static String name(Object key) {
            Object k = plain(key);
            if (k instanceof CharSequence) {
                return whole(k.toString());
            }
            if (k == null) {
                return "null";
            }
            if (k instanceof Boolean) {
                return (Boolean) k ? "true" : "false";
            }
            if (k instanceof Number) {
                return Json.number((Number) k);
            }
            try {
                return whole(String.valueOf(k));
            } catch (RuntimeException e) {
                throw new Unreadable();
            }
        }

        /** A string's reading, binary runs cut, as a JSON string literal (escaping only quote, backslash, controls). */
        private static String literal(String s, Cut cut) {
            return Json.quote(cutText(decodeJsonText(s), cut));
        }
    }

    // ----------------------------------------------------------------------
    // JSON: a strict reader (RFC 8259) and a small writer
    // ----------------------------------------------------------------------

    static final class Json {
        /** What {@link #parse} returns for a text that is not JSON. */
        static final Object NOT_JSON = new Object();

        /** A number by its literal, so a body written again keeps it exactly. */
        static final class JsonNumber extends Number {
            private static final long serialVersionUID = 1L;
            final String literal;

            JsonNumber(String literal) {
                this.literal = literal;
            }

            boolean isInteger() {
                return literal.indexOf('.') < 0 && literal.indexOf('e') < 0 && literal.indexOf('E') < 0;
            }

            @Override
            public int intValue() {
                return new BigDecimal(literal).intValue();
            }

            @Override
            public long longValue() {
                return new BigDecimal(literal).longValue();
            }

            @Override
            public float floatValue() {
                return (float) doubleValue();
            }

            @Override
            public double doubleValue() {
                return Double.parseDouble(literal);
            }

            @Override
            public String toString() {
                return literal;
            }
        }

        /** Written verbatim (log values). */
        static final class Raw {
            final String text;

            Raw(String text) {
                this.text = text;
            }
        }

        private static final class NotJson extends RuntimeException {
            private static final long serialVersionUID = 1L;
            static final NotJson INSTANCE = new NotJson();

            private NotJson() {
                super(null, null, false, false);
            }
        }

        private final String s;
        private final int n;
        private final List<String> strings;
        private final boolean build;
        private int i;
        private int depth;

        private Json(String s, boolean build, List<String> strings) {
            this.s = s;
            this.n = s.length();
            this.build = build;
            this.strings = strings;
        }

        /**
         * A JSON text as plain values (maps keep member order; a repeated name keeps its first place and its last
         * value), or {@link #NOT_JSON}. Strict: no NaN or Infinity, comments, trailing commas, raw control
         * characters in strings or byte order mark; numbers of any size; nesting at most 512 deep.
         */
        static Object parse(String text) {
            if (text == null) {
                return NOT_JSON;
            }
            Json p = new Json(text, true, null);
            try {
                p.ws();
                Object v = p.value();
                p.ws();
                return p.i == p.n ? v : NOT_JSON;
            } catch (NotJson | StackOverflowError e) {
                return NOT_JSON;
            }
        }

        /**
         * The strings of a JSON text whose value is an object, an array or a string (names and values, decoded,
         * in document order, duplicates included), or null for any other text.
         */
        static List<String> strings(String text) {
            int k = 0;
            while (k < text.length() && " \t\n\r".indexOf(text.charAt(k)) >= 0) {
                k++;
            }
            if (k >= text.length() || "{[\"".indexOf(text.charAt(k)) < 0) {
                return null;
            }
            Json p = new Json(text, false, new ArrayList<>());
            try {
                p.ws();
                p.value();
                p.ws();
                return p.i == p.n ? p.strings : null;
            } catch (NotJson | StackOverflowError e) {
                return null;
            }
        }

        private void ws() {
            while (i < n) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    i++;
                } else {
                    break;
                }
            }
        }

        private static NotJson fail() {
            return NotJson.INSTANCE;
        }

        private Object value() {
            if (i >= n) {
                throw fail();
            }
            char c = s.charAt(i);
            switch (c) {
                case '{':
                    return object();
                case '[':
                    return array();
                case '"':
                    return string();
                case 't':
                    return literal("true", Boolean.TRUE);
                case 'f':
                    return literal("false", Boolean.FALSE);
                case 'n':
                    return literal("null", null);
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return number();
                    }
                    throw fail();
            }
        }

        private Object literal(String word, Object v) {
            if (!s.startsWith(word, i)) {
                throw fail();
            }
            i += word.length();
            return v;
        }

        private Object object() {
            if (++depth > AirsText.MAX_DEPTH) {
                throw fail();
            }
            i++;
            Map<String, Object> m = build ? new LinkedHashMap<>() : null;
            ws();
            if (i < n && s.charAt(i) == '}') {
                i++;
                depth--;
                return m;
            }
            while (true) {
                ws();
                if (i >= n || s.charAt(i) != '"') {
                    throw fail();
                }
                String key = string();
                ws();
                if (i >= n || s.charAt(i) != ':') {
                    throw fail();
                }
                i++;
                ws();
                Object v = value();
                if (build) {
                    m.put(key, v);
                }
                ws();
                if (i >= n) {
                    throw fail();
                }
                char c = s.charAt(i++);
                if (c == ',') {
                    continue;
                }
                if (c == '}') {
                    depth--;
                    return m;
                }
                throw fail();
            }
        }

        private Object array() {
            if (++depth > AirsText.MAX_DEPTH) {
                throw fail();
            }
            i++;
            List<Object> l = build ? new ArrayList<>() : null;
            ws();
            if (i < n && s.charAt(i) == ']') {
                i++;
                depth--;
                return l;
            }
            while (true) {
                ws();
                Object v = value();
                if (build) {
                    l.add(v);
                }
                ws();
                if (i >= n) {
                    throw fail();
                }
                char c = s.charAt(i++);
                if (c == ',') {
                    continue;
                }
                if (c == ']') {
                    depth--;
                    return l;
                }
                throw fail();
            }
        }

        private String string() {
            i++;
            StringBuilder b = new StringBuilder();
            while (true) {
                if (i >= n) {
                    throw fail();
                }
                char c = s.charAt(i++);
                if (c == '"') {
                    String out = b.toString();
                    if (strings != null) {
                        strings.add(out);
                    }
                    return out;
                }
                if (c < 0x20) {
                    throw fail();
                }
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                if (i >= n) {
                    throw fail();
                }
                char e = s.charAt(i++);
                switch (e) {
                    case '"':
                        b.append('"');
                        break;
                    case '\\':
                        b.append('\\');
                        break;
                    case '/':
                        b.append('/');
                        break;
                    case 'b':
                        b.append('\b');
                        break;
                    case 'f':
                        b.append('\f');
                        break;
                    case 'n':
                        b.append('\n');
                        break;
                    case 'r':
                        b.append('\r');
                        break;
                    case 't':
                        b.append('\t');
                        break;
                    case 'u':
                        if (i + 4 > n) {
                            throw fail();
                        }
                        for (int k = i; k < i + 4; k++) {
                            if (!AirsText.isHex(s.charAt(k))) {
                                throw fail();
                            }
                        }
                        b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                        break;
                    default:
                        throw fail();
                }
            }
        }

        private Object number() {
            int start = i;
            if (s.charAt(i) == '-') {
                i++;
            }
            if (i >= n) {
                throw fail();
            }
            if (s.charAt(i) == '0') {
                i++;
            } else if (s.charAt(i) >= '1' && s.charAt(i) <= '9') {
                while (i < n && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
                    i++;
                }
            } else {
                throw fail();
            }
            if (i < n && s.charAt(i) == '.') {
                i++;
                int digits = i;
                while (i < n && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
                    i++;
                }
                if (i == digits) {
                    throw fail();
                }
            }
            if (i < n && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                i++;
                if (i < n && (s.charAt(i) == '+' || s.charAt(i) == '-')) {
                    i++;
                }
                int digits = i;
                while (i < n && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
                    i++;
                }
                if (i == digits) {
                    throw fail();
                }
            }
            return build ? new JsonNumber(s.substring(start, i)) : null;
        }

        // ------------------------------------------------------------------ writing

        /** A value as compact JSON: members in their order, strings with lone surrogates replaced. */
        static String write(Object v) {
            StringBuilder b = new StringBuilder();
            write(v, b);
            return b.toString();
        }

        private static void write(Object v, StringBuilder b) {
            if (v == null) {
                b.append("null");
            } else if (v instanceof Raw) {
                b.append(((Raw) v).text);
            } else if (v instanceof CharSequence) {
                b.append(quote(v.toString()));
            } else if (v instanceof Boolean) {
                b.append((Boolean) v ? "true" : "false");
            } else if (v instanceof JsonNumber) {
                b.append(((JsonNumber) v).literal);
            } else if (v instanceof Number) {
                b.append(number((Number) v));
            } else if (v instanceof Map) {
                b.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                    if (!first) {
                        b.append(',');
                    }
                    first = false;
                    b.append(quote(String.valueOf(e.getKey()))).append(':');
                    write(e.getValue(), b);
                }
                b.append('}');
            } else if (v instanceof Collection) {
                b.append('[');
                boolean first = true;
                for (Object o : (Collection<?>) v) {
                    if (!first) {
                        b.append(',');
                    }
                    first = false;
                    write(o, b);
                }
                b.append(']');
            } else if (v instanceof byte[]) {
                b.append(quote(Base64.getEncoder().encodeToString((byte[]) v)));
            } else {
                b.append(quote(String.valueOf(v)));
            }
        }

        /** A JSON string literal: quote, backslash and control characters escaped, everything else as itself. */
        static String quote(String raw) {
            String s = AirsText.whole(raw);
            StringBuilder b = new StringBuilder(s.length() + 2);
            b.append('"');
            for (int k = 0; k < s.length(); k++) {
                char c = s.charAt(k);
                switch (c) {
                    case '"':
                        b.append("\\\"");
                        break;
                    case '\\':
                        b.append("\\\\");
                        break;
                    case '\n':
                        b.append("\\n");
                        break;
                    case '\r':
                        b.append("\\r");
                        break;
                    case '\t':
                        b.append("\\t");
                        break;
                    case '\b':
                        b.append("\\b");
                        break;
                    case '\f':
                        b.append("\\f");
                        break;
                    default:
                        if (c < 0x20) {
                            b.append("\\u00").append(Character.forDigit(c >> 4, 16)).append(Character.forDigit(c & 0xf, 16));
                        } else {
                            b.append(c);
                        }
                }
            }
            return b.append('"').toString();
        }

        /** Integers as their digits; other finite numbers in the shortest form that reads back; others as null. */
        static String number(Number v) {
            if (v instanceof JsonNumber) {
                JsonNumber j = (JsonNumber) v;
                if (j.isInteger()) {
                    return integerText(j.literal);
                }
                return floating(j.doubleValue());
            }
            if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte
                || v instanceof BigInteger || v instanceof AtomicInteger || v instanceof AtomicLong) {
                return v.toString();
            }
            return floating(v.doubleValue());
        }

        /**
         * An integer literal as decimal digits, in time linear in its length (a round trip through BigInteger
         * takes time that grows with the square of it): the literal itself, without a plus sign or leading zeros,
         * and "0" for minus zero. A literal that is not ASCII digits goes through BigInteger, as before.
         */
        static String integerText(String literal) {
            int n = literal.length();
            int start = n > 0 && (literal.charAt(0) == '-' || literal.charAt(0) == '+') ? 1 : 0;
            if (start == n) {
                return new BigInteger(literal).toString();
            }
            for (int k = start; k < n; k++) {
                char c = literal.charAt(k);
                if (c < '0' || c > '9') {
                    return new BigInteger(literal).toString();
                }
            }
            int first = start;
            while (first < n - 1 && literal.charAt(first) == '0') {
                first++;
            }
            boolean zero = first == n - 1 && literal.charAt(first) == '0';
            boolean minus = literal.charAt(0) == '-' && !zero;
            if (first == start && (start == 0 || minus)) {
                return literal;
            }
            return minus ? "-" + literal.substring(first) : literal.substring(first);
        }

        /**
         * True when a number is zero. A literal is read digit by digit, in time linear in its length, never
         * through BigDecimal (which takes time that grows with the square of it).
         */
        static boolean isZero(Number v) {
            if (v instanceof JsonNumber) {
                String s = ((JsonNumber) v).literal;
                boolean digit = false;
                for (int k = 0; k < s.length(); k++) {
                    char c = s.charAt(k);
                    if (c == 'e' || c == 'E') {
                        break;                            // an exponent leaves zero zero
                    }
                    if (c >= '1' && c <= '9') {
                        return false;
                    }
                    if (c == '0') {
                        digit = true;
                    } else if (c != '-' && c != '+' && c != '.') {
                        return new BigDecimal(s).signum() == 0;   // not a plain literal: as before
                    }
                }
                return digit;
            }
            if (v instanceof BigDecimal) {
                return ((BigDecimal) v).signum() == 0;
            }
            if (v instanceof BigInteger) {
                return ((BigInteger) v).signum() == 0;
            }
            if (v instanceof Double || v instanceof Float) {
                return v.doubleValue() == 0;
            }
            if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte
                || v instanceof AtomicInteger || v instanceof AtomicLong) {
                return v.longValue() == 0;
            }
            return new BigDecimal(v.toString()).signum() == 0;
        }

        /** A finite double as Python writes it (shortest digits; exponent below 1e-4 and from 1e16), else null. */
        static String floating(double d) {
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                return "null";
            }
            if (d == 0) {
                return 1 / d < 0 ? "-0.0" : "0.0";
            }
            BigDecimal bd = new BigDecimal(Double.toString(Math.abs(d))).stripTrailingZeros();
            String digits = bd.unscaledValue().toString();
            int point = digits.length() - bd.scale();     // the decimal point sits after this many digits
            StringBuilder b = new StringBuilder(d < 0 ? "-" : "");
            if (point > -4 && point <= 16) {
                if (point <= 0) {
                    b.append("0.");
                    for (int k = 0; k < -point; k++) {
                        b.append('0');
                    }
                    b.append(digits);
                } else if (point < digits.length()) {
                    b.append(digits, 0, point).append('.').append(digits.substring(point));
                } else {
                    b.append(digits);
                    for (int k = digits.length(); k < point; k++) {
                        b.append('0');
                    }
                    b.append(".0");
                }
            } else {
                int exp = point - 1;
                b.append(digits.charAt(0));
                if (digits.length() > 1) {
                    b.append('.').append(digits.substring(1));
                }
                b.append('e').append(exp < 0 ? '-' : '+');
                String e = Integer.toString(Math.abs(exp));
                if (e.length() < 2) {
                    b.append('0');
                }
                b.append(e);
            }
            return b.toString();
        }
    }

    // ----------------------------------------------------------------------
    // configuration
    // ----------------------------------------------------------------------

    /** Fluent configuration; every option has a safe default, so {@code builder().build()} works. */
    public static final class Builder {
        private String appName;
        private String profileName;
        private String profileId;
        private String sessionId;
        private String appUser;
        private OnBlock onBlock = OnBlock.RAISE;
        private BiConsumer<String, JsonNode> onVerdict;
        private Posture onError = Posture.BLOCK;
        private Posture onUnscannable = Posture.BLOCK;
        private boolean strictVerdict = false;
        private boolean applyMaskedData = false;
        private boolean scanPrompt = true;
        private boolean scanResponse = true;
        private boolean scanToolCalls = true;
        private String toolServerName = DEFAULT_TOOL_SERVER_NAME;
        private StreamMode streamMode = StreamMode.OBSERVE;
        private int chunkChars = AirsText.CHUNK_CHARS;
        private Duration timeout = Duration.ofSeconds(10);
        private String endpoint;
        private java.util.function.UnaryOperator<String> environment = System::getenv;

        private Builder() {
        }

        /** Where the PRISMA_AIRS_* variables are read: the process environment, unless a test gives another. */
        Builder environment(java.util.function.UnaryOperator<String> environment) {
            this.environment = requireNonNull(environment, "environment");
            return this;
        }

        /** Appended to the repo prefix: {@code metadata.app_name = "AWS-Bedrock-<appName>"}. */
        public Builder appName(String appName) {
            this.appName = appName;
            return this;
        }

        /** Overrides PRISMA_AIRS_PROFILE_NAME. */
        public Builder profileName(String profileName) {
            this.profileName = profileName;
            return this;
        }

        /** AI profile UUID; name or id must resolve. */
        public Builder profileId(String profileId) {
            this.profileId = profileId;
            return this;
        }

        /**
         * Default {@code session_id} for every call through this interceptor. A server shares one client across
         * conversations, so set it per call with the {@link #SESSION_ID} execution attribute instead.
         */
        public Builder sessionId(String sessionId) {
            this.sessionId = sessionId;
            return this;
        }

        /** Default {@code metadata.app_user}; set it per call with the {@link #APP_USER} execution attribute. */
        public Builder appUser(String appUser) {
            this.appUser = appUser;
            return this;
        }

        /** RAISE (default) or RESPOND -- see {@link OnBlock} for the prompt-leg caveat. */
        public Builder onBlock(OnBlock onBlock) {
            this.onBlock = requireNonNull(onBlock, "onBlock");
            return this;
        }

        /** Observer invoked as {@code (leg, verdict)} for every scan verdict, allow or block. */
        public Builder onVerdict(BiConsumer<String, JsonNode> onVerdict) {
            this.onVerdict = onVerdict;
            return this;
        }

        /**
         * BLOCK (default) or ALLOW when AIRS is unreachable, times out, answers 5xx or 429, or answers something
         * that is not a verdict. A refusal (any other 4xx or a 3xx) blocks under both.
         */
        public Builder onError(Posture onError) {
            this.onError = requireNonNull(onError, "onError");
            return this;
        }

        /**
         * BLOCK (default) or ALLOW when content cannot be read as text (images, audio, video, binary, a shape this
         * release does not know) or nothing can be extracted. Under ALLOW the readable text is still scanned.
         */
        public Builder onUnscannable(Posture onUnscannable) {
            this.onUnscannable = requireNonNull(onUnscannable, "onUnscannable");
            return this;
        }

        /** Treat a detection-service timeout/error inside an allow verdict per the onError posture. */
        public Builder strictVerdict(boolean strictVerdict) {
            this.strictVerdict = strictVerdict;
            return this;
        }

        /**
         * When a reply's verdict carries a masked copy ({@code response_masked_data}) and DLP is its only
         * detection, the masked text replaces the reply's text where it came from. If any masked character does
         * not map back to a text block, or the reply holds another copy of its text that cannot be rewritten (token
         * log probabilities, token likelihoods or tokens, an audio transcript, cited spans or the conversation
         * repeated, a guardrail trace, the model's own Converse response fields), the reply is withheld
         * ({@code mask_unappliable}); the unmasked original is never delivered. Default false.
         */
        public Builder applyMaskedData(boolean applyMaskedData) {
            this.applyMaskedData = applyMaskedData;
            return this;
        }

        public Builder scanPrompt(boolean scanPrompt) {
            this.scanPrompt = scanPrompt;
            return this;
        }

        /** Scan replies, streamed ones included. */
        public Builder scanResponse(boolean scanResponse) {
            this.scanResponse = scanResponse;
            return this;
        }

        /**
         * Also scan every tool call the model writes as a {@code tool_event} (default true). Turn off only where
         * a gateway or agent seat already scans the tools; the reply scan still reads the calls either way.
         */
        public Builder scanToolCalls(boolean scanToolCalls) {
            this.scanToolCalls = scanToolCalls;
            return this;
        }

        /** The {@code server_name} of those tool events (default {@link #DEFAULT_TOOL_SERVER_NAME}). */
        public Builder toolServerName(String toolServerName) {
            if (toolServerName == null || toolServerName.isBlank()) {
                throw new IllegalArgumentException("toolServerName must not be blank");
            }
            this.toolServerName = toolServerName;
            return this;
        }

        /** OBSERVE (default) or HOLD -- how a streamed reply meets its scan. */
        public Builder streamMode(StreamMode streamMode) {
            this.streamMode = requireNonNull(streamMode, "streamMode");
            return this;
        }

        /** Characters per scan when long text is split (default 20,000; 1,000 to 90,000). */
        public Builder chunkChars(int chunkChars) {
            if (chunkChars < MIN_CHUNK_CHARS || chunkChars > MAX_CHUNK_CHARS) {
                throw new IllegalArgumentException("chunkChars must be between " + MIN_CHUNK_CHARS + " and "
                                                   + MAX_CHUNK_CHARS);
            }
            this.chunkChars = chunkChars;
            return this;
        }

        /** Per-scan cap on the whole exchange (headers and body). Default 10 seconds. */
        public Builder timeout(Duration timeout) {
            if (timeout == null || timeout.isNegative() || timeout.isZero()) {
                throw new IllegalArgumentException("timeout must be positive");
            }
            this.timeout = timeout;
            return this;
        }

        /** Overrides PRISMA_AIRS_URL. HTTPS enforced, redirects refused. */
        public Builder endpoint(String endpoint) {
            this.endpoint = endpoint;
            return this;
        }

        public PrismaAirsInterceptor build() {
            return new PrismaAirsInterceptor(this);
        }

        /** The settings as a map (diagnostics and tests). */
        Map<String, Object> describe() {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("scanPrompt", scanPrompt);
            d.put("scanResponse", scanResponse);
            d.put("scanToolCalls", scanToolCalls);
            d.put("toolServerName", toolServerName);
            d.put("streamMode", streamMode.name());
            d.put("chunkChars", chunkChars);
            d.put("onError", onError.name());
            d.put("onUnscannable", onUnscannable.name());
            d.put("applyMaskedData", applyMaskedData);
            d.put("onBlock", onBlock.name());
            return d;
        }

        private static <T> T requireNonNull(T value, String name) {
            if (value == null) {
                throw new IllegalArgumentException(name + " must not be null");
            }
            return value;
        }
    }
}

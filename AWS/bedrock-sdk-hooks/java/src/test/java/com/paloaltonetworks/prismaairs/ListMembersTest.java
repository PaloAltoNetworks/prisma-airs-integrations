package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelResponse;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamResponseHandler;

/**
 * A member that must be a list and holds another value (a number, true, a string, an object) makes the request or the
 * reply unreadable, so onUnscannable applies (block by default), and the text beside it is still read: the readers
 * never fail on it. The members: the citations of a message-dialect text block, the content and the citations of a
 * citationsContent block, the passages (sourceContent) of a citation, the content of an embedding input, the tool calls
 * of a text reply, the tool calls of a streamed delta, and the citations a stream adds to a block. A list reads as
 * before, and null holds nothing (but in an embedding input, which needs its content).
 */
class ListMembersTest extends ChainTestBase {

    private static final String CARD = "4111 1111 1111 1111";
    private static final String CLEAN = "Paris is the capital of France.";
    private static final String SENTENCE = "Use " + CARD + " for order 7.";
    private static final String ASK = "Which city is the capital of France?";
    private static final String CHAT_ASK = "{\"messages\":[{\"role\":\"user\",\"content\":\"" + ASK + "\"}]}";
    private static final Map<String, Object> VALUES = new LinkedHashMap<>();
    private static final Map<String, Object> METRICS = obj("inputTokenCount", 9, "outputTokenCount", 7);

    /** A reader: the body holding a value in the member beside the readable text, and the member holding a list whose
     *  item holds the text. A stream's body is its list of chunks. */
    private static final class Reader {
        final BiFunction<Object, String, Object> holding;
        final Function<String, Object> listing;
        final boolean stream;

        Reader(BiFunction<Object, String, Object> holding, Function<String, Object> listing, boolean stream) {
            this.holding = holding;
            this.listing = listing;
            this.stream = stream;
        }
    }

    private static final Map<String, Reader> REPLIES = new LinkedHashMap<>();
    private static final Map<String, Reader> REQUESTS = new LinkedHashMap<>();

    static {
        VALUES.put("number", 7);
        VALUES.put("true", true);
        VALUES.put("string", "See the atlas.");
        VALUES.put("object", obj("text", "See the atlas."));

        REPLIES.put("text-block-citations", new Reader(
            (v, t) -> messageReply(obj("type", "text", "text", t, "citations", v)),
            t -> messageReply(obj("type", "text", "text", CLEAN, "citations", list(cite(t)))), false));
        REPLIES.put("cited-content", new Reader(
            (v, t) -> converseShaped(t, obj("citationsContent", obj("content", v, "citations", list()))),
            t -> converseShaped(CLEAN, obj("citationsContent", obj("content", list(obj("text", t)),
                                                                   "citations", list()))), false));
        REPLIES.put("citations", new Reader(
            (v, t) -> converseShaped(t, obj("citationsContent", obj("content", atlas(), "citations", v))),
            t -> converseShaped(CLEAN, obj("citationsContent", obj("content", atlas(),
                                                                    "citations", list(obj("title", t))))), false));
        REPLIES.put("citation-passages", new Reader(
            (v, t) -> converseShaped(t, obj("citationsContent", obj("content", atlas(),
                "citations", list(obj("title", "Atlas", "sourceContent", v))))),
            t -> converseShaped(CLEAN, obj("citationsContent", obj("content", atlas(),
                "citations", list(obj("title", "Atlas", "sourceContent", list(obj("text", t))))))), false));
        REPLIES.put("text-reply-tool-calls", new Reader(
            (v, t) -> obj("response_id", "r1", "text", t, "generation_id", "g1", "finish_reason", "COMPLETE",
                          "tool_calls", v),
            t -> obj("response_id", "r1", "text", CLEAN, "generation_id", "g1", "finish_reason", "COMPLETE",
                     "tool_calls", list(obj("name", "lookup", "parameters", obj("note", t)))), false));
        REPLIES.put("streamed-text-block-citations", new Reader(
            (v, t) -> messageEvents(v, t, null), t -> messageEvents(list(cite(t)), CLEAN, null), true));
        REPLIES.put("streamed-citations-delta", new Reader(
            (v, t) -> messageEvents(v, t, cite("Paris")), t -> messageEvents(list(), CLEAN, cite(t)), true));
        REPLIES.put("streamed-delta-tool-calls", new Reader(
            (v, t) -> deltaChunks(v, t),
            t -> deltaChunks(list(obj("index", 0, "id", "call_1", "type", "function", "function", obj(
                "name", "lookup", "arguments", TestJson.write(obj("note", t))))), "Atlas"), true));

        REQUESTS.put("text-block-citations", new Reader(
            (v, t) -> obj("max_tokens", 50, "messages", list(obj("role", "user", "content", list(
                obj("type", "text", "text", t, "citations", v))))),
            t -> obj("max_tokens", 50, "messages", list(obj("role", "user", "content", list(
                obj("type", "text", "text", ASK, "citations", list(cite(t))))))), false));
        REQUESTS.put("cited-content", new Reader(
            (v, t) -> userBlocks(t, obj("citationsContent", obj("content", v, "citations", list()))),
            t -> userBlocks(ASK, obj("citationsContent", obj("content", list(obj("text", t)), "citations", list()))),
            false));
        REQUESTS.put("citations", new Reader(
            (v, t) -> userBlocks(t, obj("citationsContent", obj("content", atlas(), "citations", v))),
            t -> userBlocks(ASK, obj("citationsContent", obj("content", atlas(), "citations", list(obj("title", t))))),
            false));
        REQUESTS.put("citation-passages", new Reader(
            (v, t) -> userBlocks(t, obj("citationsContent", obj("content", atlas(),
                "citations", list(obj("title", "Atlas", "sourceContent", v))))),
            t -> userBlocks(ASK, obj("citationsContent", obj("content", atlas(),
                "citations", list(obj("title", "Atlas", "sourceContent", list(obj("text", t))))))), false));
        REQUESTS.put("embed-input-content", new Reader(
            (v, t) -> obj("inputs", list(t, obj("content", v))),
            t -> obj("inputs", list(ASK, obj("content", list(obj("type", "text", "text", t))))), false));
    }

    /** An object of the given members, in order; null values are kept. */
    private static Map<String, Object> obj(Object... members) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < members.length; i += 2) {
            m.put((String) members[i], members[i + 1]);
        }
        return m;
    }

    private static List<Object> list(Object... items) {
        return new ArrayList<>(Arrays.asList(items));
    }

    private static List<Object> atlas() {
        return list(obj("text", "See the atlas."));
    }

    private static Map<String, Object> cite(String cited) {
        return obj("type", "char_location", "cited_text", cited, "document_index", 0, "start_char_index", 0,
                   "end_char_index", cited.length());
    }

    private static Map<String, Object> messageReply(Map<String, Object> block) {
        return obj("id", "msg_1", "type", "message", "role", "assistant", "stop_reason", "end_turn",
                   "content", list(block));
    }

    private static Map<String, Object> converseShaped(String text, Map<String, Object> block) {
        return obj("output", obj("message", obj("role", "assistant", "content", list(obj("text", text), block))),
                   "stopReason", "end_turn");
    }

    private static Map<String, Object> userBlocks(String text, Map<String, Object> block) {
        return obj("messages", list(obj("role", "user", "content", list(obj("text", text), block))));
    }

    /** A streamed message-dialect reply: a text block that starts with these citations, its text, and a citation
     *  delta when one is given. */
    private static List<Object> messageEvents(Object startCitations, String text, Map<String, Object> deltaCitation) {
        List<Object> events = list(
            obj("type", "message_start", "message", obj("id", "msg_1", "type", "message", "role", "assistant",
                                                        "content", list())),
            obj("type", "content_block_start", "index", 0,
                "content_block", obj("type", "text", "text", "", "citations", startCitations)),
            obj("type", "content_block_delta", "index", 0, "delta", obj("type", "text_delta", "text", text)));
        if (deltaCitation != null) {
            events.add(obj("type", "content_block_delta", "index", 0,
                           "delta", obj("type", "citations_delta", "citation", deltaCitation)));
        }
        events.add(obj("type", "content_block_stop", "index", 0));
        events.add(obj("type", "message_delta", "delta", obj("stop_reason", "end_turn")));
        events.add(obj("type", "message_stop", "amazon-bedrock-invocationMetrics", METRICS));
        return events;
    }

    /** A streamed chat reply whose second delta holds these tool calls and, after them, an annotation with this
     *  title. */
    private static List<Object> deltaChunks(Object toolCalls, String title) {
        return list(
            obj("choices", list(obj("index", 0, "delta", obj("role", "assistant", "content", "The atlas says so.")))),
            obj("choices", list(obj("index", 0, "delta", obj("tool_calls", toolCalls, "annotations", list(obj(
                "type", "url_citation", "url_citation", obj("title", title, "url", "https://example.com/atlas"))))))),
            obj("choices", list(obj("index", 0, "delta", obj(), "finish_reason", "stop")),
                "amazon-bedrock-invocationMetrics", METRICS));
    }

    static Stream<Arguments> replyCases() {
        List<Arguments> out = new ArrayList<>();
        for (String reader : REPLIES.keySet()) {
            for (String kind : VALUES.keySet()) {
                out.add(Arguments.of(reader, kind));
            }
        }
        return out.stream();
    }

    static Stream<Arguments> requestCases() {
        List<Arguments> out = new ArrayList<>();
        for (String reader : REQUESTS.keySet()) {
            for (String kind : VALUES.keySet()) {
                out.add(Arguments.of(reader, kind));
            }
        }
        return out.stream();
    }

    static Stream<String> replyReaders() {
        return REPLIES.keySet().stream();
    }

    static Stream<String> requestReaders() {
        return REQUESTS.keySet().stream();
    }

    /** An embedding input object needs its content list: null there is unreadable too, as it was. */
    static Stream<String> requestReadersWhereNullHoldsNothing() {
        return REQUESTS.keySet().stream().filter(r -> !"embed-input-content".equals(r));
    }

    /** A profile that blocks any scan holding the card (an injection verdict: block, malicious). */
    private void blockTheCard() {
        airs.answer(r -> r.body.contains(CARD) ? AirsStub.Reply.fixture("prompt_block_injection")
                         : AirsStub.Reply.fixture(r.content().containsKey("response") ? "prompt_response_allow"
                                                                                      : "prompt_allow"));
    }

    private static UnaryOperator<PrismaAirsInterceptor.Builder> allow() {
        return b -> b.onUnscannable(PrismaAirsInterceptor.Posture.ALLOW);
    }

    private String replyText() {
        List<String> out = new ArrayList<>();
        for (AirsStub.Request r : airs.responseScans()) {
            out.add(r.response());
        }
        return String.join("\n", out);
    }

    private String promptText() {
        List<String> out = new ArrayList<>();
        for (AirsStub.Request r : airs.promptScans()) {
            out.add(r.prompt());
        }
        return String.join("\n", out);
    }

    private boolean anyScanHolds(String text) {
        for (AirsStub.Request r : airs.requests()) {
            if (r.body.contains(text)) {
                return true;
            }
        }
        return false;
    }

    /** The reply of the reader holding the body, read to its end: "complete", or "blocked:" with the leg and the
     *  category. */
    private String replyOutcome(String reader, Object body, UnaryOperator<PrismaAirsInterceptor.Builder> config)
            throws Exception {
        if (REPLIES.get(reader).stream) {
            List<byte[]> frames = new ArrayList<>();
            for (Object chunk : (List<?>) body) {
                frames.add(EventStreams.chunk(TestJson.write(chunk)));
            }
            bedrock.replyAlways(BedrockStub.Reply.stream(frames));
            InvokeModelWithResponseStreamResponseHandler handler =
                InvokeModelWithResponseStreamResponseHandler.builder()
                .subscriber(InvokeModelWithResponseStreamResponseHandler.Visitor.builder().onChunk(c -> { }).build())
                .build();
            try (BedrockRuntimeAsyncClient client = asyncClient(config)) {
                client.invokeModelWithResponseStream(r -> r.modelId("example-model-id").contentType("application/json")
                                                           .body(SdkBytes.fromUtf8String(CHAT_ASK)), handler)
                      .get(30, TimeUnit.SECONDS);
                return "complete";
            } catch (ExecutionException e) {
                Throwable cause = StreamTest.root(e);
                if (cause instanceof PrismaAirsBlockedException) {
                    PrismaAirsBlockedException b = (PrismaAirsBlockedException) cause;
                    return "blocked:" + b.leg() + ":" + b.category();
                }
                throw e;
            }
        }
        String json = TestJson.write(body);
        bedrock.replyAlways(BedrockStub.Reply.json(json));
        try {
            InvokeModelResponse reply = invoke(client(config), CHAT_ASK);
            assertEquals(json, reply.body().asUtf8String());
            return "complete";
        } catch (PrismaAirsBlockedException b) {
            return "blocked:" + b.leg() + ":" + b.category();
        }
    }

    @ParameterizedTest(name = "{0} holding a {1}")
    @MethodSource("replyCases")
    void aListMemberHoldingAnotherValueMakesTheReplyUnreadable(String reader, String kind) throws Exception {
        blockTheCard();
        assertEquals("blocked:response:unscannable",
                     replyOutcome(reader, REPLIES.get(reader).holding.apply(VALUES.get(kind), CLEAN), b -> b));
        assertTrue(airs.responseScans().isEmpty(), "nothing of an unreadable reply is sent under block");
    }

    @ParameterizedTest(name = "{0} holding a {1}")
    @MethodSource("replyCases")
    void underAllowTheReplyTextBesideSuchAMemberIsStillRead(String reader, String kind) throws Exception {
        blockTheCard();
        String outcome = replyOutcome(reader, REPLIES.get(reader).holding.apply(VALUES.get(kind), SENTENCE), allow());
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertEquals("blocked:response:malicious", outcome);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("replyReaders")
    void aListInThatMemberStillReadsAsBefore(String reader) throws Exception {
        blockTheCard();
        String outcome = replyOutcome(reader, REPLIES.get(reader).listing.apply(SENTENCE), b -> b);
        assertTrue(anyScanHolds(SENTENCE), airs.requests().toString());
        assertTrue(outcome.endsWith(":malicious"), outcome);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("replyReaders")
    void nullInThatMemberHoldsNothing(String reader) throws Exception {
        assertEquals("complete", replyOutcome(reader, REPLIES.get(reader).holding.apply(null, CLEAN), b -> b));
        assertTrue(replyText().contains(CLEAN), replyText());
    }

    @ParameterizedTest(name = "{0} holding a {1}")
    @MethodSource("requestCases")
    void aListMemberHoldingAnotherValueMakesTheRequestUnreadable(String reader, String kind) {
        blockTheCard();
        String body = TestJson.write(REQUESTS.get(reader).holding.apply(VALUES.get(kind), ASK));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> invoke(client(b -> b), body));
        assertEquals("prompt", e.leg());
        assertEquals("unscannable", e.category());
        assertTrue(airs.requests().isEmpty());
        assertTrue(bedrock.sent.isEmpty());
    }

    @ParameterizedTest(name = "{0} holding a {1}")
    @MethodSource("requestCases")
    void underAllowThePromptTextBesideSuchAMemberIsStillRead(String reader, String kind) {
        blockTheCard();
        String body = TestJson.write(REQUESTS.get(reader).holding.apply(VALUES.get(kind), SENTENCE));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> invoke(client(allow()), body));
        assertTrue(promptText().contains(SENTENCE), promptText());
        assertEquals("prompt", e.leg());
        assertEquals("malicious", e.category());
        assertTrue(bedrock.sent.isEmpty());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("requestReaders")
    void aListInThatMemberOfARequestStillReadsAsBefore(String reader) {
        blockTheCard();
        String body = TestJson.write(REQUESTS.get(reader).listing.apply(SENTENCE));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> invoke(client(b -> b), body));
        assertTrue(promptText().contains(SENTENCE), promptText());
        assertEquals("malicious", e.category());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("requestReadersWhereNullHoldsNothing")
    void nullInThatMemberOfARequestHoldsNothing(String reader) {
        invoke(client(b -> b), TestJson.write(REQUESTS.get(reader).holding.apply(null, ASK)));
        assertTrue(promptText().contains(ASK), promptText());
        assertEquals(1, bedrock.sent.size());
    }
}

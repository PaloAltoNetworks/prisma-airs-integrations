package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamResponseHandler;

/**
 * A streamed reply whose member holds a value of another type than the member takes makes the reply unreadable, so
 * onUnscannable applies (block by default), and the rest of the stream is still read: the stream assemblers never
 * fail on such a value and never drop it unseen. The members: the text or the thinking a block starts with when deltas
 * follow, a Converse-shaped reasoning delta's text, a streamed tool call's or function call's name, a delta's
 * annotations, a text stream's tool calls, the content of a message_start event, a delta's function call, a tool
 * call's function, a text stream's pieces and outputs. A proper value reads as before, and null holds nothing.
 * Tool-call arguments streamed as a JSON value are read as the reply not streamed reads them; an index that is not a
 * number is read under its position (a block's makes the reply unreadable); an event of a type this release does not
 * know makes the reply unreadable and the chunks beside it are still read.
 */
class StreamValuesTest extends ChainTestBase {

    private static final String CARD = "4111 1111 1111 1111";
    private static final String CLEAN = "Paris is the capital of France.";
    private static final String SENTENCE = "Use " + CARD + " for order 7.";
    private static final String ASK = "Which city is the capital of France?";
    private static final String CHAT_ASK = "{\"messages\":[{\"role\":\"user\",\"content\":\"" + ASK + "\"}]}";
    private static final Map<String, Object> METRICS = obj("inputTokenCount", 9, "outputTokenCount", 7);

    /** A member that takes a string holds a number, true, a list or an object; one that takes a list holds a number,
     *  true, a string or an object; one that takes an object holds a number, true, a string or a list. */
    private static final Map<String, Object> STRING_VALUES = values("list", list("See the atlas."), "object",
                                                                    obj("text", "See the atlas."));
    private static final Map<String, Object> LIST_VALUES = values("string", "See the atlas.", "object",
                                                                  obj("text", "See the atlas."));
    private static final Map<String, Object> OBJECT_VALUES = values("string", "See the atlas.", "list",
                                                                    list("See the atlas."));

    /** A reader: the values it is given, the stream holding a value in the member beside the readable text, the same
     *  member holding a proper value that carries the text, and whether null holds nothing there. */
    private static final class Reader {
        final Map<String, Object> values;
        final BiFunction<Object, String, List<Object>> holding;
        final Function<String, List<Object>> proper;
        final boolean nullHoldsNothing;

        Reader(Map<String, Object> values, BiFunction<Object, String, List<Object>> holding,
               Function<String, List<Object>> proper, boolean nullHoldsNothing) {
            this.values = values;
            this.holding = holding;
            this.proper = proper;
            this.nullHoldsNothing = nullHoldsNothing;
        }
    }

    private static final Map<String, Reader> READERS = new LinkedHashMap<>();

    static {
        READERS.put("start-text", new Reader(STRING_VALUES,
            (v, t) -> started(obj("type", "text", "text", v), list(obj("type", "text_delta", "text", t))),
            t -> started(obj("type", "text", "text", "Here: "), list(obj("type", "text_delta", "text", t))), true));
        READERS.put("start-thinking", new Reader(STRING_VALUES,
            (v, t) -> started(obj("type", "thinking", "thinking", v), list(obj("type", "thinking_delta", "thinking", t),
                                                                          obj("type", "signature_delta",
                                                                              "signature", "c2lnbmF0dXJl"))),
            t -> started(obj("type", "thinking", "thinking", "Let me see. "),
                         list(obj("type", "thinking_delta", "thinking", t))), true));
        READERS.put("converse-reasoning-text", new Reader(STRING_VALUES,
            (v, t) -> reasoned(obj("text", v), t), t -> reasoned(obj("text", t), CLEAN), true));
        READERS.put("tool-call-name", new Reader(STRING_VALUES,
            (v, t) -> chat("tool_calls", said(t), toolCall(obj("name", v, "arguments", note("atlas")))),
            t -> chat("tool_calls", said(CLEAN), toolCall(obj("name", "lookup", "arguments", note(t)))), true));
        READERS.put("function-call-name", new Reader(STRING_VALUES,
            (v, t) -> chat("function_call", said(t), obj("function_call", obj("name", v, "arguments", note("atlas")))),
            t -> chat("function_call", said(CLEAN), obj("function_call", obj("name", "lookup", "arguments", note(t)))),
            true));
        READERS.put("delta-annotations", new Reader(LIST_VALUES,
            (v, t) -> chat("stop", said(t), obj("annotations", v)),
            t -> chat("stop", said(CLEAN), obj("annotations", list(obj("type", "url_citation", "url_citation",
                obj("title", t, "url", "https://example.com/atlas"))))), true));
        READERS.put("text-stream-tool-calls", new Reader(LIST_VALUES,
            (v, t) -> textTools(v, t),
            t -> textTools(list(obj("name", "lookup", "parameters", obj("note", t))), CLEAN), true));
        READERS.put("message-start-content", new Reader(LIST_VALUES,
            (v, t) -> messageStartHolding(v, t),
            t -> messageStartHolding(list(obj("type", "text", "text", t)), CLEAN), true));
        READERS.put("delta-function-call", new Reader(OBJECT_VALUES,
            (v, t) -> chat("function_call", said(t), obj("function_call", v)),
            t -> chat("function_call", said(CLEAN), obj("function_call", obj("name", "lookup", "arguments", note(t)))),
            true));
        // A tool call's function that is absent or null is unreadable too, as it was: no null case.
        READERS.put("tool-call-function", new Reader(OBJECT_VALUES,
            (v, t) -> chat("tool_calls", said(t), toolCall(v)),
            t -> chat("tool_calls", said(CLEAN), toolCall(obj("name", "lookup", "arguments", note(t)))), false));
        // Text-completion streams: a piece of the joined member, an output's text, an output that is not an object
        // (null is a value there, read as the chunk it came in or unreadable, as it was).
        READERS.put("text-stream-generation", new Reader(STRING_VALUES,
            (v, t) -> list(obj("generation", t, "stop_reason", null), obj("generation", v, "stop_reason", null),
                           withMetrics(obj("generation", "", "stop_reason", "stop"))),
            t -> list(obj("generation", "Here: ", "stop_reason", null), obj("generation", t, "stop_reason", null),
                      withMetrics(obj("generation", "", "stop_reason", "stop"))), false));
        READERS.put("streamed-output-text", new Reader(STRING_VALUES,
            (v, t) -> list(obj("outputs", list(obj("text", t, "stop_reason", null))),
                           obj("outputs", list(obj("text", v, "stop_reason", null))),
                           withMetrics(obj("outputs", list(obj("text", "", "stop_reason", "stop"))))),
            t -> list(obj("outputs", list(obj("text", "Here: ", "stop_reason", null))),
                      obj("outputs", list(obj("text", t, "stop_reason", null))),
                      withMetrics(obj("outputs", list(obj("text", "", "stop_reason", "stop"))))), false));
        READERS.put("streamed-output-item", new Reader(OBJECT_VALUES,
            (v, t) -> list(obj("outputs", list(obj("text", t, "stop_reason", null))), obj("outputs", list(v)),
                           withMetrics(obj("outputs", list(obj("text", "", "stop_reason", "stop"))))),
            t -> list(obj("outputs", list(obj("text", "Here: ", "stop_reason", null))),
                      obj("outputs", list(obj("text", t))),
                      withMetrics(obj("outputs", list(obj("text", "", "stop_reason", "stop"))))), false));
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

    /** A number, true, and the two values given. */
    private static Map<String, Object> values(String third, Object thirdValue, String fourth, Object fourthValue) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("number", 7);
        m.put("true", true);
        m.put(third, thirdValue);
        m.put(fourth, fourthValue);
        return m;
    }

    private static Map<String, Object> withMetrics(Map<String, Object> chunk) {
        chunk.put("amazon-bedrock-invocationMetrics", METRICS);
        return chunk;
    }

    private static final Map<String, Object> MESSAGE_START = obj("type", "message_start", "message",
        obj("id", "msg_1", "type", "message", "role", "assistant", "content", list()));

    private static List<Object> messageEnd() {
        return list(obj("type", "message_delta", "delta", obj("stop_reason", "end_turn")),
                    withMetrics(obj("type", "message_stop")));
    }

    /** A streamed message-dialect reply of one block: its start, its deltas, its stop. */
    private static List<Object> started(Map<String, Object> block, List<Object> deltas) {
        List<Object> chunks = list(MESSAGE_START,
                                   obj("type", "content_block_start", "index", 0, "content_block", block));
        for (Object d : deltas) {
            chunks.add(obj("type", "content_block_delta", "index", 0, "delta", d));
        }
        chunks.add(obj("type", "content_block_stop", "index", 0));
        chunks.addAll(messageEnd());
        return chunks;
    }

    /** Converse-shaped chunks: a reasoning delta, then a text block. */
    private static List<Object> reasoned(Map<String, Object> reasoning, String text) {
        return list(obj("messageStart", obj("role", "assistant")),
                    obj("contentBlockDelta", obj("contentBlockIndex", 0, "delta", obj("reasoningContent", reasoning))),
                    obj("contentBlockStop", obj("contentBlockIndex", 0)),
                    obj("contentBlockDelta", obj("contentBlockIndex", 1, "delta", obj("text", text))),
                    obj("contentBlockStop", obj("contentBlockIndex", 1)),
                    withMetrics(obj("messageStop", obj("stopReason", "end_turn"))));
    }

    /** Chat-completions chunks: each delta given, then the finish. */
    private static List<Object> chat(String finish, Object... deltas) {
        List<Object> chunks = list();
        for (Object d : deltas) {
            chunks.add(obj("choices", list(obj("index", 0, "delta", d))));
        }
        chunks.add(withMetrics(obj("choices", list(obj("index", 0, "delta", obj(), "finish_reason", finish)))));
        return chunks;
    }

    private static Map<String, Object> said(String text) {
        return obj("role", "assistant", "content", text);
    }

    private static Map<String, Object> toolCall(Object function) {
        return obj("tool_calls", list(obj("index", 0, "id", "call_1", "type", "function", "function", function)));
    }

    private static String note(String text) {
        return TestJson.write(obj("note", text));
    }

    /** A text stream: a text event, then a tool-calls event that holds these tool calls, then the end. */
    private static List<Object> textTools(Object toolCalls, String text) {
        return list(obj("is_finished", false, "event_type", "text-generation", "text", text),
                    obj("is_finished", false, "event_type", "tool-calls-generation", "text", "",
                        "tool_calls", toolCalls),
                    withMetrics(obj("is_finished", true, "event_type", "stream-end", "finish_reason", "COMPLETE")));
    }

    /** A message_start whose message holds this content, then a text block of its own at index 1. */
    private static List<Object> messageStartHolding(Object content, String text) {
        List<Object> chunks = list(
            obj("type", "message_start", "message", obj("id", "msg_1", "type", "message", "role", "assistant",
                                                        "content", content)),
            obj("type", "content_block_start", "index", 1, "content_block", obj("type", "text", "text", "")),
            obj("type", "content_block_delta", "index", 1, "delta", obj("type", "text_delta", "text", text)),
            obj("type", "content_block_stop", "index", 1));
        chunks.addAll(messageEnd());
        return chunks;
    }

    static Stream<Arguments> cases() {
        List<Arguments> out = new ArrayList<>();
        for (Map.Entry<String, Reader> e : READERS.entrySet()) {
            for (String kind : e.getValue().values.keySet()) {
                out.add(Arguments.of(e.getKey(), kind));
            }
        }
        return out.stream();
    }

    static Stream<String> readers() {
        return READERS.keySet().stream();
    }

    static Stream<String> readersWhereNullHoldsNothing() {
        return READERS.keySet().stream().filter(r -> READERS.get(r).nullHoldsNothing);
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

    /** The frames of a stream of these chunks. */
    private static List<byte[]> frames(List<Object> chunks) {
        List<byte[]> frames = new ArrayList<>();
        for (Object chunk : chunks) {
            frames.add(EventStreams.chunk(TestJson.write(chunk)));
        }
        return frames;
    }

    /** The streamed reply of these frames, read to its end: "complete", or "blocked:" with the leg and the
     *  category. */
    private String outcome(List<byte[]> frames, UnaryOperator<PrismaAirsInterceptor.Builder> config) throws Exception {
        bedrock.replyAlways(BedrockStub.Reply.stream(frames));
        InvokeModelWithResponseStreamResponseHandler handler = InvokeModelWithResponseStreamResponseHandler.builder()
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

    private String streamed(List<Object> chunks, UnaryOperator<PrismaAirsInterceptor.Builder> config) throws Exception {
        return outcome(frames(chunks), config);
    }

    @ParameterizedTest(name = "{0} holding a {1}")
    @MethodSource("cases")
    void aMemberHoldingAValueOfAnotherTypeMakesTheStreamedReplyUnreadable(String reader, String kind) throws Exception {
        blockTheCard();
        Reader r = READERS.get(reader);
        assertEquals("blocked:response:unscannable", streamed(r.holding.apply(r.values.get(kind), CLEAN), b -> b));
        assertTrue(airs.responseScans().isEmpty(), "nothing of an unreadable reply is sent under block");
    }

    @ParameterizedTest(name = "{0} holding a {1}")
    @MethodSource("cases")
    void underAllowTheRestOfSuchAStreamIsStillRead(String reader, String kind) throws Exception {
        blockTheCard();
        Reader r = READERS.get(reader);
        String outcome = streamed(r.holding.apply(r.values.get(kind), SENTENCE), allow());
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertEquals("blocked:response:malicious", outcome);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("readers")
    void aProperValueInThatMemberStillReadsAsBefore(String reader) throws Exception {
        blockTheCard();
        String outcome = streamed(READERS.get(reader).proper.apply(SENTENCE), b -> b);
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertTrue(outcome.endsWith(":malicious"), outcome);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("readersWhereNullHoldsNothing")
    void nullInThatMemberHoldsNothing(String reader) throws Exception {
        assertEquals("complete", streamed(READERS.get(reader).holding.apply(null, CLEAN), b -> b));
        assertTrue(replyText().contains(CLEAN), replyText());
    }

    @Test
    void aReasoningDeltaMemberThisReleaseDoesNotKnowMakesTheReplyUnreadableAndTheRestIsRead() throws Exception {
        blockTheCard();
        assertEquals("blocked:response:unscannable",
                     streamed(reasoned(obj("text", "Thinking.", "summary", "See the atlas."), CLEAN), b -> b));
        assertTrue(airs.responseScans().isEmpty());
        String outcome = streamed(reasoned(obj("text", "Thinking.", "summary", "See the atlas."), SENTENCE), allow());
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertEquals("blocked:response:malicious", outcome);
    }

    @Test
    void aReasoningDeltaWithASignatureOrRedactedContentStaysReadable() throws Exception {
        List<Object> chunks = reasoned(obj("text", "Thinking.", "signature", "c2lnbmF0dXJl"), CLEAN);
        chunks.add(2, obj("contentBlockDelta", obj("contentBlockIndex", 0, "delta",
                                                   obj("reasoningContent", obj("redactedContent", "cmVkYWN0ZWQ=")))));
        assertEquals("complete", streamed(chunks, b -> b));
        assertEquals("Thinking.\n" + CLEAN, replyText());
    }

    /** A chat stream whose tool call (or function call) streams these argument pieces, one delta each; the first
     *  delta names the tool. */
    private static List<Object> argumentChunks(String where, List<Object> pieces) {
        List<Object> deltas = list(said(CLEAN));
        for (int i = 0; i < pieces.size(); i++) {
            Map<String, Object> fn = i == 0 ? obj("name", "lookup", "arguments", pieces.get(i))
                                            : obj("arguments", pieces.get(i));
            deltas.add("tool call".equals(where) ? toolCall(fn) : obj("function_call", fn));
        }
        return chat("tool call".equals(where) ? "tool_calls" : "function_call", deltas.toArray());
    }

    static Stream<Arguments> argumentCases() {
        Map<String, List<Object>> arguments = new LinkedHashMap<>();
        arguments.put("object", list(obj("note", SENTENCE)));
        arguments.put("list", list(list(SENTENCE)));
        arguments.put("text then a value", list(note(SENTENCE), obj("more", 1)));
        arguments.put("a value then text", list(obj("note", SENTENCE), "and the rest"));
        List<Arguments> out = new ArrayList<>();
        for (String where : new String[] {"tool call", "function call"}) {
            for (Map.Entry<String, List<Object>> e : arguments.entrySet()) {
                out.add(Arguments.of(where, e.getKey(), e.getValue()));
            }
        }
        return out.stream();
    }

    @ParameterizedTest(name = "{0} arguments: {1}")
    @MethodSource("argumentCases")
    void streamedArgumentsThatAreAJsonValueAreReadAsTheReplyNotStreamedReadsThem(String where, String name,
                                                                                List<Object> pieces) throws Exception {
        blockTheCard();
        String outcome = streamed(argumentChunks(where, pieces), b -> b);
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertTrue(outcome.endsWith(":malicious"), outcome);
    }

    @Test
    void argumentsStreamedAsOneJsonValueScanTheToolCallLikeTheSameReplyNotStreamed() throws Exception {
        bedrock.replyAlways(BedrockStub.Reply.json(TestJson.write(obj("choices", list(obj("index", 0,
            "message", obj("role", "assistant", "content", CLEAN, "tool_calls", list(obj("id", "call_1",
                "type", "function", "function", obj("name", "lookup", "arguments", obj("note", "atlas"))))),
            "finish_reason", "tool_calls"))))));
        invoke(client(b -> b), CHAT_ASK);
        String reply = replyText();
        List<Object> events = new ArrayList<>();
        for (AirsStub.Request r : airs.toolEvents()) {
            events.add(r.toolEvent());
        }
        airs.requests.clear();
        assertEquals("complete", streamed(argumentChunks("tool call", list(obj("note", "atlas"))), b -> b));
        assertEquals(reply, replyText());
        List<Object> streamedEvents = new ArrayList<>();
        for (AirsStub.Request r : airs.toolEvents()) {
            streamedEvents.add(r.toolEvent());
        }
        assertEquals(events, streamedEvents);
    }

    /** Two text blocks of a message-dialect stream, the second under this index. */
    private static List<Object> twoBlocks(Object index) {
        List<Object> chunks = list(MESSAGE_START,
            obj("type", "content_block_start", "index", 0, "content_block", obj("type", "text", "text", "")),
            obj("type", "content_block_delta", "index", 0, "delta", obj("type", "text_delta", "text", SENTENCE)),
            obj("type", "content_block_stop", "index", 0),
            obj("type", "content_block_start", "index", index, "content_block", obj("type", "text", "text", "")),
            obj("type", "content_block_delta", "index", index, "delta",
                obj("type", "text_delta", "text", "See the atlas.")),
            obj("type", "content_block_stop", "index", index));
        chunks.addAll(messageEnd());
        return chunks;
    }

    static Stream<Arguments> blockIndexes() {
        return Stream.of(Arguments.of("string", "1"), Arguments.of("object", obj("valueOf", 1, "toString", 1)),
                         Arguments.of("list", list(1)), Arguments.of("true", true));
    }

    @ParameterizedTest(name = "a block index that is a {0}")
    @MethodSource("blockIndexes")
    void aBlockWhoseIndexIsNotANumberMakesTheReplyUnreadableAndTheOtherBlocksAreRead(String kind, Object index)
            throws Exception {
        blockTheCard();
        assertEquals("blocked:response:unscannable", streamed(twoBlocks(index), b -> b));
        String outcome = streamed(twoBlocks(index), allow());
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertEquals("blocked:response:malicious", outcome);
    }

    static Stream<Arguments> oddIndexes() {
        List<Arguments> out = new ArrayList<>();
        for (String where : new String[] {"choice", "tool call", "output"}) {
            out.add(Arguments.of(where, "list", list(0)));
            out.add(Arguments.of(where, "object", obj("at", 0)));
        }
        return out.stream();
    }

    @ParameterizedTest(name = "a streamed {0} whose index is a {1}")
    @MethodSource("oddIndexes")
    void aStreamedItemWhoseIndexIsAListOrAnObjectIsReadUnderItsPosition(String where, String kind, Object index)
            throws Exception {
        blockTheCard();
        List<Object> chunks;
        if ("choice".equals(where)) {
            chunks = list(obj("choices", list(obj("index", index, "delta", said(SENTENCE)))),
                          withMetrics(obj("choices", list(obj("index", 0, "delta", obj(), "finish_reason", "stop")))));
        } else if ("tool call".equals(where)) {
            chunks = chat("tool_calls", said("Looking it up."), obj("tool_calls", list(obj("index", index,
                "id", "call_1", "type", "function", "function", obj("name", "lookup", "arguments", note(SENTENCE))))));
        } else {
            chunks = list(obj("outputs", list(obj("index", index, "text", SENTENCE, "stop_reason", null))),
                          withMetrics(obj("outputs", list(obj("text", "", "stop_reason", "stop")))));
        }
        String outcome = streamed(chunks, allow());
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertEquals("blocked:response:malicious", outcome);
    }

    /** A chunk stream with an event of a type this release does not know between its chunks. */
    private static List<byte[]> withAnUnknownEvent(String text) {
        List<byte[]> frames = frames(chat("stop", said(text)));
        frames.add(1, EventStreams.event("futureEvent", "{\"note\":\"See the atlas.\"}"));
        return frames;
    }

    @Test
    void anEventOfATypeThisReleaseDoesNotKnowMakesTheReplyUnreadableAndTheChunksBesideItAreRead() throws Exception {
        blockTheCard();
        assertEquals("blocked:response:unscannable", outcome(withAnUnknownEvent(CLEAN), b -> b));
        assertTrue(airs.responseScans().isEmpty());
        String outcome = outcome(withAnUnknownEvent(SENTENCE), allow());
        assertTrue(replyText().contains(SENTENCE), replyText());
        assertEquals("blocked:response:malicious", outcome);
    }
}

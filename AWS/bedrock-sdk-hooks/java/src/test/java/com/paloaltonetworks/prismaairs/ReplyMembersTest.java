package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseResponse;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseStreamResponseHandler;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelResponse;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamResponseHandler;

/**
 * Reply members that hold model-written text are read as reply text, in the reply's own scan: an audio transcript
 * (Chat Completions style, whole and streamed, its pieces joined in order), the additionalModelResponseFields of a
 * Converse reply (whole and streamed) and the search queries of a text reply (whole and streamed), these two read as
 * the strings they hold. Audio data follows the unscannable posture, as other binary content does. Members that only
 * repeat text the reply already holds (token lists, cited spans, a returned conversation, guardrail traces) are not
 * read again; with masking on they withhold the reply (ResponseLegTest).
 */
class ReplyMembersTest extends ChainTestBase {

    private static final String CARD = "4111 1111 1111 1111";
    private static final String SENTENCE = "Use " + CARD + " for order 7.";
    private static final String CLEAN = "Order 7 was paid on Monday.";
    private static final String ASK = "Which card paid order 7?";
    /** A whole (empty) WAV file, 24 kHz mono. */
    private static final String WAV = "UklGRiQAAABXQVZFZm10IBAAAAABAAEAwF0AAIC7AAACABAAZGF0YQAAAAA=";
    private static final String CHAT_ASK = "{\"messages\":[{\"role\":\"user\",\"content\":\"" + ASK + "\"}]}";
    private static final String TEXT_ASK = "{\"message\":\"" + ASK + "\",\"documents\":[{\"title\":\"Orders\","
                                           + "\"snippet\":\"Order 7 was paid on Monday.\"}]}";
    private static final Object ABSENT = new Object();

    /** An object of the given members, in order; a member whose value is ABSENT is left out. */
    private static Map<String, Object> obj(Object... members) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < members.length; i += 2) {
            if (members[i + 1] != ABSENT) {
                m.put((String) members[i], members[i + 1]);
            }
        }
        return m;
    }

    /** A profile that blocks a card in a reply: the DLP verdict, without a masked copy. */
    private void dlpBlock() {
        airs.answer(r -> {
            if (!r.isToolEvent() && r.content().containsKey("response") && r.response().contains(CARD)) {
                Map<String, Object> answer = TestJson.object(TestJson.parse(Fixtures.answer("response_mask_dlp")));
                answer.put("masked", false);
                answer.remove("response_masked_data");
                return AirsStub.Reply.json(200, TestJson.write(answer));
            }
            return AirsStub.Reply.fixture(r.content().containsKey("response") ? "prompt_response_allow" : "prompt_allow");
        });
    }

    /** A profile that masks a card in a reply: the DLP verdict (action block) with a masked copy of what was sent. */
    private void maskCard() {
        airs.answer(r -> {
            if (!r.isToolEvent() && r.content().containsKey("response") && r.response().contains(CARD)) {
                Map<String, Object> answer = TestJson.object(TestJson.parse(Fixtures.answer("response_mask_dlp")));
                answer.put("response_masked_data", obj("data", r.response().replace(CARD, "X".repeat(CARD.length())),
                                                        "pattern_detections", new ArrayList<>()));
                return AirsStub.Reply.json(200, TestJson.write(answer));
            }
            return AirsStub.Reply.fixture(r.content().containsKey("response") ? "prompt_response_allow" : "prompt_allow");
        });
    }

    private List<String> responses() {
        List<String> out = new ArrayList<>();
        for (AirsStub.Request r : airs.responseScans()) {
            out.add(r.response());
        }
        return out;
    }

    // ------------------------------------------------------------------ an audio transcript

    /** A Chat Completions reply with audio output: no content, the audio's transcript (and its data, unless ABSENT). */
    private static String audioReply(String transcript, Object data) {
        return TestJson.write(obj("id", "c1", "object", "chat.completion", "choices", List.of(obj(
            "index", 0, "finish_reason", "stop", "message", obj("role", "assistant", "content", null,
                "audio", obj("id", "audio_1", "expires_at", 1797637580, "transcript", transcript, "data", data))))));
    }

    /** The same reply streamed: the transcript in two pieces, then the data (unless ABSENT), then the end. */
    private static List<byte[]> audioChunks(String transcript, Object data) {
        int half = transcript.length() / 2;
        List<byte[]> frames = new ArrayList<>();
        frames.add(EventStreams.chunk(TestJson.write(obj("choices", List.of(obj("index", 0, "delta", obj(
            "role", "assistant", "content", null, "audio", obj("id", "audio_1",
                                                                "transcript", transcript.substring(0, half)))))))));
        frames.add(EventStreams.chunk(TestJson.write(obj("choices", List.of(obj("index", 0, "delta", obj(
            "audio", obj("transcript", transcript.substring(half)))))))));
        if (data != ABSENT) {
            frames.add(EventStreams.chunk(TestJson.write(obj("choices", List.of(obj("index", 0, "delta", obj(
                "audio", obj("data", data))))))));
        }
        frames.add(EventStreams.chunk(TestJson.write(obj("choices", List.of(obj("index", 0,
            "delta", obj("audio", obj("expires_at", 1797637580)), "finish_reason", "stop")),
            "amazon-bedrock-invocationMetrics", obj("inputTokenCount", 9)))));
        return frames;
    }

    /** A streamed InvokeModel reply read to its end: "complete" or "blocked:" and the category; chunks gets each chunk. */
    private String streamOutcome(List<byte[]> frames, String body, List<String> chunks,
                                 UnaryOperator<PrismaAirsInterceptor.Builder> config) throws Exception {
        bedrock.replyAlways(BedrockStub.Reply.stream(frames));
        InvokeModelWithResponseStreamResponseHandler handler = InvokeModelWithResponseStreamResponseHandler.builder()
            .subscriber(InvokeModelWithResponseStreamResponseHandler.Visitor.builder()
                .onChunk(c -> chunks.add(c.bytes().asUtf8String()))
                .build())
            .build();
        try (BedrockRuntimeAsyncClient client = asyncClient(config)) {
            client.invokeModelWithResponseStream(r -> r.modelId("example-model-id").contentType("application/json")
                                                       .body(SdkBytes.fromUtf8String(body)), handler)
                  .get(30, TimeUnit.SECONDS);
            return "complete";
        } catch (ExecutionException e) {
            Throwable cause = StreamTest.root(e);
            return cause instanceof PrismaAirsBlockedException
                   ? "blocked:" + ((PrismaAirsBlockedException) cause).category() : "error:" + cause;
        }
    }

    /** A ConverseStream reply read to its end: "complete" or "blocked:" and the category; events gets each event. */
    private String converseStreamOutcome(List<byte[]> frames, List<String> events) throws Exception {
        bedrock.replyAlways(BedrockStub.Reply.stream(frames));
        ConverseStreamResponseHandler handler = ConverseStreamResponseHandler.builder()
            .subscriber(ConverseStreamResponseHandler.Visitor.builder()
                .onMessageStart(e -> events.add("start"))
                .onContentBlockDelta(e -> events.add("delta"))
                .onContentBlockStop(e -> events.add("blockStop"))
                .onMessageStop(e -> events.add("stop"))
                .onMetadata(e -> events.add("metadata"))
                .build())
            .build();
        try (BedrockRuntimeAsyncClient client = asyncClient(b -> b)) {
            client.converseStream(SdkModels.converseStream(TestJson.object(TestJson.parse(userText(ASK)))), handler)
                  .get(30, TimeUnit.SECONDS);
            return "complete";
        } catch (ExecutionException e) {
            Throwable cause = StreamTest.root(e);
            return cause instanceof PrismaAirsBlockedException
                   ? "blocked:" + ((PrismaAirsBlockedException) cause).category() : "error:" + cause;
        }
    }

    private static UnaryOperator<PrismaAirsInterceptor.Builder> posture(String posture) {
        return b -> b.onUnscannable(PrismaAirsInterceptor.Posture.valueOf(posture));
    }

    @ParameterizedTest
    @ValueSource(strings = {"BLOCK", "ALLOW"})
    void aCardOnlyInAnAudioTranscriptIsReadAndBlocked(String posture) {
        dlpBlock();
        bedrock.replyAlways(BedrockStub.Reply.json(audioReply(SENTENCE, ABSENT)));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> invoke(client(posture(posture)), CHAT_ASK));
        assertEquals("response", e.leg());
        assertEquals("malicious", e.category());
        assertEquals(List.of(SENTENCE), responses());
    }

    @ParameterizedTest
    @ValueSource(strings = {"BLOCK", "ALLOW"})
    void aCardOnlyInAStreamedAudioTranscriptIsReadAndBlocked(String posture) throws Exception {
        dlpBlock();
        List<String> chunks = Collections.synchronizedList(new ArrayList<>());
        assertEquals("blocked:malicious", streamOutcome(audioChunks(SENTENCE, ABSENT), CHAT_ASK, chunks,
                                                        posture(posture)));
        assertEquals(List.of(SENTENCE), responses(), "the pieces joined in order: the card split across chunks");
        assertEquals(2, chunks.size());
    }

    /**
     * The transcript is a copy of the spoken reply that masking cannot rewrite (the audio says the same): the copy
     * rule withholds the reply as mask_unappliable, and a streamed reply is never masked.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void withMaskingOnACardOnlyInAnAudioTranscriptIsWithheldNotMasked(boolean streamed) throws Exception {
        maskCard();
        if (streamed) {
            List<String> chunks = Collections.synchronizedList(new ArrayList<>());
            assertEquals("blocked:mask_unappliable", streamOutcome(audioChunks(SENTENCE, ABSENT), CHAT_ASK, chunks,
                                                                   b -> b.applyMaskedData(true)));
        } else {
            bedrock.replyAlways(BedrockStub.Reply.json(audioReply(SENTENCE, ABSENT)));
            PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
                () -> invoke(client(b -> b.applyMaskedData(true)), CHAT_ASK));
            assertEquals("mask_unappliable", e.category());
            Map<String, Object> line = null;
            for (Map<String, Object> r : log.records()) {
                if ("mask-unappliable".equals(r.get("action"))) {
                    line = r;
                }
            }
            assertNotNull(line, log.lines().toString());
            assertTrue(String.valueOf(line.get("note")).contains("choices[].message.audio"), line.toString());
        }
        assertEquals(List.of(SENTENCE), responses());
        assertFalse(log.actions().contains("masked"), log.lines().toString());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void audioDataFollowsTheUnscannablePostureAndTheTranscriptIsStillRead(boolean streamed) throws Exception {
        List<String> chunks = Collections.synchronizedList(new ArrayList<>());
        if (streamed) {
            assertEquals("blocked:unscannable", streamOutcome(audioChunks(CLEAN, WAV), CHAT_ASK, chunks, b -> b));
        } else {
            bedrock.replyAlways(BedrockStub.Reply.json(audioReply(CLEAN, WAV)));
            PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
                () -> invoke(client(b -> b), CHAT_ASK));
            assertEquals("unscannable", e.category());
        }
        assertTrue(responses().isEmpty(), "under block, nothing of an unreadable reply is sent");
        if (streamed) {
            chunks.clear();
            assertEquals("complete", streamOutcome(audioChunks(CLEAN, WAV), CHAT_ASK, chunks, posture("ALLOW")));
            assertEquals(4, chunks.size(), "every chunk, the audio data's included");
        } else {
            InvokeModelResponse reply = invoke(client(posture("ALLOW")), CHAT_ASK);
            assertEquals(audioReply(CLEAN, WAV), reply.body().asUtf8String());
        }
        assertEquals(List.of(CLEAN), responses());
    }

    // ------------------------------------------------------------------ additionalModelResponseFields and search queries

    private static final Map<String, Object> FIELDS = obj("stop_sequence", null,
        "notes", List.of(obj("rank", 1, "text", SENTENCE, "final", true)));
    private static final List<Object> QUERIES = List.of(obj("text", "which card paid for order 7: " + CARD,
                                                            "generation_id", "g1"));

    private static String converseWithFields(String text, Object fields) {
        return TestJson.write(obj("output", obj("message", obj("role", "assistant", "content", List.of(obj("text", text)))),
            "stopReason", "end_turn", "usage", obj("inputTokens", 1, "outputTokens", 1, "totalTokens", 2),
            "metrics", obj("latencyMs", 1), "additionalModelResponseFields", fields));
    }

    private static List<byte[]> converseEvents(String text, Object fields) {
        List<byte[]> frames = new ArrayList<>();
        frames.add(EventStreams.event("messageStart", "{\"role\":\"assistant\"}"));
        frames.add(EventStreams.event("contentBlockDelta", TestJson.write(obj("contentBlockIndex", 0,
                                                                              "delta", obj("text", text)))));
        frames.add(EventStreams.event("contentBlockStop", "{\"contentBlockIndex\":0}"));
        frames.add(EventStreams.event("messageStop", TestJson.write(obj("stopReason", "end_turn",
                                                                        "additionalModelResponseFields", fields))));
        frames.add(EventStreams.event("metadata", "{\"usage\":{\"inputTokens\":1,\"outputTokens\":2,\"totalTokens\":3},"
                                                  + "\"metrics\":{\"latencyMs\":5}}"));
        return frames;
    }

    private static Map<String, Object> textReplyOf(String text, Object queries) {
        return obj("response_id", "r1", "text", text, "generation_id", "g1", "finish_reason", "COMPLETE",
                   "search_queries", queries);
    }

    private static List<byte[]> textChunks(String text, Object queries) {
        List<byte[]> frames = new ArrayList<>();
        frames.add(EventStreams.chunk(TestJson.write(obj("is_finished", false, "event_type", "stream-start",
                                                         "generation_id", "g1"))));
        frames.add(EventStreams.chunk(TestJson.write(obj("is_finished", false, "event_type", "search-queries-generation",
                                                         "search_queries", queries))));
        frames.add(EventStreams.chunk(TestJson.write(obj("is_finished", false, "event_type", "text-generation",
                                                         "text", text))));
        frames.add(EventStreams.chunk(TestJson.write(obj("is_finished", true, "event_type", "stream-end",
            "finish_reason", "COMPLETE", "response", textReplyOf(text, queries),
            "amazon-bedrock-invocationMetrics", obj("inputTokenCount", 9)))));
        return frames;
    }

    @Test
    void aCardOnlyInTheAdditionalModelResponseFieldsIsReadAndBlocked() {
        dlpBlock();
        bedrock.replyAlways(BedrockStub.Reply.json(converseWithFields("Order 7 is paid.", FIELDS)));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client(b -> b), userText(ASK)));
        assertEquals("response", e.leg());
        assertEquals("malicious", e.category());
        assertEquals(List.of("Order 7 is paid.\n" + SENTENCE), responses());
    }

    @Test
    void aCardOnlyInTheAdditionalModelResponseFieldsOfAStreamedReplyIsReadAndBlocked() throws Exception {
        dlpBlock();
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        assertEquals("blocked:malicious", converseStreamOutcome(converseEvents("Order 7 is paid.", FIELDS), events));
        assertEquals(List.of("Order 7 is paid.\n" + SENTENCE), responses());
    }

    @Test
    void aCardOnlyInTheSearchQueriesOfATextReplyIsReadAndBlocked() {
        dlpBlock();
        bedrock.replyAlways(BedrockStub.Reply.json(TestJson.write(textReplyOf("Let me look that up.", QUERIES))));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> invoke(client(b -> b), TEXT_ASK));
        assertEquals("response", e.leg());
        assertEquals("malicious", e.category());
        assertEquals(List.of("Let me look that up.\ng1\nwhich card paid for order 7: " + CARD), responses());
    }

    @Test
    void aCardOnlyInTheSearchQueriesOfAStreamedTextReplyIsReadAndBlocked() throws Exception {
        dlpBlock();
        List<String> chunks = Collections.synchronizedList(new ArrayList<>());
        assertEquals("blocked:malicious", streamOutcome(textChunks("Let me look that up.", QUERIES), TEXT_ASK, chunks,
                                                        b -> b));
        assertEquals(List.of("Let me look that up.\ng1\nwhich card paid for order 7: " + CARD), responses());
    }

    // Clean replies with these members pass unchanged, and what each member adds to the scan is exactly the strings it
    // holds: an object's members in name order, a list's items in order; names, numbers, true, false and null add
    // nothing.

    private static final Map<String, Object> CLEAN_FIELDS = obj("stop_sequence", "END", "scores", List.of(0.5, 1),
        "notes", obj("b", "second note", "a", java.util.Arrays.asList("first note", null)), "final", true);
    private static final List<Object> CLEAN_QUERIES = List.of(obj("text", "order 7 payment date", "generation_id", "g1"),
                                                              "order 7 receipt");

    @Test
    void aCleanReplyWithAnAudioTranscriptPassesUnchangedAndTheTranscriptIsScanned() {
        dlpBlock();
        bedrock.replyAlways(BedrockStub.Reply.json(audioReply(CLEAN, ABSENT)));
        InvokeModelResponse reply = invoke(client(b -> b), CHAT_ASK);
        assertEquals(audioReply(CLEAN, ABSENT), reply.body().asUtf8String());
        assertEquals(List.of(CLEAN), responses());
    }

    @Test
    void aCleanConverseReplyWithAdditionalModelResponseFieldsPassesUnchanged() {
        dlpBlock();
        bedrock.replyAlways(BedrockStub.Reply.json(converseWithFields("Order 7 is paid.", CLEAN_FIELDS)));
        ConverseResponse reply = converse(client(b -> b), userText(ASK));
        assertEquals("Order 7 is paid.", reply.output().message().content().get(0).text());
        Document fields = reply.additionalModelResponseFields();
        assertEquals("END", fields.asMap().get("stop_sequence").asString());
        assertEquals("second note", fields.asMap().get("notes").asMap().get("b").asString());
        assertEquals(List.of("Order 7 is paid.\nfirst note\nsecond note\nEND"), responses());
    }

    @Test
    void aCleanTextReplyWithSearchQueriesPassesUnchanged() {
        dlpBlock();
        String body = TestJson.write(textReplyOf(CLEAN, CLEAN_QUERIES));
        bedrock.replyAlways(BedrockStub.Reply.json(body));
        InvokeModelResponse reply = invoke(client(b -> b), TEXT_ASK);
        assertEquals(body, reply.body().asUtf8String());
        assertEquals(List.of(CLEAN + "\ng1\norder 7 payment date\norder 7 receipt"), responses());
    }

    @Test
    void cleanStreamedRepliesWithTheseMembersCompleteAndAreScannedLikeTheSameReplies() throws Exception {
        dlpBlock();
        List<String> chunks = Collections.synchronizedList(new ArrayList<>());
        assertEquals("complete", streamOutcome(audioChunks(CLEAN, ABSENT), CHAT_ASK, chunks, b -> b));
        assertEquals(3, chunks.size());
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        assertEquals("complete", converseStreamOutcome(converseEvents("Order 7 is paid.", CLEAN_FIELDS), events));
        assertEquals(List.of("start", "delta", "blockStop", "stop", "metadata"), events);
        chunks.clear();
        assertEquals("complete", streamOutcome(textChunks(CLEAN, CLEAN_QUERIES), TEXT_ASK, chunks, b -> b));
        assertEquals(4, chunks.size());
        assertEquals(List.of(CLEAN, "Order 7 is paid.\nfirst note\nsecond note\nEND",
                             CLEAN + "\ng1\norder 7 payment date\norder 7 receipt"), responses());
    }
}

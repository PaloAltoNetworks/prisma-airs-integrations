package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamResponseHandler;

/**
 * The choices of a chat-completions stream may carry an obfuscation member: random letters and digits some model
 * services add to every chunk to even out chunk sizes. It is padding, not reply text: a piece of it that holds no free
 * text (a string of at most 256 characters without white space or "://") is not read, so a legitimate reply is never
 * labelled unreadable because the pieces, joined, read as one binary run, and the padding is never sent as reply
 * text. What is not padding stays a member of the choice and is read as before. The recorded stream is
 * bedrock/chat_stream_obfuscation.json (16 chunks; the padding of its choice, joined, is 1,256 characters).
 */
class StreamPaddingTest extends ChainTestBase {

    private static final String CARD = "4111 1111 1111 1111";
    private static final String SENTENCE = "Use " + CARD + " for order 7.";
    private static final String ASK = "{\"messages\":[{\"role\":\"user\",\"content\":\"One sentence: what is Amazon S3?\"}]}";
    private static final String TOKEN_256 = "Ab1".repeat(85) + "C";
    private static final String TOKEN_257 = "Ab1".repeat(85) + "Cd";

    /** The 16 recorded chunks, a fresh copy each time. */
    private static List<Object> recorded() {
        return TestJson.list(TestJson.object(TestJson.parse(Fixtures.read("bedrock/chat_stream_obfuscation.json")))
                                 .get("chunks"));
    }

    private static Map<String, Object> choice(Object chunk) {
        return TestJson.object(TestJson.list(TestJson.object(chunk).get("choices")).get(0));
    }

    /** The chunks that carry text: 8 of the 16, whose padding joined is 641 characters. */
    private static List<Object> withText() {
        List<Object> out = new ArrayList<>();
        for (Object chunk : recorded()) {
            if (TestJson.object(choice(chunk).get("delta")).containsKey("content")) {
                out.add(chunk);
            }
        }
        return out;
    }

    private static String textOf(List<Object> chunks) {
        StringBuilder b = new StringBuilder();
        for (Object chunk : chunks) {
            Object content = TestJson.object(choice(chunk).get("delta")).get("content");
            if (content != null) {
                b.append((String) content);
            }
        }
        return b.toString();
    }

    private static List<Object> withoutPadding(List<Object> chunks) {
        for (Object chunk : chunks) {
            choice(chunk).remove("obfuscation");
        }
        return chunks;
    }

    /** The streamed reply of these chunks, read to its end: "complete", or "blocked:" with the leg and category. */
    private String outcome(List<Object> chunks, List<Object> seen) throws Exception {
        List<byte[]> frames = new ArrayList<>();
        for (Object chunk : chunks) {
            frames.add(EventStreams.chunk(TestJson.write(chunk)));
        }
        bedrock.replyAlways(BedrockStub.Reply.stream(frames));
        InvokeModelWithResponseStreamResponseHandler handler = InvokeModelWithResponseStreamResponseHandler.builder()
            .subscriber(InvokeModelWithResponseStreamResponseHandler.Visitor.builder().onChunk(seen::add).build())
            .build();
        try (BedrockRuntimeAsyncClient client = asyncClient(b -> b)) {
            client.invokeModelWithResponseStream(r -> r.modelId("example-model-id").contentType("application/json")
                                                       .body(SdkBytes.fromUtf8String(ASK)), handler)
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

    private String outcome(List<Object> chunks) throws Exception {
        return outcome(chunks, new ArrayList<>());
    }

    private List<String> replies() {
        List<String> out = new ArrayList<>();
        for (AirsStub.Request r : airs.responseScans()) {
            out.add(r.response());
        }
        return out;
    }

    private List<Map<String, Object>> contents() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (AirsStub.Request r : airs.requests()) {
            out.add(r.content());
        }
        return out;
    }

    @Test
    void aRecordedStreamWhoseChoicesCarryObfuscationPaddingIsScannedLikeTheSameStreamWithoutIt() throws Exception {
        List<Object> seen = new ArrayList<>();
        assertEquals("complete", outcome(recorded(), seen));
        assertEquals(16, seen.size());
        assertEquals(List.of(textOf(recorded())), replies());
        List<Map<String, Object>> sent = contents();
        airs.requests.clear();
        assertEquals("complete", outcome(withoutPadding(recorded())));
        assertEquals(sent, contents());
    }

    @Test
    void thePaddingOfAShorterStreamIsNotSentWithTheReplyText() throws Exception {
        List<Object> chunks = withText();
        assertEquals("complete", outcome(chunks));
        assertEquals(List.of(textOf(chunks)), replies());
    }

    @Test
    void paddingOf256CharactersWithoutWhiteSpaceIsNotSent() throws Exception {
        List<Object> chunks = withText();
        choice(chunks.get(1)).put("obfuscation", TOKEN_256);
        assertEquals("complete", outcome(chunks));
        assertEquals(List.of(textOf(chunks)), replies());
    }

    /** What is not padding stays a member of the choice and is read as before: free text, a URL, a string longer
     *  than 256 characters, any other value. The stub blocks a scan that holds the card. */
    static Stream<Arguments> notPadding() {
        return Stream.of(
            Arguments.of("free text", SENTENCE, CARD),
            Arguments.of("a URL", "https://pay.example/r/7Qx2", "https://pay.example/r/7Qx2"),
            Arguments.of("257 characters", TOKEN_257, TOKEN_257),
            Arguments.of("an object", Map.of("note", SENTENCE), CARD),
            Arguments.of("a list", List.of(SENTENCE), CARD));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("notPadding")
    void anObfuscationMemberHoldingAnythingElseIsStillRead(String name, Object value, String mark) throws Exception {
        airs.answer(r -> AirsStub.Reply.fixture(r.body.contains(CARD) ? "prompt_block_injection"
                         : r.content().containsKey("response") ? "prompt_response_allow" : "prompt_allow"));
        List<Object> chunks = withText();
        choice(chunks.get(1)).put("obfuscation", value);
        String outcome = outcome(chunks);
        String scanned = String.join("\n", replies());
        assertTrue(scanned.contains(mark), scanned);
        assertEquals(mark.equals(CARD) ? "blocked:response:malicious" : "complete", outcome);
    }

    @Test
    void aDeltaThatIsNotAnObjectBesideThePaddingStillMakesTheReplyUnreadable() throws Exception {
        List<Object> chunks = withText();
        choice(chunks.get(1)).put("delta", "the rest of the reply.");
        assertEquals("blocked:response:unscannable", outcome(chunks));
        assertTrue(replies().isEmpty());
    }
}

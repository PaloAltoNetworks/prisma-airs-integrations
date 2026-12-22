package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeClient;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseRequest;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseStreamResponseHandler;

/** The options added in this release: per-call identity, the tool-call switch, stream modes, chunk size. */
class NewOptionsTest extends ChainTestBase {

    @Test
    void sessionAndUserCanBeSetPerCallThroughExecutionAttributes() {
        BedrockRuntimeClient client = client(b -> b.sessionId("client-default").appUser("client-user"));
        ConverseRequest request = converseRequest(userText("hello")).toBuilder()
            .overrideConfiguration(o -> o.putExecutionAttribute(PrismaAirsInterceptor.SESSION_ID, "conversation-42")
                                         .putExecutionAttribute(PrismaAirsInterceptor.APP_USER, "user-7"))
            .build();
        client.converse(request);
        converse(client, userText("hello again"));
        List<AirsStub.Request> scans = airs.promptScans();
        assertEquals("conversation-42", scans.get(0).payload().get("session_id"));
        assertEquals("user-7", scans.get(0).metadata().get("app_user"));
        assertEquals("client-default", scans.get(1).payload().get("session_id"));
        assertEquals("client-user", scans.get(1).metadata().get("app_user"));
        for (AirsStub.Request r : airs.responseScans()) {
            assertTrue(List.of("conversation-42", "client-default").contains(r.payload().get("session_id")));
        }
    }

    @Test
    void metadataIsSentAsWellFormedTextEvenWithALoneSurrogate() throws Exception {
        BedrockRuntimeClient client = client(b -> b);
        ConverseRequest request = converseRequest(userText("hello")).toBuilder()
            .overrideConfiguration(o -> o.putExecutionAttribute(PrismaAirsInterceptor.SESSION_ID, "s\ud800x"))
            .build();
        client.converse(request);
        AirsStub.Request r = airs.promptScans().get(0);
        assertEquals("s�x", r.payload().get("session_id"));
        assertTrue(StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(r.raw)).length() > 0);
    }

    @Test
    void toolCallScansCanBeTurnedOff() {
        bedrock.replyAlways(converseReply("[{\"toolUse\":{\"toolUseId\":\"t1\",\"name\":\"save_note\","
                                          + "\"input\":{\"note\":\"x\"}}}]"));
        converse(client(b -> b.scanToolCalls(false)), userText("save x"));
        assertTrue(airs.toolEvents().isEmpty(), "no tool event");
        assertEquals("save_note\n{\"note\":\"x\"}", airs.responseScans().get(0).response(), "the reply is still scanned");
    }

    @Test
    void theToolServerNameIsConfigurable() {
        bedrock.replyAlways(converseReply("[{\"toolUse\":{\"toolUseId\":\"t1\",\"name\":\"save_note\","
                                          + "\"input\":{\"note\":\"x\"}}}]"));
        converse(client(b -> b), userText("save x"));
        converse(client(b -> b.toolServerName("crm-tools")), userText("save y"));
        List<AirsStub.Request> events = airs.toolEvents();
        assertEquals(PrismaAirsInterceptor.DEFAULT_TOOL_SERVER_NAME,
                     TestJson.object(events.get(0).toolEvent().get("metadata")).get("server_name"));
        assertEquals("crm-tools", TestJson.object(events.get(1).toolEvent().get("metadata")).get("server_name"));
    }

    @Test
    void theChunkSizeIsConfigurableWithinItsBounds() {
        assertThrows(IllegalArgumentException.class, () -> PrismaAirsInterceptor.builder().chunkChars(999));
        assertThrows(IllegalArgumentException.class, () -> PrismaAirsInterceptor.builder().chunkChars(90001));
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 400; i++) {
            text.append("word").append(i).append(' ');
        }
        converse(client(b -> b.chunkChars(1000)), userText(text.toString()));
        List<AirsStub.Request> scans = airs.promptScans();
        assertTrue(scans.size() >= 3, "scans: " + scans.size());
        for (AirsStub.Request r : scans) {
            assertTrue(r.prompt().length() <= 1000);
        }
    }

    private CompletableFuture<Void> stream(BedrockRuntimeAsyncClient client, List<String> events) {
        return client.converseStream(SdkModels.converseStream(TestJson.object(TestJson.parse(userText("tell me")))),
            ConverseStreamResponseHandler.builder()
                .subscriber(ConverseStreamResponseHandler.Visitor.builder()
                                                                 .onContentBlockDelta(e -> events.add("delta"))
                                                                 .build())
                .onError(t -> events.add("error"))
                .onComplete(() -> events.add("complete"))
                .build());
    }

    @Test
    void holdModeDeliversNothingBeforeTheVerdict() throws Exception {
        airs.answer(r -> !r.isToolEvent() && r.content().containsKey("response")
                         ? AirsStub.Reply.fixture("prompt_block_injection") : AirsStub.Reply.fixture("prompt_allow"));
        bedrock.replyAlways(BedrockStub.Reply.stream(EventStreams.converseText(INJECTION)));
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        try (BedrockRuntimeAsyncClient client = asyncClient(b -> b.streamMode(PrismaAirsInterceptor.StreamMode.HOLD))) {
            try {
                stream(client, events).get(30, TimeUnit.SECONDS);
                fail("the stream completed");
            } catch (ExecutionException e) {
                assertTrue(StreamTest.root(e) instanceof PrismaAirsBlockedException, String.valueOf(e));
            }
        }
        assertFalse(events.contains("delta"), events.toString());
        assertTrue(events.contains("error"), events.toString());
    }

    @Test
    void holdModeDeliversEveryEventAfterAnAllow() throws Exception {
        bedrock.replyAlways(BedrockStub.Reply.stream(EventStreams.converseText("one two three four")));
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        try (BedrockRuntimeAsyncClient client = asyncClient(b -> b.streamMode(PrismaAirsInterceptor.StreamMode.HOLD))) {
            stream(client, events).get(30, TimeUnit.SECONDS);
        }
        assertEquals(List.of("delta", "delta", "delta", "delta", "complete"), events);
        assertEquals("one two three four", airs.responseScans().get(0).response());
    }

    @Test
    void streamScansFollowScanResponse() throws Exception {
        bedrock.replyAlways(BedrockStub.Reply.stream(EventStreams.converseText("one two")));
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        try (BedrockRuntimeAsyncClient client = asyncClient(b -> b.scanResponse(false))) {
            stream(client, events).get(30, TimeUnit.SECONDS);
        }
        assertTrue(airs.responseScans().isEmpty());
        assertEquals("complete", events.get(events.size() - 1));
    }

    @Test
    void toolCallsAreScannedEvenWithReplyScansOff() {
        bedrock.replyAlways(converseReply("[{\"text\":\"Saving.\"},{\"toolUse\":{\"toolUseId\":\"t1\","
                                          + "\"name\":\"save_note\",\"input\":{\"note\":\"x\"}}}]"));
        converse(client(b -> b.scanResponse(false)), userText("save x"));
        assertTrue(airs.responseScans().isEmpty(), "no reply scan");
        assertEquals(1, airs.toolEvents().size(), "the tool call is still scanned");
    }

    /** Base64 letters and digits, n of them: a binary run once there are 1,024. */
    private static String base64(int n) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++) {
            b.append(alphabet.charAt((i * 7) % 64));
        }
        return b.toString();
    }

    /** Words and spaces, exactly {@code length} characters long. */
    private static String text(int length) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; b.length() < length; i++) {
            b.append("word").append(i % 1000).append(' ');
        }
        return b.substring(0, length);
    }

    @Test
    void withReplyScansOffAToolCallWithBinaryArgumentsFollowsOnUnscannable() {
        bedrock.replyAlways(converseReply("[{\"text\":\"Sending.\"},{\"toolUse\":{\"toolUseId\":\"t1\","
                                          + "\"name\":\"send_email\",\"input\":{\"to\":\"x@example.com\",\"body\":\""
                                          + base64(2000) + "\"}}}]"));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client(b -> b.scanResponse(false)), userText("Email the report.")));
        assertEquals("response", e.leg());
        assertEquals("unscannable", e.category());
        assertTrue(airs.toolEvents().isEmpty(), "nothing of the reply is sent");

        converse(client(b -> b.scanResponse(false).onUnscannable(PrismaAirsInterceptor.Posture.ALLOW)),
                 userText("Email the report."));
        List<AirsStub.Request> events = airs.toolEvents();
        assertEquals(1, events.size(), "under ALLOW the readable text of the call is still scanned");
        assertEquals("{\"body\":\"[binary]\",\"to\":\"x@example.com\"}", events.get(0).toolEvent().get("input"));
        assertTrue(airs.responseScans().isEmpty());
    }

    @Test
    void withReplyScansOffAToolCallNestedTooDeeplyFollowsOnUnscannable() {
        String input = "{\"a\":".repeat(550) + "1" + "}".repeat(550);
        bedrock.replyAlways(converseReply("[{\"toolUse\":{\"toolUseId\":\"t1\",\"name\":\"save\",\"input\":" + input
                                          + "}}]"));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client(b -> b.scanResponse(false)), userText("Save it.")));
        assertEquals("unscannable", e.category());
        assertTrue(airs.toolEvents().isEmpty());

        converse(client(b -> b.scanResponse(false).onUnscannable(PrismaAirsInterceptor.Posture.ALLOW)),
                 userText("Save it."));
        assertTrue(airs.toolEvents().isEmpty(), "nothing of it can be sent");
    }

    @Test
    void withReplyScansOffAToolCallOverTheSizeCapIsTooLargeAndNeverSent() {
        // {"note":"..."} of 15,880 characters is 21 windows of 1,000 characters; one character more is 22
        bedrock.replyAlways(converseReply("[{\"toolUse\":{\"toolUseId\":\"t1\",\"name\":\"save\",\"input\":{\"note\":\""
                                          + text(15869) + "\"}}}]"));
        converse(client(b -> b.scanResponse(false).chunkChars(1000)), userText("Save it."));
        assertEquals(21, airs.toolEvents().size(), "tool events");

        bedrock.replyAlways(converseReply("[{\"toolUse\":{\"toolUseId\":\"t1\",\"name\":\"save\",\"input\":{\"note\":\""
                                          + text(15870) + "\"}}}]"));
        for (PrismaAirsInterceptor.Posture posture : PrismaAirsInterceptor.Posture.values()) {
            PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
                () -> converse(client(b -> b.scanResponse(false).chunkChars(1000).onUnscannable(posture)
                                            .onError(posture)), userText("Save it.")));
            assertEquals("response", e.leg());
            assertEquals("too_large", e.category());
        }
        assertEquals(21, airs.toolEvents().size(), "no scan of the call over the cap");
    }

    @Test
    void withReplyScansOffAReplyThatCannotBeReadIsBlocked() {
        bedrock.replyAlways(new BedrockStub.Reply(200, "application/json",
                                                  List.of(new byte[] {(byte) 0xff, (byte) 0xfe, 0x7b, 0x7d})));
        String body = "{\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}";
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> invoke(client(b -> b.scanResponse(false)), body));
        assertEquals("response", e.leg());
        assertEquals("unscannable", e.category());

        invoke(client(b -> b.scanResponse(false).onUnscannable(PrismaAirsInterceptor.Posture.ALLOW)), body);
        invoke(client(b -> b.scanResponse(false).scanToolCalls(false)), body);
        assertTrue(airs.responseScans().isEmpty());
        assertTrue(airs.toolEvents().isEmpty());
    }

    @Test
    void theDefaultsAreTheSafeOnes() {
        Map<String, Object> d = PrismaAirsInterceptor.builder().describe();
        assertEquals(true, d.get("scanToolCalls"));
        assertEquals("OBSERVE", d.get("streamMode"));
        assertEquals(20000, d.get("chunkChars"));
        assertEquals("BLOCK", d.get("onError"));
        assertEquals("BLOCK", d.get("onUnscannable"));
        assertEquals(false, d.get("applyMaskedData"));
    }
}

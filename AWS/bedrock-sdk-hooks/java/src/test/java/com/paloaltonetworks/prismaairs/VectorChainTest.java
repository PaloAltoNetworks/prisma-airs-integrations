package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeClient;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseStreamResponseHandler;

/**
 * The shared seat vectors (prompt segments and reply pieces) through the SDK's real interceptor chain: each
 * vector the typed SDK model can express is sent as a real call, and what reaches AIRS, or the block, must be
 * what the vector says. Vectors the typed model cannot express are checked on the walker itself.
 */
class VectorChainTest extends ChainTestBase {

    /** Vectors sent as real calls, and vectors the typed model cannot express (checked on the walker). */
    private static final java.util.concurrent.atomic.AtomicInteger THROUGH_THE_CHAIN = new java.util.concurrent.atomic.AtomicInteger();
    private static final List<String> WALKER_ONLY = java.util.Collections.synchronizedList(new ArrayList<>());

    @AfterAll
    static void mostVectorsRanThroughTheChain() {
        System.out.println("vectors through the chain: " + THROUGH_THE_CHAIN + "; checked on the walker only: "
                           + WALKER_ONLY);
        // 54 prompt vectors and 32 reply vectors in all; the rest are operations without a body, a stream, or a
        // member of the wrong type that no application can build with the typed model.
        assertTrue(THROUGH_THE_CHAIN.get() >= 70, "through the chain: " + THROUGH_THE_CHAIN + ", walker only: "
                                                  + WALKER_ONLY);
    }

    private static List<Map<String, Object>> vectors(String function) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object o : Fixtures.vectors()) {
            Map<String, Object> v = TestJson.object(o);
            if (function.equals(v.get("function"))) {
                out.add(v);
            }
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static String joined(List<Object> parts, String member) {
        List<String> texts = new ArrayList<>();
        for (Object p : parts) {
            texts.add(member == null ? (String) p : (String) ((Map<String, Object>) p).get(member));
        }
        return String.join("\n", texts);
    }

    private void restart() {
        stopStubs();
        startStubs();
    }

    /** The vectors write placeholder blobs ("iVBOR"); the SDK's unmarshaller needs valid base64 there. */
    @SuppressWarnings("unchecked")
    static Object validBlobs(Object v) {
        if (v instanceof Map) {
            Map<String, Object> out = new java.util.LinkedHashMap<>();
            for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) {
                Object value = e.getValue();
                if (e.getKey().equals("bytes") && value instanceof String) {
                    try {
                        java.util.Base64.getDecoder().decode((String) value);
                    } catch (IllegalArgumentException notBase64) {
                        value = java.util.Base64.getEncoder().encodeToString(
                            ((String) value).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    }
                    out.put(e.getKey(), value);
                } else {
                    out.put(e.getKey(), validBlobs(value));
                }
            }
            return out;
        }
        if (v instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object o : (List<Object>) v) {
                out.add(validBlobs(o));
            }
            return out;
        }
        return v;
    }

    // ------------------------------------------------------------------ prompt segments

    @TestFactory
    Stream<DynamicTest> promptSegmentVectorsThroughTheChain() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> v : vectors("prompt_segments")) {
            Map<String, Object> in = TestJson.object(v.get("input"));
            String op = (String) in.get("operation");
            if (!List.of("Converse", "ConverseStream", "InvokeModel", "StartAsyncInvoke").contains(op)) {
                continue;
            }
            Map<String, Object> expected = TestJson.object(v.get("expected"));
            tests.add(DynamicTest.dynamicTest((String) v.get("id"), () -> {
                restart();
                Runnable call;
                try {
                    call = promptCall(op, in);
                } catch (SdkModels.NotRepresentable notRepresentable) {
                    WALKER_ONLY.add((String) v.get("id"));
                    return;                         // checked on the walker (VectorsTest)
                }
                THROUGH_THE_CHAIN.incrementAndGet();
                boolean unreadable = Boolean.TRUE.equals(expected.get("unreadable"));
                List<Object> segments = TestJson.list(expected.get("segments"));
                if (unreadable || segments.isEmpty()) {
                    PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class, call::run);
                    assertEquals("prompt", e.leg());
                    assertEquals("unscannable", e.category());
                    assertTrue(airs.requests().isEmpty(), "nothing sent to AIRS");
                    assertTrue(bedrock.sent().isEmpty(), "nothing sent to Bedrock");
                } else {
                    call.run();
                    List<AirsStub.Request> scans = airs.promptScans();
                    assertEquals(1, scans.size(), "prompt scans");
                    assertEquals(joined(segments, null), scans.get(0).prompt());
                }
            }));
        }
        return tests.stream();
    }

    private Runnable promptCall(String op, Map<String, Object> in) {
        switch (op) {
            case "Converse": {
                BedrockRuntimeClient client = client();
                var request = SdkModels.converse(TestJson.object(in.get("body")));
                return () -> client.converse(request);
            }
            case "ConverseStream": {
                var request = SdkModels.converseStream(TestJson.object(in.get("body")));
                bedrock.replyAlways(BedrockStub.Reply.stream(EventStreams.converseText("ok")));
                return () -> {
                    try (BedrockRuntimeAsyncClient client = asyncClient(b -> b)) {
                        client.converseStream(request, ConverseStreamResponseHandler.builder()
                                                           .subscriber(e -> { })
                                                           .build())
                              .get(30, TimeUnit.SECONDS);
                    } catch (java.util.concurrent.ExecutionException e) {
                        Throwable c = StreamTest.root(e);
                        if (c instanceof RuntimeException) {
                            throw (RuntimeException) c;
                        }
                        throw new IllegalStateException(c);
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                };
            }
            case "InvokeModel": {
                BedrockRuntimeClient client = client();
                bedrock.replyAlways(BedrockStub.Reply.json("{\"generation\":\"ok\"}"));
                String raw = (String) in.get("raw");
                return () -> client.invokeModel(r -> r.modelId("example-model-id")
                                                      .contentType("application/json")
                                                      .body(SdkBytes.fromUtf8String(raw)));
            }
            default: {
                BedrockRuntimeClient client = client();
                bedrock.replyAlways(BedrockStub.Reply.json("{\"invocationArn\":\"arn:aws:bedrock:us-east-1:"
                                                           + "111122223333:async-invoke/example\"}"));
                var request = SdkModels.startAsyncInvoke(TestJson.object(in.get("body")));
                return () -> client.startAsyncInvoke(request);
            }
        }
    }

    // ------------------------------------------------------------------ reply pieces

    @TestFactory
    Stream<DynamicTest> replyPieceVectorsThroughTheChain() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> v : vectors("response_pieces")) {
            Map<String, Object> in = TestJson.object(v.get("input"));
            String op = (String) in.get("operation");
            if (!List.of("Converse", "InvokeModel", "StartAsyncInvoke").contains(op)) {
                continue;                           // streamed replies: StreamTest; bidirectional: VectorsTest
            }
            Map<String, Object> expected = TestJson.object(v.get("expected"));
            tests.add(DynamicTest.dynamicTest((String) v.get("id"), () -> {
                restart();
                Runnable call;
                if (op.equals("Converse")) {
                    Map<String, Object> body = TestJson.object(in.get("body"));
                    try {
                        SdkModels.converseResponse(body);
                    } catch (SdkModels.NotRepresentable notRepresentable) {
                        WALKER_ONLY.add((String) v.get("id"));
                        return;                     // checked on the walker (VectorsTest)
                    }
                    bedrock.replyAlways(BedrockStub.Reply.json(TestJson.write(validBlobs(body))));
                    BedrockRuntimeClient client = client();
                    call = () -> converse(client, userText("question"));
                } else if (op.equals("InvokeModel")) {
                    bedrock.replyAlways(BedrockStub.Reply.json((String) in.get("raw")));
                    BedrockRuntimeClient client = client();
                    call = () -> invoke(client, "{\"messages\":[{\"role\":\"user\",\"content\":\"question\"}]}");
                } else {
                    bedrock.replyAlways(BedrockStub.Reply.json("{\"invocationArn\":\"arn:aws:bedrock:us-east-1:"
                                                               + "111122223333:async-invoke/example\"}"));
                    BedrockRuntimeClient client = client();
                    call = () -> client.startAsyncInvoke(SdkModels.startAsyncInvoke(TestJson.object(TestJson.parse(
                        "{\"modelInput\":{\"prompt\":\"question\"}}"))));
                }
                THROUGH_THE_CHAIN.incrementAndGet();
                if (expected.containsKey("skip")) {
                    call.run();
                    assertTrue(airs.responseScans().isEmpty(), "no reply scan");
                    String skip = (String) expected.get("skip");
                    if (!skip.equals("no-response")) {
                        assertTrue(log.actions().contains("skipped-" + skip), log.lines().toString());
                    }
                    return;
                }
                boolean unreadable = Boolean.TRUE.equals(expected.get("unreadable"));
                List<Object> pieces = TestJson.list(expected.get("pieces"));
                if (unreadable || pieces.isEmpty()) {
                    PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class, call::run);
                    assertEquals("response", e.leg());
                    assertEquals("unscannable", e.category());
                    assertTrue(airs.responseScans().isEmpty(), "no reply scan");
                } else {
                    call.run();
                    List<AirsStub.Request> scans = airs.responseScans();
                    assertEquals(1, scans.size(), "reply scans");
                    assertEquals(joined(pieces, "text"), scans.get(0).response());
                }
            }));
        }
        return tests.stream();
    }

    @TestFactory
    Stream<DynamicTest> unreadablePromptsAreScannedUnderTheAllowPosture() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> v : vectors("prompt_segments")) {
            Map<String, Object> in = TestJson.object(v.get("input"));
            Map<String, Object> expected = TestJson.object(v.get("expected"));
            if (!"InvokeModel".equals(in.get("operation")) || !Boolean.TRUE.equals(expected.get("unreadable"))
                || TestJson.list(expected.get("segments")).isEmpty()) {
                continue;
            }
            tests.add(DynamicTest.dynamicTest((String) v.get("id"), () -> {
                restart();
                bedrock.replyAlways(BedrockStub.Reply.json("{\"generation\":\"ok\"}"));
                BedrockRuntimeClient client = client(b -> b.onUnscannable(PrismaAirsInterceptor.Posture.ALLOW));
                String raw = (String) in.get("raw");
                client.invokeModel(r -> r.modelId("example-model-id").contentType("application/json")
                                         .body(SdkBytes.fromUtf8String(raw)));
                List<AirsStub.Request> scans = airs.promptScans();
                assertEquals(1, scans.size());
                assertEquals(joined(TestJson.list(expected.get("segments")), null), scans.get(0).prompt());
            }));
        }
        return tests.stream();
    }
}

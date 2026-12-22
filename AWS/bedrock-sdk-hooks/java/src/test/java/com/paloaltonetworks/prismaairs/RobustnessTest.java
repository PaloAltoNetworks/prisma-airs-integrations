package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeClient;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithBidirectionalStreamInput;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithBidirectionalStreamRequest;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithBidirectionalStreamResponseHandler;

/** Malformed input never escapes as an unexpected exception, and calls on one client never share state. */
class RobustnessTest extends ChainTestBase {

    private static List<byte[]> malformedBodies() {
        List<byte[]> out = new ArrayList<>();
        String[] texts = {"", " ", "{", "{\"messages\":", "{\"messages\":[{\"role\":\"user\",\"content\":[null,5,\"x\"]}]}",
                          "{\"messages\":\"nope\"}", "{\"messages\":[\"junk\",{\"role\":\"user\"}]}",
                          "{\"prompt\":NaN}", "{\"prompt\":1e99999}", "[1,2,3]", "\"just a string\"", "nul",
                          "{\"choices\":[{\"message\":{\"content\":[{\"type\":\"text\"}]}}]}",
                          "{\"taskType\":5,\"messages\":{},\"message\":[],\"texts\":\"x\",\"inputText\":{}}",
                          "{\"a\":" + "[".repeat(3000) + "]".repeat(3000) + "}",
                          "{\"x\":\"\\ud800\\udc00\\ud800\",\"y\":\"\\u0000\"}", "{\"x\":\"" + "\\\\".repeat(5000) + "n\"}"};
        for (String t : texts) {
            out.add(t.getBytes(StandardCharsets.UTF_8));
        }
        out.add(new byte[] {(byte) 0xff, (byte) 0xfe, 0x41});
        out.add(new byte[] {'{', '"', 'a', '"', ':', '"', 0, 0, '"', '}'});
        Random rng = new Random(7);
        for (int i = 0; i < 40; i++) {
            byte[] b = new byte[rng.nextInt(200)];
            rng.nextBytes(b);
            out.add(b);
        }
        return out;
    }

    @Test
    void malformedRequestBodiesNeverRaiseAnythingButABlock() {
        for (byte[] body : malformedBodies()) {
            for (PrismaAirsInterceptor.Posture posture : PrismaAirsInterceptor.Posture.values()) {
                BedrockRuntimeClient client = client(b -> b.onUnscannable(posture));
                try {
                    client.invokeModel(r -> r.modelId("example-model-id").contentType("application/json")
                                             .body(SdkBytes.fromByteArray(body)));
                } catch (PrismaAirsBlockedException expected) {
                    // a block is an answer
                } catch (RuntimeException e) {
                    fail("unexpected " + e + " for " + new String(body, StandardCharsets.UTF_8));
                }
            }
        }
    }

    @Test
    void malformedReplyBodiesNeverRaiseAnythingButABlock() {
        for (byte[] body : malformedBodies()) {
            bedrock.replyAlways(new BedrockStub.Reply(200, "application/json", List.of(body)));
            BedrockRuntimeClient client = client(b -> b);
            try {
                invoke(client, "{\"messages\":[{\"role\":\"user\",\"content\":\"q\"}]}");
            } catch (PrismaAirsBlockedException expected) {
                // a block is an answer
            } catch (RuntimeException e) {
                fail("unexpected " + e + " for " + new String(body, StandardCharsets.UTF_8));
            }
        }
    }

    @Test
    void concurrentCallsOnOneClientKeepTheirOwnState() throws Exception {
        bedrock.reply(sent -> {
            Map<String, Object> req = TestJson.object(TestJson.parse(sent.body));
            Map<String, Object> msg = TestJson.object(TestJson.list(req.get("messages")).get(0));
            Map<String, Object> block = TestJson.object(TestJson.list(msg.get("content")).get(0));
            return converseReply("[{\"text\":\"reply to " + block.get("text") + "\"}]");
        });
        BedrockRuntimeClient client = client(b -> b);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<String>> results = new ArrayList<>();
        for (int i = 0; i < 32; i++) {
            String text = "question " + i;
            results.add(pool.submit(() -> converse(client, userText(text)).output().message().content().get(0).text()));
        }
        for (int i = 0; i < 32; i++) {
            assertEquals("reply to question " + i, results.get(i).get(60, TimeUnit.SECONDS));
        }
        pool.shutdown();
        for (AirsStub.Request r : airs.responseScans()) {
            assertEquals("reply to " + r.prompt(), r.response(), "each reply scan carries its own turn");
        }
        assertEquals(32, airs.responseScans().size());
    }

    @Test
    void bidirectionalStreamsAreSkippedAndLogged() {
        try (BedrockRuntimeAsyncClient client = asyncClient(b -> b)) {
            Publisher<InvokeModelWithBidirectionalStreamInput> nothing = s -> s.onSubscribe(
                new org.reactivestreams.Subscription() {
                    @Override
                    public void request(long n) {
                        s.onComplete();
                    }

                    @Override
                    public void cancel() {
                    }
                });
            try {
                CompletableFuture<Void> f = client.invokeModelWithBidirectionalStream(
                    InvokeModelWithBidirectionalStreamRequest.builder().modelId("example-voice-model").build(),
                    nothing,
                    InvokeModelWithBidirectionalStreamResponseHandler.builder().subscriber(e -> { }).build());
                f.get(10, TimeUnit.SECONDS);
            } catch (Exception ignored) {
                // the stub does not speak this protocol; only the interceptor's decision matters here
            }
        }
        assertTrue(airs.requests().isEmpty(), "nothing sent to AIRS");
        assertTrue(log.actions().contains("skipped-operation"), log.lines().toString());
    }
}

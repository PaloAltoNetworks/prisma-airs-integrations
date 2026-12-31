package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeClient;

/**
 * History, size and scan outcomes: each piece of history is scanned once, long text goes in separate scans
 * that stay inside AIRS's limits, an oversized leg is never sent, and AIRS's answers map to allow or block.
 */
class ScanSizeAndOutcomeTest extends ChainTestBase {

    private static final Pattern URL = Pattern.compile("[Hh][Tt][Tt][Pp][Ss]?://");

    private static int urls(String text) {
        Matcher m = URL.matcher(text);
        int n = 0;
        while (m.find()) {
            n++;
        }
        return n;
    }

    private static String words(int count) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < count; i++) {
            b.append("word").append(i % 1000).append(' ');
        }
        return b.toString();
    }

    /** Words and spaces, exactly {@code length} characters long (each word with its space is 6 or more). */
    private static String text(int length) {
        return words(length / 6 + 1).substring(0, length);
    }

    @Test
    void aSecondCallScansOnlyTheNewTurn() {
        BedrockRuntimeClient client = client(b -> b);
        converse(client, userText("What is the capital of France?"));
        converse(client, """
            {"messages":[{"role":"user","content":[{"text":"What is the capital of France?"}]},
                         {"role":"assistant","content":[{"text":"Paris."}]},
                         {"role":"user","content":[{"text":"And of Italy?"}]}]}
            """);
        List<AirsStub.Request> prompts = airs.promptScans();
        assertEquals(2, prompts.size());
        assertEquals("What is the capital of France?", prompts.get(0).prompt());
        assertEquals("And of Italy?", prompts.get(1).prompt());
    }

    @Test
    void aBlockedTextIsScannedAgainOnTheNextCall() {
        airs.answerAlways("prompt_block_injection");
        BedrockRuntimeClient client = client(b -> b);
        for (int i = 0; i < 2; i++) {
            assertThrows(PrismaAirsBlockedException.class, () -> converse(client, userText(INJECTION)));
        }
        assertEquals(2, airs.promptScans().size());
        assertTrue(bedrock.sent().isEmpty());
    }

    @Test
    void aLongPromptGoesInSeparateScansWithinTheLimit() {
        BedrockRuntimeClient client = client(b -> b);
        String text = words(20000);
        converse(client, userText(text));
        List<AirsStub.Request> prompts = airs.promptScans();
        assertTrue(prompts.size() >= 3, "scans: " + prompts.size());
        for (AirsStub.Request r : prompts) {
            assertTrue(r.prompt().codePointCount(0, r.prompt().length()) <= 20000);
            assertEquals(1, TestJson.list(r.payload().get("contents")).size(), "one contents item per scan");
        }
    }

    @Test
    void aTextOneCharacterOverTheDefaultGoesInTwoOverlappingScans() {
        String text = text(20001);
        converse(client(b -> b), userText(text));
        List<AirsStub.Request> prompts = airs.promptScans();
        assertEquals(2, prompts.size(), "scans");
        assertEquals(text.substring(0, 20000), prompts.get(0).prompt(), "the first scan holds 20,000 characters");
        assertEquals(text.substring(20000 - 256), prompts.get(1).prompt(),
                     "the second scan starts 256 characters before the first one ends");
    }

    // At 1,000 characters per scan, each window starts 744 characters after the one before (an overlap of 256),
    // so 21 windows hold at most 1,000 + 20 * 744 = 15,880 characters.

    @Test
    void aLegOfTwentyOneWindowsIsSentInTwentyOneScans() {
        String text = text(15880);
        converse(client(b -> b.chunkChars(1000)), userText(text));
        List<AirsStub.Request> prompts = airs.promptScans();
        assertEquals(21, prompts.size(), "scans");
        for (int k = 0; k < 21; k++) {
            assertEquals(text.substring(744 * k, Math.min(744 * k + 1000, text.length())), prompts.get(k).prompt(),
                         "window " + k);
        }
        assertEquals(1, bedrock.sent().size(), "sent to Bedrock");
    }

    @Test
    void aLegOfTwentyTwoWindowsIsTooLargeAndNeverSent() {
        BedrockRuntimeClient client = client(b -> b.chunkChars(1000)
                                                   .onUnscannable(PrismaAirsInterceptor.Posture.ALLOW)
                                                   .onError(PrismaAirsInterceptor.Posture.ALLOW));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client, userText(text(15881))));
        assertEquals("prompt", e.leg());
        assertEquals("too_large", e.category());
        assertTrue(airs.requests().isEmpty(), "nothing sent to AIRS");
        assertTrue(bedrock.sent().isEmpty(), "nothing sent to Bedrock");
    }

    @Test
    void aReplyOfTwentyOneWindowsIsScannedAndOneOfTwentyTwoIsWithheldUnscanned() {
        bedrock.replyAlways(converseReply("[{\"text\":" + EventStreams.quote(text(15880)) + "}]"));
        converse(client(b -> b.chunkChars(1000)), userText("hello"));
        assertEquals(21, airs.responseScans().size(), "reply scans");
        bedrock.replyAlways(converseReply("[{\"text\":" + EventStreams.quote(text(15881)) + "}]"));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client(b -> b.chunkChars(1000)), userText("hello")));
        assertEquals("response", e.leg());
        assertEquals("too_large", e.category());
        assertEquals(21, airs.responseScans().size(), "no scan of the reply over the cap");
    }

    @Test
    void anyBlockingChunkBlocksTheCall() {
        String text = words(20000) + INJECTION;
        airs.answer(r -> r.prompt() != null && r.prompt().contains(INJECTION)
                         ? AirsStub.Reply.fixture("prompt_block_injection")
                         : AirsStub.Reply.fixture("prompt_allow"));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client(b -> b), userText(text)));
        assertEquals("prompt", e.leg());
        assertEquals("malicious", e.category());
    }

    @Test
    void anOversizedPromptIsNeverSentAndBlocksUnderEveryPosture() {
        BedrockRuntimeClient client = client(b -> b.onUnscannable(PrismaAirsInterceptor.Posture.ALLOW)
                                                   .onError(PrismaAirsInterceptor.Posture.ALLOW));
        String text = words(60000);
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client, userText(text)));
        assertEquals("too_large", e.category());
        assertTrue(airs.requests().isEmpty(), "nothing sent to AIRS");
        assertTrue(bedrock.sent().isEmpty(), "nothing sent to Bedrock");
    }

    @Test
    void replyScansCarryAtMostNinetyUrlsEach() {
        StringBuilder reply = new StringBuilder();
        for (int i = 0; i < 150; i++) {
            reply.append("https://e").append(i).append(".example/ ");
        }
        bedrock.replyAlways(converseReply("[{\"text\":\"" + reply + "\"}]"));
        converse(client(b -> b), userText("list the links"));
        List<AirsStub.Request> scans = airs.responseScans();
        assertTrue(scans.size() >= 2, "reply scans: " + scans.size());
        List<Integer> counts = new ArrayList<>();
        for (AirsStub.Request r : scans) {
            counts.add(urls(r.response()) + urls(r.prompt() == null ? "" : r.prompt()));
        }
        for (int n : counts) {
            assertTrue(n <= 100, counts.toString());
        }
        for (AirsStub.Request r : scans) {
            assertTrue(urls(r.response()) <= 90, counts.toString());
        }
    }

    // ------------------------------------------------------------------ what AIRS answers

    @Test
    void aRefusalBlocksEvenUnderOnErrorAllow() {
        airs.answerAlways("tool_unsupported_method_400");
        BedrockRuntimeClient client = client(b -> b.onError(PrismaAirsInterceptor.Posture.ALLOW));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client, userText("hello")));
        assertEquals("prompt", e.leg());
        assertTrue(bedrock.sent().isEmpty());
    }

    @Test
    void aRevokedKeyBlocksEvenUnderOnErrorAllow() {
        airs.answer(r -> AirsStub.Reply.json(403, "{\"error\":{\"message\":\"forbidden\"}}"));
        BedrockRuntimeClient client = client(b -> b.onError(PrismaAirsInterceptor.Posture.ALLOW));
        assertThrows(PrismaAirsBlockedException.class, () -> converse(client, userText("hello")));
    }

    @Test
    void serverErrorsAndRateLimitsFollowOnError() {
        for (int status : new int[] {500, 503, 429}) {
            airs.answer(r -> AirsStub.Reply.json(status, "{\"error\":\"busy\"}"));
            assertThrows(PrismaAirsBlockedException.class, () -> converse(client(b -> b), userText("hello")));
            converse(client(b -> b.onError(PrismaAirsInterceptor.Posture.ALLOW)), userText("hello"));
        }
    }

    @Test
    void anAnswerOverTenMegabytesFollowsOnError() {
        String big = answerWith("prompt_allow", java.util.Map.of("padding", "p".repeat(11 * 1024 * 1024)));
        airs.answer(r -> AirsStub.Reply.json(200, big));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client(b -> b), userText("hello")));
        assertEquals("airs_error", e.category());
        converse(client(b -> b.onError(PrismaAirsInterceptor.Posture.ALLOW)), userText("hello again"));
    }

    @Test
    void anUnreachableAirsFailsClosed() {
        BedrockRuntimeClient client = bedrock.client(PrismaAirsInterceptor.builder()
                                                                         .endpoint("https://127.0.0.1:9")
                                                                         .timeout(java.time.Duration.ofSeconds(2))
                                                                         .build());
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(client, userText("hello")));
        assertEquals("airs_error", e.category());
        assertTrue(bedrock.sent().isEmpty());
    }

    @Test
    void anAnswerWithoutAnActionFollowsOnError() {
        airs.answer(r -> AirsStub.Reply.json(200, "{\"category\":\"benign\"}"));
        assertThrows(PrismaAirsBlockedException.class, () -> converse(client(b -> b), userText("hello")));
        converse(client(b -> b.onError(PrismaAirsInterceptor.Posture.ALLOW)), userText("hello"));
    }
}

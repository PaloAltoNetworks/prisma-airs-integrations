package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeClient;

/** The per-client verdict cache: only clean allows, 600 seconds, 4,096 entries, least recently used out. */
class CacheTest extends ChainTestBase {

    @Test
    void entriesExpireAfterSixHundredSeconds() {
        AtomicLong now = new AtomicLong(1_000_000);
        PrismaAirsInterceptor.VerdictCache cache = new PrismaAirsInterceptor.VerdictCache(4096, 600_000, now::get);
        cache.put("k");
        now.addAndGet(599_999);
        assertTrue(cache.contains("k"));
        now.addAndGet(1);
        assertFalse(cache.contains("k"));
    }

    @Test
    void theLeastRecentlyUsedEntryLeavesFirst() {
        AtomicLong now = new AtomicLong();
        PrismaAirsInterceptor.VerdictCache cache = new PrismaAirsInterceptor.VerdictCache(4096, 600_000, now::get);
        for (int i = 0; i < 4096; i++) {
            cache.put("k" + i);
        }
        assertTrue(cache.contains("k0"));          // k0 is now the most recently used
        cache.put("k4096");
        assertTrue(cache.contains("k0"));
        assertFalse(cache.contains("k1"));
        assertEquals(4096, cache.size());
    }

    @Test
    void anAllowFlaggedAsDegradedIsNotKept() {
        airs.answer(r -> AirsStub.Reply.json(200, answerWith("prompt_response_allow", Map.of("timeout", true))));
        BedrockRuntimeClient client = client(b -> b);
        converse(client, userText("hello"));
        converse(client, userText("hello"));
        assertEquals(2, airs.promptScans().size());
    }

    @Test
    void anAllowUnderOnErrorIsNotKept() {
        airs.answer(r -> AirsStub.Reply.json(503, "{}"));
        BedrockRuntimeClient client = client(b -> b.onError(PrismaAirsInterceptor.Posture.ALLOW));
        converse(client, userText("hello"));
        converse(client, userText("hello"));
        assertEquals(2, airs.promptScans().size());
    }

    @Test
    void aMaskedAllowIsNotKept() {
        airs.answer(r -> AirsStub.Reply.json(200, answerWith("prompt_response_allow", Map.of("masked", true))));
        BedrockRuntimeClient client = client(b -> b);
        converse(client, userText("hello"));
        converse(client, userText("hello"));
        assertEquals(2, airs.promptScans().size());
    }

    @Test
    void eachInterceptorHasItsOwnCache() {
        converse(client(b -> b), userText("hello"));
        converse(client(b -> b), userText("hello"));
        assertEquals(2, airs.promptScans().size());
    }
}

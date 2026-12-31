package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeClient;

/**
 * The API key is read without the white space around it (a {@code .env} saved with CRLF, a secret file that ends
 * in a newline), a key no HTTP header can carry is never sent, and the key never shows in a log line, an
 * exception message or a verdict copy.
 */
class ApiKeyTest extends ChainTestBase {

    private static final String KEY = "FAKE-KEY-DO-NOT-USE-123";

    private static UnaryOperator<String> environmentWith(String key) {
        return name -> "PRISMA_AIRS_API_KEY".equals(name) ? key : System.getenv(name);
    }

    private BedrockRuntimeClient clientWithKey(String key, UnaryOperator<PrismaAirsInterceptor.Builder> config) {
        return bedrock.client(config.apply(base().environment(environmentWith(key))).build());
    }

    /** What a block shows: the log lines, the exception's message, and its verdict copy. */
    private List<String> shown(PrismaAirsBlockedException e) {
        List<String> texts = new ArrayList<>(log.lines());
        texts.add(e.toString());
        texts.add(String.valueOf(e.verdictJson()));
        return texts;
    }

    @ParameterizedTest
    @ValueSource(strings = {"\r", "\n", "\r\n", " \t\r\n", "\u00a0\n"})
    void aKeyEndingInALineBreakIsSentWithoutItAndNeverShown(String end) {
        // AIRS, or a proxy in front of it, refuses the key and repeats what it got
        airs.answer(r -> AirsStub.Reply.json(401, "{\"error\":\"not authenticated: " + r.headers.get("x-pan-token")
                                                  + "\"}"));
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(clientWithKey(KEY + end, b -> b), userText("hello")));
        assertEquals("prompt", e.leg());
        assertEquals("airs_error", e.category());
        for (String text : shown(e)) {
            assertFalse(text.contains(KEY), text);
        }
        assertEquals(List.of(KEY), airs.requests().get(0).headers.get("x-pan-token"), "sent without the line break");
        assertTrue(bedrock.sent().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"FAKE-KEY\u0000-DO-NOT-USE-123", "FAKE-KEY-DO-NOT-USE-123\u0000",
                            "FAKE-KEY\r\nX-Extra: DO-NOT-USE-123", "FAKE-KEY\u007f-DO-NOT-USE-123",
                            "FAKE-KEY\u2028DO-NOT-USE-123"})
    void aKeyThatStillHoldsAControlCharacterIsRefusedWithoutBeingShown(String key) {
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(clientWithKey(key, b -> b), userText("hello")));
        assertEquals("prompt", e.leg());
        assertEquals("airs_error", e.category());
        assertTrue(airs.requests().isEmpty(), "nothing sent to AIRS");
        assertTrue(bedrock.sent().isEmpty(), "nothing sent to Bedrock");
        for (String text : shown(e)) {
            assertFalse(text.contains("FAKE-KEY"), text);
            assertFalse(text.contains("DO-NOT-USE"), text);
        }
        assertTrue(log.lines().stream().anyMatch(l -> l.contains("PRISMA_AIRS_API_KEY holds")), log.lines().toString());
    }

    @Test
    void aKeyThatCannotBeSentIsRefusedWhateverOnErrorSays() {
        // Prisma AIRS would refuse such a key, and a request that cannot be built is a refusal: it blocks even under
        // onError(ALLOW), unlike a missing key, which is an outage and follows onError.
        PrismaAirsBlockedException e = assertThrows(PrismaAirsBlockedException.class,
            () -> converse(clientWithKey("FAKE-KEY\u0000-DO-NOT-USE-123", b -> b.onError(PrismaAirsInterceptor.Posture.ALLOW)),
                           userText("hello")));
        assertEquals("airs_error", e.category());
        assertTrue(bedrock.sent().isEmpty(), "nothing sent to Bedrock");
        assertTrue(airs.requests().isEmpty(), "nothing sent to AIRS");
        assertFalse(log.lines().isEmpty());
        for (String line : log.lines()) {
            assertFalse(line.contains("FAKE-KEY"), line);
            assertFalse(line.contains("DO-NOT-USE"), line);
        }
    }
}

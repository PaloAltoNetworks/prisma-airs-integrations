package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.paloaltonetworks.prismaairs.PrismaAirsInterceptor.AirsText;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.document.Document;

/**
 * Properties of the reading helper beyond the shared vectors: speed, shape, surrogates, colour codes, and the fit
 * of metadata values to the lengths AIRS accepts.
 */
class HelperPropertiesTest {

    private static final String CARD = "4111 1111 1111 1111";
    private static final Pattern FREE = Pattern.compile("(?<![\\w])" + Pattern.quote(CARD) + "(?![\\w])");

    private static String dumps(Object v) {
        return TestJson.write(v);
    }

    /** JSON, JSON in JSON, the same once more, and JSON inside a sentence. */
    private static List<String> forms(String text) {
        Map<String, Object> note = new LinkedHashMap<>();
        note.put("note", text);
        String raw = dumps(note);
        Map<String, Object> page = new LinkedHashMap<>();
        page.put("page", raw);
        String pageText = dumps(page);
        Map<String, Object> page2 = new LinkedHashMap<>();
        page2.put("page", pageText);
        return List.of(raw, pageText, dumps(page2), "as " + raw + " shows", "as " + pageText + " shows");
    }

    @ParameterizedTest
    @ValueSource(strings = {"\n", "\r\n", "\t", "\r", "\f", "\b", "\u0001", "\u001f"})
    void aCardAfterAnEscapeStandsFree(String sep) {
        String text = "The card on file" + sep + CARD + sep + "thanks";
        for (String form : forms(text)) {
            assertTrue(FREE.matcher(AirsText.textForAirs(form)).find(), form);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("result", form);
            assertTrue(FREE.matcher(AirsText.jsonTextForAirs(result)).find(), form);
        }
    }

    @Test
    void charactersWrittenAsEscapesAreRead() {
        StringBuilder escaped = new StringBuilder();
        for (char c : ("card " + CARD).toCharArray()) {
            escaped.append(String.format("\\u%04x", (int) c));
        }
        for (String note : new String[] {escaped.toString(), "card\\u000a" + CARD, "card\\u005cn" + CARD,
                                         "\\u0022" + CARD + "\\u0022"}) {
            String raw = "{\"note\": \"" + note + "\"}";
            assertTrue(FREE.matcher(AirsText.textForAirs(raw)).find(), raw);
            assertTrue(FREE.matcher(AirsText.textForAirs("as " + raw + " shows")).find(), raw);
        }
    }

    // ------------------------------------------------------------------ terminal colour codes

    @Test
    void colourCodesAreReadOutOfAText() {
        String sent = "\u001b[1mbold\u001b[0m, 4\u001b[1m\u001b[4m2, v\u001b[0m2, 2\u001b[0mnd, pass\u001b[Kword";
        assertEquals(sent + "\nbold, 42, v 2, 2 nd, password", AirsText.decodeJsonText(sent));
        assertEquals("\\u001b[1mx\n\u001b[1mx\nx", AirsText.decodeJsonText("\\u001b[1mx"));
    }

    @Test
    void aNumberBesideAColourCodeStandsFree() {
        for (String code : new String[] {"\u001b[32m", "\u001b[01;31m\u001b[K", "\u001b[0m", "\u001b[38;5;196m",
                                         "\u001b[?25h", "\u001b[1 q", "\u001b(B", "\u001bM", "\u001b[m\u001b(B",
                                         "\u009b32m"}) {
            for (String t : new String[] {"match: " + code + CARD + "\u001b[m\u001b[K in the file",
                                          "visa" + code + CARD + "\u001b[0mthanks"}) {
                assertTrue(FREE.matcher(AirsText.textForAirs(t)).find(), t);
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("out", t);
                assertTrue(FREE.matcher(AirsText.jsonTextForAirs(m)).find(), t);
            }
        }
    }

    @Test
    void anEscapedColourCodeInJsonGetsItsSpace() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("e", "\u001b[K5");
        assertEquals("{\"e\":\"\\u001b[K 5\\n 5\"}", AirsText.jsonTextForAirs(m));
    }

    @Test
    void aLoneEscapeCharacterIsNothingToRead() {
        String text = "an ESC alone \u001b and [32m without one";
        assertEquals(text, AirsText.decodeJsonText(text));
    }

    @Test
    void onlyAsciiLettersDigitsAndUnderscoreGetASpaceAcrossAColourCode() {
        // Letters and digits are ASCII on purpose, so every language reads the same text.
        String[][] cases = {
            {"Card \u00e9\u001b[31m4111 1111 1111 1111", "Card \u00e94111 1111 1111 1111"},
            {"x\u00e9\u001b[0m5", "x\u00e95"},
            {"abc\u001b[0m\u0663\u0664", "abc\u0663\u0664"},
            {"\u00b2\u001b[0m7", "\u00b27"},
            {"5\u001b[0m\u00e9", "5\u00e9"},
            {"caf\u00e9\u001b[1m\u001b[0m42", "caf\u00e942"},
            {"a\u001b[0m5", "a 5"},
            {"_\u001b[1m9", "_ 9"},
            {"9\u001b[0m_", "9 _"},
        };
        for (String[] c : cases) {
            assertEquals(c[0] + "\n" + c[1], AirsText.decodeJsonText(c[0]), c[0]);
        }
    }

    // ------------------------------------------------------------------ values

    @Test
    void sdkValuesAreReadLikePlainOnes() {
        Map<String, Document> m = new LinkedHashMap<>();
        m.put("b", Document.fromNumber(7));
        m.put("a", Document.fromString("x\ny"));
        m.put("c", Document.fromList(List.of(Document.fromBoolean(true), Document.fromNull())));
        assertEquals("{\"a\":\"x\\n y\",\"b\":7,\"c\":[true,null]}", AirsText.jsonTextForAirs(Document.fromMap(m)));
        assertEquals("hello\nworld", AirsText.textForAirs(SdkBytes.fromUtf8String("hello\nworld")));
        assertNull(AirsText.textForAirs(SdkBytes.fromByteArray(new byte[] {(byte) 0xff, 0x41})));
    }

    @Test
    void aValueThatHoldsItselfIsUnreadable() {
        List<Object> loop = new ArrayList<>();
        loop.add(loop);
        assertNull(AirsText.textForAirs(loop));
        assertTrue(AirsText.readForAirs(loop, true).unreadable());
        assertThrows(IllegalArgumentException.class, () -> AirsText.jsonTextForAirs(loop));
        Object odd = new Object() {
            @Override
            public String toString() {
                throw new IllegalStateException("no text");
            }
        };
        assertNull(AirsText.textForAirs(odd));
        assertThrows(IllegalArgumentException.class, () -> AirsText.jsonTextForAirs(List.of(odd)));
    }

    private static String randomText(Random rng, int n) {
        String[] alphabet = {"a", "b", " ", "\n", "\t", "\"", "\\", "/", "n", "u", "0", "4", "\u00e9", "\u4e2d",
                             "\ud83d\ude00", "\u0001", "\ud800", "\udc00", "{", "}", "[", "]", ":", ",", "h", "t",
                             "p", "s"};
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++) {
            b.append(alphabet[rng.nextInt(alphabet.length)]);
        }
        return b.toString();
    }

    private static Object randomValue(Random rng, int depth) {
        double r = rng.nextDouble();
        if (depth > 3 || r < 0.4) {
            return randomText(rng, rng.nextInt(30));
        }
        if (r < 0.5) {
            Object[] scalars = {null, true, false, BigInteger.ZERO, BigInteger.valueOf(-7),
                                new BigInteger("4111111111111111")};
            return scalars[rng.nextInt(scalars.length)];
        }
        if (r < 0.75) {
            List<Object> l = new ArrayList<>();
            int n = rng.nextInt(4);
            for (int i = 0; i < n; i++) {
                l.add(randomValue(rng, depth + 1));
            }
            return l;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        int n = rng.nextInt(4);
        for (int i = 0; i < n; i++) {
            m.put(randomText(rng, rng.nextInt(6)), randomValue(rng, depth + 1));
        }
        return m;
    }

    private static boolean hasLoneSurrogate(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                    i++;
                    continue;
                }
                return true;
            }
            if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean sameShape(Object value, Object parsed) {
        if (value instanceof Map) {
            return parsed instanceof Map && ((Map<?, ?>) parsed).size() <= ((Map<?, ?>) value).size();
        }
        if (value instanceof List) {
            if (!(parsed instanceof List) || ((List<?>) parsed).size() != ((List<?>) value).size()) {
                return false;
            }
            for (int i = 0; i < ((List<?>) value).size(); i++) {
                if (!sameShape(((List<?>) value).get(i), ((List<?>) parsed).get(i))) {
                    return false;
                }
            }
            return true;
        }
        if (value == null) {
            return parsed == null;
        }
        if (value instanceof Boolean) {
            return value.equals(parsed);
        }
        return value.getClass() == parsed.getClass();
    }

    @Test
    void ourJsonIsJsonWithTheShapeOfTheValueAndNoLoneSurrogate() {
        Random rng = new Random(8);
        for (int i = 0; i < 400; i++) {
            Object value = randomValue(rng, 0);
            String text = AirsText.jsonTextForAirs(value);
            assertFalse(hasLoneSurrogate(text), text);
            assertTrue(sameShape(value, TestJson.parse(text)), text);
            AirsText.Reading r = AirsText.readForAirs(value, true);
            assertEquals(text, r.text());
            assertEquals(r.text().contains("[binary]"), r.unreadable());
            assertEquals(AirsText.textForAirs(value), AirsText.readForAirs(value, false).text());
        }
    }

    @Test
    void decodingKeepsJsonInPlaceAndNeverReturnsALoneSurrogate() {
        Random rng = new Random(9);
        for (int i = 0; i < 600; i++) {
            String text = randomText(rng, rng.nextInt(60));
            assertFalse(hasLoneSurrogate(AirsText.decodeJsonText(text)), text);
        }
        for (int i = 0; i < 300; i++) {
            String doc = TestJson.write(randomValue(rng, 0));
            String out = AirsText.decodeJsonText(doc);
            String head = doc.contains("\\") ? out.split("\n", -1)[0] : out;
            TestJson.parse(head);
            assertFalse(hasLoneSurrogate(out));
        }
    }

    @Test
    void chunksCoverTheTextWithinTheirLimits() {
        Random rng = new Random(10);
        Pattern url = Pattern.compile("[Hh][Tt][Tt][Pp][Ss]?://");
        for (int i = 0; i < 300; i++) {
            String text = randomText(rng, 1 + rng.nextInt(400)) + " http://x".repeat(rng.nextInt(6));
            int limit = 1 + rng.nextInt(59);
            int maxUrls = 1 + rng.nextInt(3);
            for (String part : AirsText.chunks(text, limit, maxUrls)) {
                assertTrue(part.codePointCount(0, part.length()) <= limit);
                java.util.regex.Matcher m = url.matcher(part);
                int n = 0;
                while (m.find()) {
                    n++;
                }
                assertTrue(n <= maxUrls);
            }
        }
    }

    // ------------------------------------------------------------------ metadata values

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /** "~" and the first 16 lowercase hex digits of the SHA-256 of the bytes. */
    private static String hashSuffix(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder b = new StringBuilder("~");
        for (int i = 0; i < 8; i++) {
            b.append(String.format("%02x", digest[i] & 0xff));
        }
        return b.toString();
    }

    @Test
    void theFieldLimitsAreTheLongestValuesAirsAccepts() {
        Map<String, Integer> want = new LinkedHashMap<>();
        want.put("app_user", 100);
        want.put("app_name", 100);
        want.put("ai_model", 100);
        want.put("session_id", 100);
        want.put("transaction_id", 100);
        want.put("agent_id", 256);
        want.put("agent_version", 50);
        want.put("agent_arn", 2048);
        assertEquals(want, AirsText.FIELD_LIMITS);
        assertEquals(List.copyOf(want.keySet()), List.copyOf(AirsText.FIELD_LIMITS.keySet()));
        assertThrows(UnsupportedOperationException.class, () -> AirsText.FIELD_LIMITS.put("app_user", 4096));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a", "\u00e9", "\u4e2d", "\ud83d\ude00"})
    void aFittedValueNeverExceedsItsLimitAndStaysDistinct(String unit) throws Exception {
        int unitBytes = utf8(unit).length;
        for (int limit : new int[] {18, 50, 100, 256, 2048}) {
            for (int n = 0; n < limit + 40; n += 7) {
                String value = unit.repeat(n);
                String out = AirsText.fitField(value, limit);
                assertTrue(utf8(out).length <= limit, limit + ": " + out);
                if (utf8(value).length <= limit) {
                    assertEquals(value, out);
                    continue;
                }
                String suffix = hashSuffix(utf8(value));
                assertTrue(out.endsWith(suffix), out);
                String head = out.substring(0, out.length() - suffix.length());
                assertFalse(hasLoneSurrogate(out) || out.indexOf('\ufffd') >= 0, out);    // never part of a character
                assertTrue(value.startsWith(head), out);
                assertTrue(utf8(head).length + unitBytes > limit - suffix.length(), out);  // as many as fit
                assertNotEquals(out, AirsText.fitField(value + "x", limit));
            }
        }
    }

    @Test
    void aFittedValueIsWellFormedWithItsSurrogatesJoined() throws Exception {
        Random rng = new Random(11);
        for (int i = 0; i < 500; i++) {
            String value = randomText(rng, rng.nextInt(80));
            int limit = 18 + rng.nextInt(60);
            String out = AirsText.fitField(value, limit);
            String joined = AirsText.whole(value);
            assertFalse(hasLoneSurrogate(out), out);
            assertTrue(utf8(out).length <= limit, out);
            if (utf8(joined).length <= limit) {
                assertEquals(joined, out);
            } else {
                String suffix = hashSuffix(utf8(joined));
                assertTrue(out.endsWith(suffix), out);
                assertTrue(joined.startsWith(out.substring(0, out.length() - suffix.length())), out);
            }
        }
    }

    @Test
    void aLoneSurrogateIsSentAndHashedAsTheReplacementCharacter() {
        assertEquals("s\ufffdx", AirsText.fitField("s\ud800x", 100));
        assertEquals("\ud83d\ude00", AirsText.fitField("\ud83d\ude00", 18));
        assertEquals("\ufffd" + "a".repeat(80) + "~8850890052a78a50", AirsText.fitField("\ud800" + "a".repeat(120)));
    }

    @Test
    void aCharacterThatDoesNotFitWholeIsLeftOut() {
        // one byte of room before the suffix, and four-byte characters: only the suffix is left
        assertEquals("~974ec5baa46bfdf8", AirsText.fitField("\ud83d\ude00".repeat(10), 18));
    }

    @Test
    void aLimitWithNoRoomForTheSuffixOrAMissingValueIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> AirsText.fitField("x", 17));
        assertThrows(IllegalArgumentException.class, () -> AirsText.fitField("x", -1));
        assertThrows(IllegalArgumentException.class, () -> AirsText.fitField(null, 100));
        assertThrows(IllegalArgumentException.class, () -> AirsText.fitField(null));
        assertEquals("x", AirsText.fitField("x", 18));
    }

    // ------------------------------------------------------------------ time grows in step with length

    @ParameterizedTest
    @ValueSource(strings = {"\\u0041", "\\n4", "\\/", "\\", "\\u005c", "\\\\n", "\\n\\", "\\\"", "\\ud800", "AAAA",
                            "AAA ", "AAAA\\/", "data:", "http://a ", "\u001b[1m4", "\\u001b[", "\ud83d\ude00"})
    void readingTakesTimeInProportionToTheText(String unit) {
        int n = 1_000_000 / unit.length();
        String[][] wraps = {{"", ""}, {"{\"a\":\"", "\"}"}, {"[\"", "\"]"}};
        for (String[] w : wraps) {
            String text = w[0] + unit.repeat(n) + w[1];
            long t0 = System.nanoTime();
            AirsText.decodeJsonText(text);
            AirsText.textForAirs(text);
            AirsText.chunks(text, AirsText.CHUNK_CHARS, AirsText.MAX_URLS);
            assertTrue((System.nanoTime() - t0) / 1e9 < 3, unit);
        }
        String runs = "\\".repeat(300) + "n4";
        long t0 = System.nanoTime();
        AirsText.decodeJsonText(runs.repeat(1_000_000 / runs.length()));
        assertTrue((System.nanoTime() - t0) / 1e9 < 3);
    }

    @Test
    void aLongIntegerIsWrittenAsItsDigitsInTimeInProportionToItsLength() {
        String digits = "7".repeat(2_000_000);
        byte[] body = ("{\"message\":\"hi\",\"documents\":[{\"n\":" + digits + "}]}").getBytes(StandardCharsets.UTF_8);
        PrismaAirsInterceptor.Walkers.PromptWalk walk = assertTimeoutPreemptively(Duration.ofSeconds(3),
            () -> PrismaAirsInterceptor.Walkers.invokeRequestBytes(body));
        assertEquals(List.of("{\"n\":" + digits + "}", "hi"), walk.segments);
        assertFalse(walk.unreadable);
        PrismaAirsInterceptor.Json.JsonNumber big = new PrismaAirsInterceptor.Json.JsonNumber("-" + digits);
        String text = assertTimeoutPreemptively(Duration.ofSeconds(3), () -> AirsText.jsonTextForAirs(List.of(big)));
        assertEquals("[-" + digits + "]", text);
        assertEquals("[0,0,-1,10]", AirsText.jsonTextForAirs(PrismaAirsInterceptor.Json.parse("[-0, 0, -1, 10]")));
        assertEquals("[0,-12,7]", AirsText.jsonTextForAirs(List.of(
            new PrismaAirsInterceptor.Json.JsonNumber("-0"), new PrismaAirsInterceptor.Json.JsonNumber("-0012"),
            new PrismaAirsInterceptor.Json.JsonNumber("+7"))));
    }

    @Test
    void zeroIsToldFromTheDigitsOfANumber() {
        for (String zero : new String[] {"0", "-0", "0.0", "-0.000", "0e5", "0E-7", "+0"}) {
            assertTrue(PrismaAirsInterceptor.Json.isZero(new PrismaAirsInterceptor.Json.JsonNumber(zero)), zero);
        }
        for (String other : new String[] {"1", "-0.001", "1e-400", "10", "0.5E3"}) {
            assertFalse(PrismaAirsInterceptor.Json.isZero(new PrismaAirsInterceptor.Json.JsonNumber(other)), other);
        }
        assertTrue(PrismaAirsInterceptor.Json.isZero(0));
        assertTrue(PrismaAirsInterceptor.Json.isZero(-0.0));
        assertTrue(PrismaAirsInterceptor.Json.isZero(java.math.BigDecimal.ZERO));
        assertTrue(PrismaAirsInterceptor.Json.isZero(BigInteger.ZERO));
        assertFalse(PrismaAirsInterceptor.Json.isZero(7L));
        assertFalse(PrismaAirsInterceptor.Json.isZero(Double.NaN));
    }

    @Test
    void aLongNumberIsTestedForZeroInTimeInProportionToItsLength() {
        String digits = "7".repeat(2_000_000);
        // a list member that holds a long number: not a list, and not nothing either
        byte[] reply = ("{\"text\":\"hi\",\"tool_calls\":" + digits + "}").getBytes(StandardCharsets.UTF_8);
        PrismaAirsInterceptor.Walkers.ReplyWalk walk = assertTimeoutPreemptively(Duration.ofSeconds(3),
            () -> PrismaAirsInterceptor.Walkers.invokeReplyBytes(reply));
        assertTrue(walk.unreadable);
        // a long zero is nothing, as in the reply without it
        byte[] zero = ("{\"text\":\"hi\",\"tool_calls\":0." + "0".repeat(2_000_000) + "}")
            .getBytes(StandardCharsets.UTF_8);
        walk = assertTimeoutPreemptively(Duration.ofSeconds(3),
            () -> PrismaAirsInterceptor.Walkers.invokeReplyBytes(zero));
        assertFalse(walk.unreadable);
        assertEquals("hi", walk.pieces.get(0).text);
        // an answer whose error list is a long number is not a clean allow
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("action", "allow");
        answer.put("errors", new PrismaAirsInterceptor.Json.JsonNumber(digits));
        assertFalse(assertTimeoutPreemptively(Duration.ofSeconds(3),
            () -> PrismaAirsInterceptor.Verdicts.cleanAllow(answer)));
        // a stream event whose index is a long number has no index
        PrismaAirsInterceptor.ChunkAssembler chunks = new PrismaAirsInterceptor.ChunkAssembler();
        String event = "{\"type\":\"content_block_delta\",\"index\":" + digits
                       + ",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}";
        Map<String, Object> frame = new LinkedHashMap<>();
        frame.put("bytes", java.util.Base64.getEncoder().encodeToString(event.getBytes(StandardCharsets.UTF_8)));
        assertTimeoutPreemptively(Duration.ofSeconds(3), () -> chunks.chunk(frame));
        assertTrue(chunks.walk().unreadable);
    }
}

package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import com.paloaltonetworks.prismaairs.PrismaAirsInterceptor.AirsText;

/**
 * Every vector of the shared vectors file ({@code src/test/resources/vectors.json}, copied unchanged): the
 * reading helper's five functions and its metadata field fit, and the seat rules this interceptor follows
 * (walkers, history plan, scan outcomes, verdict cache, masking). The gateway's own rules are not part of this
 * seat and are listed as such.
 */
class VectorsTest {

    /** Functions of the gateway interceptor, which this seat does not have. */
    private static final Set<String> GATEWAY_ONLY = Set.of("airs_contents", "mask_json", "tool_decision");

    /**
     * Vectors whose expectation a later binding decision replaced, with the reason. Streamed replies are now
     * assembled and scanned when the stream ends (see StreamTest) instead of being skipped.
     */
    private static final Map<String, String> SUPERSEDED = Map.of(
        "w11-stream-reply", "streamed replies are scanned when the stream ends");

    /**
     * Dialect labels the vectors use that this code names by the shape it reads instead (the vectors file is
     * opaque test data; the names here never appear in the code). Each such label must map to exactly one name
     * of ours, and no two labels to the same one.
     */
    private static final Set<String> SHARED_LABELS = Set.of("converse", "task", "messages", "prompt", "raw", "image",
        "choices", "content", "results", "generation", "outputs", "generations", "completions", "completion");

    private final Map<String, String> promptLabels = new HashMap<>();
    private final Map<String, String> replyLabels = new HashMap<>();

    static Object valueOf(Object input) {
        if (input instanceof Map) {
            Map<String, Object> m = TestJson.object(input);
            if (m.size() == 1 && m.containsKey("$bytes")) {
                return Base64.getDecoder().decode((String) m.get("$bytes"));
            }
        }
        return input;
    }

    private void assertDialect(Map<String, String> labels, String expected, String actual, String id) {
        String[] want = expected.split("\\+");
        String[] got = actual.split("\\+");
        assertEquals(want.length, got.length, id + ": dialects " + expected + " / " + actual);
        for (int i = 0; i < want.length; i++) {
            if (SHARED_LABELS.contains(want[i])) {
                assertEquals(want[i], got[i], id);
                continue;
            }
            assertFalse(SHARED_LABELS.contains(got[i]), id + ": " + got[i] + " is a shared label");
            String before = labels.putIfAbsent(want[i], got[i]);
            assertTrue(before == null || before.equals(got[i]), id + ": label maps to two names");
            for (Map.Entry<String, String> e : labels.entrySet()) {
                assertTrue(e.getKey().equals(want[i]) || !e.getValue().equals(got[i]), id + ": two labels, one name");
            }
        }
    }

    // ------------------------------------------------------------------ running one vector

    @SuppressWarnings("unchecked")
    private Object run(Map<String, Object> v) {
        String fn = (String) v.get("function");
        Object input = v.get("input");
        switch (fn) {
            case "decode_json_text":
                return AirsText.decodeJsonText((String) input);
            case "json_text_for_airs":
                try {
                    return AirsText.jsonTextForAirs(valueOf(input));
                } catch (IllegalArgumentException e) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("error", "unreadable");
                    return err;
                }
            case "text_for_airs":
                return AirsText.textForAirs(valueOf(input));
            case "read_for_airs": {
                Map<String, Object> in = TestJson.object(input);
                AirsText.Reading r = AirsText.readForAirs(valueOf(in.get("value")),
                                                          Boolean.TRUE.equals(in.get("as_json")));
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("text", r.text());
                out.put("unreadable", r.unreadable());
                return out;
            }
            case "fit_field": {
                Map<String, Object> in = TestJson.object(input);
                String value = (String) in.get("value");
                return in.containsKey("limit") ? AirsText.fitField(value, ((Number) in.get("limit")).intValue())
                                               : AirsText.fitField(value);
            }
            case "chunks": {
                Map<String, Object> in = TestJson.object(input);
                int limit = in.containsKey("limit") ? ((Number) in.get("limit")).intValue() : AirsText.CHUNK_CHARS;
                int maxUrls = in.containsKey("max_urls") ? ((Number) in.get("max_urls")).intValue() : AirsText.MAX_URLS;
                try {
                    return new ArrayList<Object>(AirsText.chunks((String) in.get("text"), limit, maxUrls));
                } catch (IllegalArgumentException e) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("error", "invalid");
                    return err;
                }
            }
            case "prompt_segments":
                return promptSegments(TestJson.object(input), (String) v.get("id"),
                                      TestJson.object(v.get("expected")));
            case "response_pieces":
                return responsePieces(TestJson.object(input), (String) v.get("id"),
                                      TestJson.object(v.get("expected")));
            case "scan_plan": {
                Map<String, Object> in = TestJson.object(input);
                List<String> segments = new ArrayList<>();
                for (Object o : TestJson.list(in.get("segments"))) {
                    segments.add((String) o);
                }
                List<Object> cachedList = TestJson.list(in.get("cached"));
                boolean[] cached = new boolean[cachedList.size()];
                for (int i = 0; i < cached.length; i++) {
                    cached[i] = Boolean.TRUE.equals(cachedList.get(i));
                }
                int[] sent = null;
                if (in.get("sent") != null) {
                    List<Object> s = TestJson.list(in.get("sent"));
                    sent = new int[s.size()];
                    for (int i = 0; i < sent.length; i++) {
                        sent[i] = ((Number) s.get(i)).intValue();
                    }
                }
                int limit = in.containsKey("limit") ? ((Number) in.get("limit")).intValue() : AirsText.CHUNK_CHARS;
                PrismaAirsInterceptor.Plans.ScanPlan plan =
                    PrismaAirsInterceptor.Plans.plan(segments, cached, sent, limit, AirsText.MAX_URLS);
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("chunks", new ArrayList<Object>(plan.chunks));
                out.put("too_large", plan.tooLarge);
                out.put("context", plan.context);
                out.put("unscannable", plan.unscannable);
                return out;
            }
            case "combine": {
                Map<String, Object> in = TestJson.object(input);
                List<String> answers = new ArrayList<>();
                for (Object o : TestJson.list(in.get("answers"))) {
                    Map<String, Object> a = TestJson.object(o);
                    answers.add(a.containsKey("action") ? (String) a.get("action") : (String) a.get("error"));
                }
                PrismaAirsInterceptor.Posture onError = "allow".equals(in.get("on_error"))
                    ? PrismaAirsInterceptor.Posture.ALLOW : PrismaAirsInterceptor.Posture.BLOCK;
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("decision", PrismaAirsInterceptor.Outcomes.combine(answers, onError));
                return out;
            }
            case "cache_key": {
                Map<String, Object> in = TestJson.object(input);
                return PrismaAirsInterceptor.VerdictCache.key((String) in.get("api_key"), (String) in.get("endpoint"),
                                                              (String) in.get("profile_name"),
                                                              (String) in.get("profile_id"), (String) in.get("kind"),
                                                              (String) in.get("text"));
            }
            case "cacheable":
                return PrismaAirsInterceptor.Verdicts.cleanAllow(TestJson.object(input));
            case "dlp_only": {
                Map<String, Object> in = TestJson.object(input);
                return PrismaAirsInterceptor.Verdicts.dlpOnly(TestJson.object(in.get("verdict")),
                                                              "output".equals(in.get("scope")));
            }
            case "mask_text": {
                Map<String, Object> in = TestJson.object(input);
                List<String> texts = new ArrayList<>();
                List<String> sources = new ArrayList<>();
                for (Object o : TestJson.list(in.get("pieces"))) {
                    Map<String, Object> p = TestJson.object(o);
                    texts.add((String) p.get("text"));
                    sources.add((String) p.get("source"));
                }
                List<String> out = PrismaAirsInterceptor.Masking.maskText(texts, sources, (String) in.get("masked"));
                Map<String, Object> result = new LinkedHashMap<>();
                if (out == null) {
                    result.put("outcome", "withhold");
                } else {
                    result.put("outcome", "masked");
                    result.put("sources", new ArrayList<Object>(out));
                }
                return result;
            }
            default:
                throw new AssertionError("no runner for " + fn);
        }
    }

    private Object promptSegments(Map<String, Object> in, String id, Map<String, Object> expected) {
        String op = (String) in.get("operation");
        PrismaAirsInterceptor.Walkers.PromptWalk w =
            PrismaAirsInterceptor.Walkers.prompt(op, in.get("body"), (String) in.get("raw"));
        Map<String, Object> out = new LinkedHashMap<>();
        if (w.skip != null) {
            out.put("skip", w.skip);
            return out;
        }
        if (expected.containsKey("dialect")) {
            assertDialect(promptLabels, (String) expected.get("dialect"), w.dialect, id);
            out.put("dialect", expected.get("dialect"));
        } else {
            out.put("dialect", w.dialect);
        }
        out.put("segments", new ArrayList<Object>(w.segments));
        out.put("unreadable", w.unreadable);
        return out;
    }

    private Object responsePieces(Map<String, Object> in, String id, Map<String, Object> expected) {
        String op = (String) in.get("operation");
        PrismaAirsInterceptor.Walkers.ReplyWalk w =
            PrismaAirsInterceptor.Walkers.reply(op, in.get("body"), (String) in.get("raw"));
        Map<String, Object> out = new LinkedHashMap<>();
        if (w.skip != null) {
            out.put("skip", w.skip);
            return out;
        }
        if (expected.containsKey("dialect")) {
            assertDialect(replyLabels, (String) expected.get("dialect"), w.dialect, id);
            out.put("dialect", expected.get("dialect"));
        } else {
            out.put("dialect", w.dialect);
        }
        List<Object> pieces = new ArrayList<>();
        for (PrismaAirsInterceptor.Walkers.Piece p : w.pieces) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("text", p.text);
            m.put("maskable", p.maskable);
            pieces.add(m);
        }
        out.put("pieces", pieces);
        out.put("unreadable", w.unreadable);
        return out;
    }

    /** Numbers compare by value; everything else by equals. */
    static boolean same(Object a, Object b) {
        if (a instanceof Number && b instanceof Number) {
            return new BigDecimal(a.toString()).compareTo(new BigDecimal(b.toString())) == 0;
        }
        if (a instanceof Map && b instanceof Map) {
            Map<?, ?> x = (Map<?, ?>) a;
            Map<?, ?> y = (Map<?, ?>) b;
            if (!x.keySet().equals(y.keySet())) {
                return false;
            }
            for (Object k : x.keySet()) {
                if (!same(x.get(k), y.get(k))) {
                    return false;
                }
            }
            return true;
        }
        if (a instanceof List && b instanceof List) {
            List<?> x = (List<?>) a;
            List<?> y = (List<?>) b;
            if (x.size() != y.size()) {
                return false;
            }
            for (int i = 0; i < x.size(); i++) {
                if (!same(x.get(i), y.get(i))) {
                    return false;
                }
            }
            return true;
        }
        return a == null ? b == null : a.equals(b);
    }

    @TestFactory
    Stream<DynamicTest> everyVector() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Object o : Fixtures.vectors()) {
            Map<String, Object> v = TestJson.object(o);
            String id = (String) v.get("id");
            String fn = (String) v.get("function");
            if (GATEWAY_ONLY.contains(fn) || SUPERSEDED.containsKey(id)) {
                continue;
            }
            tests.add(DynamicTest.dynamicTest(id, () -> {
                Object got = run(v);
                Object want = v.get("expected");
                if (!same(want, got)) {
                    fail(id + "\nexpected: " + TestJson.write(want) + "\nactual:   " + TestJson.write(got));
                }
            }));
        }
        return tests.stream();
    }

    @Test
    void everyVectorIsRunOrNamedAsNotApplying() {
        int run = 0;
        int gateway = 0;
        int superseded = 0;
        Set<String> ids = new java.util.HashSet<>();
        for (Object o : Fixtures.vectors()) {
            Map<String, Object> v = TestJson.object(o);
            assertTrue(ids.add((String) v.get("id")), "unique ids");
            assertEquals(Set.of("id", "rule", "function", "input", "expected"), v.keySet());
            if (GATEWAY_ONLY.contains(v.get("function"))) {
                gateway++;
            } else if (SUPERSEDED.containsKey(v.get("id"))) {
                superseded++;
            } else {
                run++;
            }
        }
        assertEquals(358, run + gateway + superseded);
        assertEquals(1, superseded);
        assertEquals(53, gateway);
        assertNotNull(SUPERSEDED.get("w11-stream-reply"));
    }

    @Test
    void theNumberTypesOfTheValuesAreHandled() {
        assertEquals("[1,-2,4111111111111111,9007199254740993]",
                     AirsText.jsonTextForAirs(List.of(1, (long) -2, new BigInteger("4111111111111111"),
                                                      new BigInteger("9007199254740993"))));
        assertEquals("[1.5,null,null,true]",
                     AirsText.jsonTextForAirs(List.of(1.5, Double.NaN, Double.POSITIVE_INFINITY, true)));
    }
}

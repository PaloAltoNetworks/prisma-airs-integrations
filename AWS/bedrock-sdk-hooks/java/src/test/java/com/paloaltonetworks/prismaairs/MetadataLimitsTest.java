package com.paloaltonetworks.prismaairs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.bedrockruntime.model.ConverseRequest;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseResponse;

/**
 * Metadata values longer than AIRS accepts. AIRS refuses a scan request (HTTP 400) when a value is longer than its
 * limit in UTF-8 bytes, and a refusal blocks, so a long user, session, model or application name would block every
 * call. Such a value is shortened before it is sent, with a hash suffix that keeps it distinct, and the scans go
 * through.
 */
class MetadataLimitsTest extends ChainTestBase {

    /** The longest value AIRS accepts for each metadata field this interceptor sends, in UTF-8 bytes. */
    private static final Map<String, Integer> LIMITS = Map.of("app_user", 100, "app_name", 100, "ai_model", 100,
                                                              "session_id", 100, "transaction_id", 100);
    private static final Pattern SHORTENED = Pattern.compile(".*~[0-9a-f]{16}", Pattern.DOTALL);
    private static final Pattern A_UUID =
        Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    /** 150 characters: an assumed-role caller identity. */
    private static final String USER = "arn:aws:sts::111122223333:assumed-role/"
                                       + "AWSReservedSSO_ExampleAdministratorAccess_0123456789abcdef/"
                                       + "janet.doe.external.contractor@subsidiary.example.com";
    /** 150 characters: a conversation key built from several ids. */
    private static final String SESSION = "tenant-0042/user-7f3c2a9e-5b1d-4c8e-9a6f-2d4b8e1c7a35/conversation-"
                                          + "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed/channel-web-chat/region-eu-central-1/"
                                          + "attempt-1";

    /** Answers as AIRS does: HTTP 400 when a metadata value is over its limit, otherwise an allow. */
    private void answerLikeAirs() {
        airs.answer(r -> {
            for (Map.Entry<String, Integer> e : LIMITS.entrySet()) {
                Object value = sent(r, e.getKey());
                if (value instanceof String && bytes((String) value) > e.getValue()) {
                    return AirsStub.Reply.json(400, "{\"error\":{\"message\":\"" + e.getKey() + " too long\"}}");
                }
            }
            return AirsStub.Reply.fixture("prompt_response_allow");
        });
    }

    private static Object sent(AirsStub.Request r, String field) {
        return "session_id".equals(field) || "transaction_id".equals(field) ? r.payload().get(field)
                                                                            : r.metadata().get(field);
    }

    private static int bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8).length;
    }

    /** A shortened value: the expected text, within its limit, ending in "~" and 16 hex digits. */
    private static void assertShortened(String expected, Object sent, int limit) {
        assertEquals(expected, sent);
        assertTrue(bytes((String) sent) <= limit, (String) sent);
        assertTrue(SHORTENED.matcher((String) sent).matches(), (String) sent);
    }

    @Test
    void aLongUserAndSessionAreShortenedAndTheScansAreSent() {
        assertEquals(150, USER.length());
        assertEquals(150, SESSION.length());
        answerLikeAirs();
        ConverseResponse reply = converse(client(b -> b.appUser(USER).sessionId(SESSION)),
                                          userText("Capital of France?"));
        assertEquals("Paris.", reply.output().message().content().get(0).text());
        assertEquals(1, airs.promptScans().size());
        assertEquals(1, airs.responseScans().size());
        for (AirsStub.Request r : airs.requests()) {
            assertShortened("arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ExampleAdministratorAccess_01"
                            + "~2d719c1de3b85c3d", r.metadata().get("app_user"), 100);
            assertShortened("tenant-0042/user-7f3c2a9e-5b1d-4c8e-9a6f-2d4b8e1c7a35/conversation-1b9d6bcd-bbfd-4b"
                            + "~966b05e4017f0f4a", r.payload().get("session_id"), 100);
        }
    }

    @Test
    void perCallValuesAreMeasuredInBytesAndCutBetweenCharacters() {
        String user = "\u00e9".repeat(150);
        String session = "\u4e2d".repeat(150);
        answerLikeAirs();
        bedrock.replyAlways(converseReply("[{\"text\":\"Saving.\"},{\"toolUse\":{\"toolUseId\":\"t1\","
                                          + "\"name\":\"save_note\",\"input\":{\"note\":\"x\"}}}]"));
        ConverseRequest request = converseRequest(userText("save x")).toBuilder()
            .overrideConfiguration(o -> o.putExecutionAttribute(PrismaAirsInterceptor.SESSION_ID, session)
                                         .putExecutionAttribute(PrismaAirsInterceptor.APP_USER, user))
            .build();
        ConverseResponse reply = client(b -> b).converse(request);
        assertEquals("Saving.", reply.output().message().content().get(0).text());
        assertEquals(1, airs.promptScans().size());
        assertEquals(1, airs.responseScans().size());
        assertEquals(1, airs.toolEvents().size());
        for (AirsStub.Request r : airs.requests()) {
            assertShortened("\u00e9".repeat(41) + "~cb1fa3158102cb16", r.metadata().get("app_user"), 100);
            assertShortened("\u4e2d".repeat(27) + "~3aa4e2962d6be1a9", r.payload().get("session_id"), 100);
        }
    }

    @Test
    void aLongModelIdAndApplicationNameAreShortened() {
        String model = "arn:aws:sagemaker:eu-central-1:111122223333:endpoint/"
                       + "example-marketplace-model-endpoint-with-a-long-name-01";
        answerLikeAirs();
        ConverseResponse reply = client(b -> b.appName("customer-support-assistant-for-the-retail-banking-division-"
                                                       + "in-north-america-production-blue"))
            .converse(converseRequest(userText("Capital of France?")).toBuilder().modelId(model).build());
        assertEquals("Paris.", reply.output().message().content().get(0).text());
        assertEquals(2, airs.requests().size());
        for (AirsStub.Request r : airs.requests()) {
            assertShortened("arn:aws:sagemaker:eu-central-1:111122223333:endpoint/example-marketplace-model-endp"
                            + "~e28ef131905f729d", r.metadata().get("ai_model"), 100);
            assertShortened("AWS-Bedrock-customer-support-assistant-for-the-retail-banking-division-in-north-ame"
                            + "~300386df78ae9209", r.metadata().get("app_name"), 100);
        }
    }

    @Test
    void valuesWithinTheLimitAreSentAsTheyAre() {
        String user = "u".repeat(100);
        String session = "\u00e9".repeat(50);
        answerLikeAirs();
        converse(client(b -> b.appUser(user).sessionId(session)), userText("Capital of France?"));
        List<AirsStub.Request> scans = airs.requests();
        assertEquals(2, scans.size());
        Set<Object> transactions = new HashSet<>();
        for (AirsStub.Request r : scans) {
            assertEquals(user, r.metadata().get("app_user"));
            assertEquals(session, r.payload().get("session_id"));
            assertEquals("AWS-Bedrock-offline-tests", r.metadata().get("app_name"));
            assertEquals("example-model-id", r.metadata().get("ai_model"));
            assertTrue(A_UUID.matcher((String) r.payload().get("transaction_id")).matches());
            transactions.add(r.payload().get("transaction_id"));
        }
        assertEquals(1, transactions.size());
    }
}

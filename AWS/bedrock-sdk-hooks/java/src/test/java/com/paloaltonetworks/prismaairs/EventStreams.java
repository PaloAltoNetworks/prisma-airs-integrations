package com.paloaltonetworks.prismaairs;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * Builds AWS event-stream frames (prelude, string headers, payload, CRC-32 checksums) for the stubbed
 * streaming replies. The SDK's own decoder checks both checksums.
 */
final class EventStreams {

    private EventStreams() {
    }

    static byte[] frame(Map<String, String> headers, byte[] payload) {
        ByteArrayOutputStream h = new ByteArrayOutputStream();
        for (Map.Entry<String, String> e : headers.entrySet()) {
            byte[] name = e.getKey().getBytes(StandardCharsets.UTF_8);
            byte[] value = e.getValue().getBytes(StandardCharsets.UTF_8);
            h.write(name.length);
            h.write(name, 0, name.length);
            h.write(7);
            h.write((value.length >> 8) & 0xff);
            h.write(value.length & 0xff);
            h.write(value, 0, value.length);
        }
        byte[] hb = h.toByteArray();
        int total = 12 + hb.length + payload.length + 4;
        ByteBuffer b = ByteBuffer.allocate(total);
        b.putInt(total);
        b.putInt(hb.length);
        CRC32 prelude = new CRC32();
        prelude.update(b.array(), 0, 8);
        b.putInt((int) prelude.getValue());
        b.put(hb);
        b.put(payload);
        CRC32 message = new CRC32();
        message.update(b.array(), 0, total - 4);
        b.putInt((int) message.getValue());
        return b.array();
    }

    /** An event frame of the Converse stream: {@code :event-type} and a JSON payload. */
    static byte[] event(String type, String json) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(":message-type", "event");
        headers.put(":event-type", type);
        headers.put(":content-type", "application/json");
        return frame(headers, json.getBytes(StandardCharsets.UTF_8));
    }

    /** A chunk event of InvokeModelWithResponseStream: the model's own JSON chunk, base64 in {@code bytes}. */
    static byte[] chunk(String modelJson) {
        String b64 = Base64.getEncoder().encodeToString(modelJson.getBytes(StandardCharsets.UTF_8));
        return event("chunk", "{\"bytes\":\"" + b64 + "\",\"p\":\"abcdefgh\"}");
    }

    /** A Converse stream whose reply is the given text, split into word-sized deltas. */
    static List<byte[]> converseText(String text) {
        List<byte[]> frames = new ArrayList<>();
        frames.add(event("messageStart", "{\"role\":\"assistant\",\"p\":\"abc\"}"));
        for (String part : splitKeep(text)) {
            frames.add(event("contentBlockDelta",
                             "{\"contentBlockIndex\":0,\"delta\":{\"text\":" + quote(part) + "},\"p\":\"abcd\"}"));
        }
        frames.add(event("contentBlockStop", "{\"contentBlockIndex\":0,\"p\":\"ab\"}"));
        frames.add(event("messageStop", "{\"stopReason\":\"end_turn\",\"p\":\"abcdef\"}"));
        frames.add(event("metadata", "{\"usage\":{\"inputTokens\":3,\"outputTokens\":5,\"totalTokens\":8},"
                                     + "\"metrics\":{\"latencyMs\":12},\"p\":\"abc\"}"));
        return frames;
    }

    static List<String> splitKeep(String text) {
        List<String> parts = new ArrayList<>();
        int start = 0;
        for (int i = 1; i <= text.length(); i++) {
            if (i == text.length() || text.charAt(i) == ' ') {
                parts.add(text.substring(start, i));
                start = i;
            }
        }
        return parts;
    }

    static String quote(String s) {
        StringBuilder b = new StringBuilder();
        TestJson.quote(s, b);
        return b.toString();
    }

    static Map<String, String> headers(String... kv) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put(kv[i], kv[i + 1]);
        }
        return m;
    }
}

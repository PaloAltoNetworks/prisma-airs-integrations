package com.paloaltonetworks.prismaairs;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.SdkField;
import software.amazon.awssdk.core.SdkNumber;
import software.amazon.awssdk.core.SdkPojo;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.core.protocol.MarshallingType;
import software.amazon.awssdk.core.traits.ListTrait;
import software.amazon.awssdk.core.traits.MapTrait;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseRequest;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseResponse;
import software.amazon.awssdk.services.bedrockruntime.model.ConverseStreamRequest;
import software.amazon.awssdk.services.bedrockruntime.model.StartAsyncInvokeRequest;
import software.amazon.awssdk.utils.builder.Buildable;

/**
 * Builds the SDK request objects a vector describes in the JSON wire shape, member by member through the
 * model's own field metadata (the same metadata the SDK's marshallers use). A vector the typed model cannot
 * express (a member of the wrong type, a member the model does not have) is reported as not representable:
 * such a request cannot be built by an application either, and the vector is then checked on the walker.
 */
final class SdkModels {

    /** The wire shape holds something the typed SDK model cannot express. */
    static final class NotRepresentable extends RuntimeException {
        NotRepresentable(String why) {
            super(why, null, false, false);
        }
    }

    private SdkModels() {
    }

    static ConverseRequest converse(Map<String, Object> body) {
        Map<String, Object> b = withModel(body);
        return (ConverseRequest) build(ConverseRequest.builder(), b);
    }

    static ConverseStreamRequest converseStream(Map<String, Object> body) {
        Map<String, Object> b = withModel(body);
        return (ConverseStreamRequest) build(ConverseStreamRequest.builder(), b);
    }

    /** A Converse reply from its wire shape (to tell whether the typed model can express it). */
    static ConverseResponse converseResponse(Map<String, Object> body) {
        return (ConverseResponse) build(ConverseResponse.builder(), body);
    }

    static StartAsyncInvokeRequest startAsyncInvoke(Map<String, Object> body) {
        Map<String, Object> b = withModel(body);
        if (!b.containsKey("outputDataConfig")) {
            Map<String, Object> s3 = new LinkedHashMap<>();
            s3.put("s3Uri", "s3://example-bucket/out/");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("s3OutputDataConfig", s3);
            b.put("outputDataConfig", out);
        }
        return (StartAsyncInvokeRequest) build(StartAsyncInvokeRequest.builder(), b);
    }

    private static Map<String, Object> withModel(Map<String, Object> body) {
        Map<String, Object> b = new LinkedHashMap<>(body);
        b.putIfAbsent("modelId", "example-model-id");
        return b;
    }

    private static Object build(Object builder, Map<String, Object> json) {
        SdkPojo pojo = (SdkPojo) builder;
        Map<String, SdkField<?>> byName = new LinkedHashMap<>();
        for (SdkField<?> f : pojo.sdkFields()) {
            byName.put(f.locationName(), f);
        }
        for (Map.Entry<String, Object> e : json.entrySet()) {
            SdkField<?> f = byName.get(e.getKey());
            if (f == null) {
                throw new NotRepresentable("no member " + e.getKey());
            }
            if (e.getValue() == null) {
                continue;
            }
            f.set(pojo, convert(f, e.getValue()));
        }
        return ((Buildable) pojo).build();
    }

    private static Object convert(SdkField<?> f, Object v) {
        MarshallingType<?> t = f.marshallingType();
        if (t == MarshallingType.STRING) {
            if (!(v instanceof String)) {
                throw new NotRepresentable(f.locationName() + " is not a string");
            }
            return v;
        }
        if (t == MarshallingType.SDK_POJO) {
            if (!(v instanceof Map)) {
                throw new NotRepresentable(f.locationName() + " is not an object");
            }
            return build(f.constructor().get(), TestJson.object(v));
        }
        if (t == MarshallingType.LIST) {
            if (!(v instanceof List)) {
                throw new NotRepresentable(f.locationName() + " is not a list");
            }
            SdkField<?> member = f.getTrait(ListTrait.class).memberFieldInfo();
            List<Object> out = new ArrayList<>();
            for (Object item : TestJson.list(v)) {
                if (item == null) {
                    throw new NotRepresentable("null list item");
                }
                out.add(convert(member, item));
            }
            return out;
        }
        if (t == MarshallingType.MAP) {
            if (!(v instanceof Map)) {
                throw new NotRepresentable(f.locationName() + " is not a map");
            }
            SdkField<?> value = f.getTrait(MapTrait.class).valueFieldInfo();
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<String, Object> e : TestJson.object(v).entrySet()) {
                if (e.getValue() == null) {
                    throw new NotRepresentable("null map value");
                }
                out.put(e.getKey(), convert(value, e.getValue()));
            }
            return out;
        }
        if (t == MarshallingType.DOCUMENT) {
            return document(v);
        }
        if (t == MarshallingType.SDK_BYTES) {
            if (!(v instanceof String)) {
                throw new NotRepresentable(f.locationName() + " is not base64 text");
            }
            try {
                return SdkBytes.fromByteArray(Base64.getDecoder().decode((String) v));
            } catch (IllegalArgumentException e) {
                return SdkBytes.fromByteArray(((String) v).getBytes(StandardCharsets.UTF_8));
            }
        }
        if (t == MarshallingType.BOOLEAN) {
            if (!(v instanceof Boolean)) {
                throw new NotRepresentable(f.locationName() + " is not a boolean");
            }
            return v;
        }
        if (!(v instanceof Number)) {
            throw new NotRepresentable(f.locationName() + " is not a number");
        }
        BigDecimal n = new BigDecimal(v.toString());
        if (t == MarshallingType.INTEGER) {
            return n.intValueExact();
        }
        if (t == MarshallingType.LONG) {
            return n.longValueExact();
        }
        if (t == MarshallingType.SHORT) {
            return n.shortValueExact();
        }
        if (t == MarshallingType.FLOAT) {
            return n.floatValue();
        }
        if (t == MarshallingType.DOUBLE) {
            return n.doubleValue();
        }
        if (t == MarshallingType.BIG_DECIMAL) {
            return n;
        }
        throw new NotRepresentable("unsupported member type " + t);
    }

    static Document document(Object v) {
        if (v == null) {
            return Document.fromNull();
        }
        if (v instanceof String) {
            return Document.fromString((String) v);
        }
        if (v instanceof Boolean) {
            return Document.fromBoolean((Boolean) v);
        }
        if (v instanceof BigInteger || v instanceof BigDecimal) {
            return Document.fromNumber(SdkNumber.fromString(v.toString()));
        }
        if (v instanceof Map) {
            Map<String, Document> m = new LinkedHashMap<>();
            for (Map.Entry<String, Object> e : TestJson.object(v).entrySet()) {
                m.put(e.getKey(), document(e.getValue()));
            }
            return Document.fromMap(m);
        }
        List<Document> l = new ArrayList<>();
        for (Object o : TestJson.list(v)) {
            l.add(document(o));
        }
        return Document.fromList(l);
    }
}

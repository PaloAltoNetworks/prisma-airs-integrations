package com.paloaltonetworks.prismaairs;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/** Test resources: the shared vectors and the recorded AIRS answers. */
final class Fixtures {

    private Fixtures() {
    }

    static String read(String resource) {
        try (InputStream in = Fixtures.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("missing test resource " + resource);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The recorded AIRS answer of a fixture, as JSON text. */
    static String answer(String name) {
        Map<String, Object> f = TestJson.object(TestJson.parse(read("airs/" + name + ".json")));
        return TestJson.write(f.get("answer"));
    }

    /** Every vector of the shared vectors file, in file order. */
    static List<Object> vectors() {
        return TestJson.list(TestJson.parse(read("vectors.json")));
    }
}

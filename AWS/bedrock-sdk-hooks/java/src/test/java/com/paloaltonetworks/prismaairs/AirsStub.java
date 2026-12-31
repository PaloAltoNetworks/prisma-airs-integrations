package com.paloaltonetworks.prismaairs;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

/**
 * Prisma AIRS stubbed at the HTTP layer: a local HTTPS server that answers the scan path with recorded real
 * answers ({@code src/test/resources/airs}). The interceptor talks to it over real TLS through its own
 * {@code java.net.http.HttpClient}, so status codes, body limits, timeouts and redirects are all exercised.
 * A throwaway self-signed certificate for 127.0.0.1 is made with the JDK's keytool and trusted through the
 * JVM's default SSL context (test JVM only).
 */
final class AirsStub implements AutoCloseable {

    private static final char[] PASS = "offline-test-only".toCharArray();
    private static final SSLContext CONTEXT = installContext();

    /** One scan request as the stub received it. */
    static final class Request {
        final String path;
        final Map<String, List<String>> headers;
        final byte[] raw;
        final String body;
        final Object json;

        Request(String path, Map<String, List<String>> headers, byte[] raw) {
            this.path = path;
            this.headers = headers;
            this.raw = raw;
            this.body = new String(raw, StandardCharsets.UTF_8);
            Object parsed;
            try {
                parsed = TestJson.parse(body);
            } catch (RuntimeException e) {
                parsed = null;
            }
            this.json = parsed;
        }

        Map<String, Object> payload() {
            return TestJson.object(json);
        }

        /** The single contents item of the request. */
        Map<String, Object> content() {
            List<Object> contents = TestJson.list(payload().get("contents"));
            if (contents.size() != 1) {
                throw new AssertionError("expected one contents item, got " + contents.size());
            }
            return TestJson.object(contents.get(0));
        }

        String prompt() {
            return (String) content().get("prompt");
        }

        String response() {
            return (String) content().get("response");
        }

        Map<String, Object> toolEvent() {
            Object te = content().get("tool_event");
            return te == null ? null : TestJson.object(te);
        }

        boolean isToolEvent() {
            return content().containsKey("tool_event");
        }

        Map<String, Object> metadata() {
            return TestJson.object(payload().get("metadata"));
        }
    }

    /** What the stub answers. */
    static final class Reply {
        final int status;
        final byte[] body;
        final long delayMillis;

        Reply(int status, byte[] body, long delayMillis) {
            this.status = status;
            this.body = body;
            this.delayMillis = delayMillis;
        }

        static Reply fixture(String name) {
            Map<String, Object> f = TestJson.object(TestJson.parse(Fixtures.read("airs/" + name + ".json")));
            int status = ((Number) f.get("http_status")).intValue();
            Map<String, Object> answer = TestJson.object(f.get("answer"));
            String body = answer.containsKey("_error") ? (String) answer.get("_error") : TestJson.write(answer);
            return new Reply(status, body.getBytes(StandardCharsets.UTF_8), 0);
        }

        static Reply json(int status, String body) {
            return new Reply(status, body.getBytes(StandardCharsets.UTF_8), 0);
        }

        Reply delayed(long millis) {
            return new Reply(status, body, millis);
        }
    }

    private final HttpsServer server;
    private final ExecutorService pool;
    final List<Request> requests = Collections.synchronizedList(new ArrayList<>());
    private volatile Function<Request, Reply> responder = r -> Reply.fixture("prompt_response_allow");

    AirsStub() {
        try {
            server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.setHttpsConfigurator(new HttpsConfigurator(CONTEXT));
        pool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "airs-stub");
            t.setDaemon(true);
            return t;
        });
        server.setExecutor(pool);
        server.createContext("/", this::handle);
        server.start();
    }

    String endpoint() {
        return "https://127.0.0.1:" + server.getAddress().getPort();
    }

    AirsStub answer(Function<Request, Reply> responder) {
        this.responder = responder;
        return this;
    }

    AirsStub answerAlways(String fixture) {
        Reply reply = Reply.fixture(fixture);
        this.responder = r -> reply;
        return this;
    }

    List<Request> requests() {
        synchronized (requests) {
            return new ArrayList<>(requests);
        }
    }

    /** Scan requests that carried a tool_event. */
    List<Request> toolEvents() {
        List<Request> out = new ArrayList<>();
        for (Request r : requests()) {
            if (r.json != null && r.isToolEvent()) {
                out.add(r);
            }
        }
        return out;
    }

    /** Scan requests that carried a response (the reply scan). */
    List<Request> responseScans() {
        List<Request> out = new ArrayList<>();
        for (Request r : requests()) {
            if (r.json != null && !r.isToolEvent() && r.content().containsKey("response")) {
                out.add(r);
            }
        }
        return out;
    }

    /** Scan requests of the prompt leg (a prompt and no response, no tool event). */
    List<Request> promptScans() {
        List<Request> out = new ArrayList<>();
        for (Request r : requests()) {
            if (r.json != null && !r.isToolEvent() && !r.content().containsKey("response")) {
                out.add(r);
            }
        }
        return out;
    }

    private void handle(HttpExchange exchange) throws IOException {
        byte[] raw;
        try (InputStream in = exchange.getRequestBody()) {
            raw = in.readAllBytes();
        }
        Request request = new Request(exchange.getRequestURI().getPath(), exchange.getRequestHeaders(), raw);
        requests.add(request);
        Reply reply;
        try {
            reply = responder.apply(request);
        } catch (RuntimeException e) {
            reply = Reply.json(500, "{\"error\":\"stub failed: " + e + "\"}");
        }
        if (reply.delayMillis > 0) {
            try {
                Thread.sleep(reply.delayMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        try {
            exchange.sendResponseHeaders(reply.status, reply.body.length == 0 ? -1 : reply.body.length);
            if (reply.body.length > 0) {
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(reply.body);
                }
            }
        } catch (IOException e) {
            // the client gave up (a timeout test); nothing to do
        } finally {
            exchange.close();
        }
    }

    @Override
    public void close() {
        server.stop(0);
        pool.shutdownNow();
    }

    private static SSLContext installContext() {
        try {
            Path dir = Files.createTempDirectory("airs-stub-tls");
            Path store = dir.resolve("stub.p12");
            String keytool = Paths.get(System.getProperty("java.home"), "bin", "keytool").toString();
            Process p = new ProcessBuilder(keytool, "-genkeypair", "-alias", "stub", "-keyalg", "EC",
                                           "-groupname", "secp256r1", "-dname", "CN=127.0.0.1",
                                           "-ext", "SAN=ip:127.0.0.1,dns:localhost", "-validity", "2",
                                           "-storetype", "PKCS12", "-keystore", store.toString(),
                                           "-storepass", new String(PASS), "-keypass", new String(PASS))
                .redirectErrorStream(true)
                .start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (!p.waitFor(120, TimeUnit.SECONDS) || p.exitValue() != 0) {
                throw new IllegalStateException("keytool failed: " + out);
            }
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(store)) {
                ks.load(in, PASS);
            }
            KeyStore trust = KeyStore.getInstance("PKCS12");
            trust.load(null, null);
            trust.setCertificateEntry("stub", ks.getCertificate("stub"));
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, PASS);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            SSLContext.setDefault(ctx);
            Files.deleteIfExists(store);
            Files.deleteIfExists(dir);
            return ctx;
        } catch (Exception e) {
            throw new IllegalStateException("could not set up the local TLS stub", e);
        }
    }
}

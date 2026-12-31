package com.paloaltonetworks.prismaairs;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

import org.reactivestreams.Publisher;
import org.reactivestreams.Subscriber;
import org.reactivestreams.Subscription;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.awscore.retry.AwsRetryStrategy;
import software.amazon.awssdk.core.interceptor.ExecutionInterceptor;
import software.amazon.awssdk.http.AbortableInputStream;
import software.amazon.awssdk.http.ExecutableHttpRequest;
import software.amazon.awssdk.http.HttpExecuteRequest;
import software.amazon.awssdk.http.HttpExecuteResponse;
import software.amazon.awssdk.http.SdkHttpClient;
import software.amazon.awssdk.http.SdkHttpResponse;
import software.amazon.awssdk.http.async.AsyncExecuteRequest;
import software.amazon.awssdk.http.async.SdkAsyncHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeClient;

/**
 * Amazon Bedrock stubbed at the SDK's HTTP client SPI, for the sync and the async client. The real SDK runs
 * everything else: marshalling, signing with placeholder credentials, the interceptor chain, unmarshalling,
 * and the event-stream decoder. Every request that reaches the stub is recorded, so a test can prove that a
 * blocked call never left the process.
 */
final class BedrockStub implements SdkHttpClient, SdkAsyncHttpClient {

    /** A request the stub received. */
    static final class Sent {
        final String method;
        final String path;
        final String body;

        Sent(String method, String path, String body) {
            this.method = method;
            this.path = path;
            this.body = body;
        }
    }

    /** A canned reply: status, content type, and the body as one or more pieces (stream frames). */
    static final class Reply {
        final int status;
        final String contentType;
        final List<byte[]> pieces;

        Reply(int status, String contentType, List<byte[]> pieces) {
            this.status = status;
            this.contentType = contentType;
            this.pieces = pieces;
        }

        static Reply json(String body) {
            return new Reply(200, "application/json", List.of(body.getBytes(StandardCharsets.UTF_8)));
        }

        static Reply status(int status, String body) {
            return new Reply(status, "application/json", List.of(body.getBytes(StandardCharsets.UTF_8)));
        }

        static Reply stream(List<byte[]> frames) {
            return new Reply(200, "application/vnd.amazon.eventstream", frames);
        }

        byte[] whole() {
            int n = 0;
            for (byte[] p : pieces) {
                n += p.length;
            }
            ByteBuffer b = ByteBuffer.allocate(n);
            for (byte[] p : pieces) {
                b.put(p);
            }
            return b.array();
        }
    }

    final List<Sent> sent = Collections.synchronizedList(new ArrayList<>());
    private volatile Function<Sent, Reply> responder =
        s -> Reply.json("{\"output\":{\"message\":{\"role\":\"assistant\",\"content\":[{\"text\":\"Paris.\"}]}},"
                        + "\"stopReason\":\"end_turn\",\"usage\":{\"inputTokens\":1,\"outputTokens\":1,\"totalTokens\":2},"
                        + "\"metrics\":{\"latencyMs\":1}}");

    BedrockStub reply(Function<Sent, Reply> responder) {
        this.responder = responder;
        return this;
    }

    BedrockStub replyAlways(Reply reply) {
        this.responder = s -> reply;
        return this;
    }

    List<Sent> sent() {
        synchronized (sent) {
            return new ArrayList<>(sent);
        }
    }

    BedrockRuntimeClient client(ExecutionInterceptor interceptor) {
        return BedrockRuntimeClient.builder()
                                   .region(Region.US_EAST_1)
                                   .credentialsProvider(StaticCredentialsProvider.create(
                                       AwsBasicCredentials.create("AKIDOFFLINETESTS", "offline-test-secret")))
                                   .httpClient(this)
                                   .overrideConfiguration(o -> o.addExecutionInterceptor(interceptor)
                                                                .retryStrategy(AwsRetryStrategy.doNotRetry()))
                                   .build();
    }

    BedrockRuntimeAsyncClient asyncClient(ExecutionInterceptor interceptor) {
        return BedrockRuntimeAsyncClient.builder()
                                        .region(Region.US_EAST_1)
                                        .credentialsProvider(StaticCredentialsProvider.create(
                                            AwsBasicCredentials.create("AKIDOFFLINETESTS", "offline-test-secret")))
                                        .httpClient(this)
                                        .overrideConfiguration(o -> o.addExecutionInterceptor(interceptor)
                                                                     .retryStrategy(AwsRetryStrategy.doNotRetry()))
                                        .build();
    }

    // ------------------------------------------------------------------ sync

    @Override
    public ExecutableHttpRequest prepareRequest(HttpExecuteRequest request) {
        String body = request.contentStreamProvider().map(p -> {
            try (InputStream in = p.newStream()) {
                return new String(in.readAllBytes(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }).orElse("");
        Sent s = new Sent(request.httpRequest().method().name(), request.httpRequest().encodedPath(), body);
        sent.add(s);
        Reply reply = responder.apply(s);
        return new ExecutableHttpRequest() {
            @Override
            public HttpExecuteResponse call() {
                return HttpExecuteResponse.builder()
                                          .response(SdkHttpResponse.builder()
                                                                   .statusCode(reply.status)
                                                                   .putHeader("Content-Type", reply.contentType)
                                                                   .putHeader("x-amzn-RequestId", "offline-request")
                                                                   .build())
                                          .responseBody(AbortableInputStream.create(
                                              new ByteArrayInputStream(reply.whole())))
                                          .build();
            }

            @Override
            public void abort() {
            }
        };
    }

    // ------------------------------------------------------------------ async

    @Override
    public CompletableFuture<Void> execute(AsyncExecuteRequest request) {
        CompletableFuture<Void> done = new CompletableFuture<>();
        Collector body = new Collector();
        if (request.requestContentPublisher() != null) {
            request.requestContentPublisher().subscribe(body);
        } else {
            body.finished.complete("");
        }
        body.finished.whenComplete((text, err) -> {
            Sent s = new Sent(request.request().method().name(), request.request().encodedPath(),
                              text == null ? "" : text);
            sent.add(s);
            Reply reply = responder.apply(s);
            request.responseHandler().onHeaders(SdkHttpResponse.builder()
                                                               .statusCode(reply.status)
                                                               .putHeader("Content-Type", reply.contentType)
                                                               .putHeader("x-amzn-RequestId", "offline-request")
                                                               .build());
            request.responseHandler().onStream(new ListPublisher(reply.pieces, done));
        });
        return done;
    }

    @Override
    public void close() {
    }

    @Override
    public String clientName() {
        return "OfflineStub";
    }

    /** Reads a request body publisher to the end. */
    private static final class Collector implements Subscriber<ByteBuffer> {
        final CompletableFuture<String> finished = new CompletableFuture<>();
        private final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();

        @Override
        public void onSubscribe(Subscription s) {
            s.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(ByteBuffer b) {
            byte[] chunk = new byte[b.remaining()];
            b.get(chunk);
            out.write(chunk, 0, chunk.length);
        }

        @Override
        public void onError(Throwable t) {
            finished.completeExceptionally(t);
        }

        @Override
        public void onComplete() {
            finished.complete(out.toString(StandardCharsets.UTF_8));
        }
    }

    /** Publishes the given pieces one per demanded item, honouring demand, without recursion. */
    static final class ListPublisher implements Publisher<ByteBuffer> {
        private final List<byte[]> pieces;
        private final CompletableFuture<Void> done;

        ListPublisher(List<byte[]> pieces, CompletableFuture<Void> done) {
            this.pieces = pieces;
            this.done = done;
        }

        @Override
        public void subscribe(Subscriber<? super ByteBuffer> s) {
            AtomicLong demand = new AtomicLong();
            AtomicBoolean busy = new AtomicBoolean();
            AtomicBoolean finished = new AtomicBoolean();
            int[] next = {0};
            s.onSubscribe(new Subscription() {
                @Override
                public void request(long n) {
                    demand.getAndAccumulate(n, (a, b) -> a + b < 0 ? Long.MAX_VALUE : a + b);
                    drain();
                }

                @Override
                public void cancel() {
                    finished.set(true);
                    done.complete(null);
                }

                private void drain() {
                    while (true) {
                        if (!busy.compareAndSet(false, true)) {
                            return;
                        }
                        try {
                            while (!finished.get() && next[0] < pieces.size() && demand.get() > 0) {
                                demand.decrementAndGet();
                                s.onNext(ByteBuffer.wrap(pieces.get(next[0]++)));
                            }
                            if (!finished.get() && next[0] >= pieces.size()) {
                                finished.set(true);
                                s.onComplete();
                                done.complete(null);
                            }
                        } finally {
                            busy.set(false);
                        }
                        if (finished.get() || next[0] >= pieces.size() || demand.get() == 0) {
                            return;
                        }
                    }
                }
            });
        }
    }
}

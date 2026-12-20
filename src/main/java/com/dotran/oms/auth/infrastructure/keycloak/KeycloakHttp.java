package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.infrastructure.keycloak.KeycloakCallException.Reason;
import jakarta.annotation.PreDestroy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * One HTTP call to Keycloak inside a request's {@link Deadline}, on the JDK {@link HttpClient} (HTTP/1.1, no proxy, no
 * redirects; a third-party call, so not oms-core's request-id client):
 * <ul>
 *   <li>below the minimum left → no call; connect timeout {@code connect-timeout} (1 s); the answer's headers within
 *       min(read, left − reserve);</li>
 *   <li><b>the whole call, body included, ends at the deadline</b>: the caller waits on the response future for what is
 *       left and then cancels it, which closes the connection. A body that drips in cannot outlive the budget (a
 *       blocking {@code HttpURLConnection} read cannot be interrupted this way: the test showed it). A call that ends
 *       after the deadline is a failure even if it succeeded;</li>
 *   <li>the answer is read up to {@code max-response-bytes}; more cancels the call.</li>
 * </ul>
 * Nothing here logs: the callers log a fixed reason only.
 */
class KeycloakHttp {

    private final Duration readTimeout;
    private final Duration reserve;
    private final Duration minimumLeft;
    private final int maxResponseBytes;
    private final ExecutorService executor;
    private final HttpClient client;

    KeycloakHttp(KeycloakProperties props) {
        requireNoJdkClientLogging(System.getProperties());
        this.readTimeout = props.getReadTimeout();
        this.reserve = props.getReserve();
        this.minimumLeft = props.getMinimumLeft();
        this.maxResponseBytes = props.getMaxResponseBytes();
        this.executor = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "keycloak-http");
            t.setDaemon(true);
            return t;
        });
        this.client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(props.getConnectTimeout())
                .executor(executor)
                .build();
    }

    @PreDestroy
    void close() {
        executor.shutdownNow();
    }

    /** True when the deadline still leaves the minimum for a call. */
    boolean hasTimeFor(Deadline deadline) {
        return deadline.remaining().compareTo(minimumLeft) >= 0;
    }

    /**
     * Fails the startup when the JDK HTTP client's own logging is switched on: {@code jdk.httpclient.HttpClient.log}
     * logs headers and {@code jdk.internal.httpclient.debug} prints to {@code System.err}, around logback, so no logger
     * pin can stop either (the Keycloak calls carry client secrets and tokens).
     */
    static void requireNoJdkClientLogging(java.util.Properties system) {
        for (String property : new String[]{"jdk.httpclient.HttpClient.log", "jdk.internal.httpclient.debug"}) {
            if (system.getProperty(property) != null) {
                throw new IllegalStateException("System property " + property + " must not be set in auth-service");
            }
        }
    }

    KeycloakResponse postForm(URI uri, HttpForm form, Deadline deadline) throws KeycloakCallException {
        return call(HttpRequest.newBuilder(uri).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofByteArray(form.encode())), deadline);
    }

    KeycloakResponse get(URI uri, String bearer, Deadline deadline) throws KeycloakCallException {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri).GET();
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        return call(builder, deadline);
    }

    /** An admin write: a JSON body, or none ({@code json} null). */
    KeycloakResponse postJson(URI uri, String bearer, byte[] json, Deadline deadline) throws KeycloakCallException {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri).header("Authorization", "Bearer " + bearer);
        if (json == null) {
            builder.POST(HttpRequest.BodyPublishers.noBody());
        } else {
            builder.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(json));
        }
        return call(builder, deadline);
    }

    /** A PUT of a JSON body with a bearer token, under the same deadline, cap and no-redirect rules. */
    KeycloakResponse putJson(URI uri, String bearer, byte[] json, Deadline deadline) throws KeycloakCallException {
        return call(HttpRequest.newBuilder(uri).header("Authorization", "Bearer " + bearer)
                .header("Content-Type", "application/json").PUT(HttpRequest.BodyPublishers.ofByteArray(json)), deadline);
    }

    private KeycloakResponse call(HttpRequest.Builder builder, Deadline deadline) throws KeycloakCallException {
        Duration left = deadline.remaining();
        if (left.compareTo(minimumLeft) < 0) {
            throw new KeycloakCallException(Reason.NO_TIME_LEFT);
        }
        Duration headers = min(readTimeout, left.minus(reserve));
        HttpRequest request;
        try {
            request = builder.header("Accept", "application/json").timeout(headers.isZero() || headers.isNegative()
                    ? Duration.ofMillis(1) : headers).build();
        } catch (IllegalArgumentException e) {
            throw new KeycloakCallException(Reason.IO);
        }
        CompletableFuture<HttpResponse<byte[]>> future =
                client.sendAsync(request, info -> new CappedSubscriber(maxResponseBytes));
        try {
            HttpResponse<byte[]> response = future.get(Math.max(1, left.toMillis()), TimeUnit.MILLISECONDS);
            if (deadline.isOver()) {
                throw new KeycloakCallException(Reason.BUDGET_SPENT);
            }
            return new KeycloakResponse(response.statusCode(), response.body(),
                    response.headers().firstValue("Location").orElse(null));
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new KeycloakCallException(Reason.BUDGET_SPENT);
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw new KeycloakCallException(Reason.IO);
        } catch (CancellationException e) {
            throw new KeycloakCallException(Reason.BUDGET_SPENT);
        } catch (ExecutionException e) {
            throw new KeycloakCallException(reason(e.getCause(), deadline));
        }
    }

    private static Reason reason(Throwable cause, Deadline deadline) {
        Throwable t = cause;
        for (int i = 0; t != null && i < 5; i++, t = t.getCause()) {
            if (t instanceof TooLargeException) {
                return Reason.TOO_LARGE;
            }
            if (t instanceof HttpConnectTimeoutException || t instanceof HttpTimeoutException) {
                return deadline.isOver() ? Reason.BUDGET_SPENT : Reason.TIMEOUT;
            }
        }
        return deadline.isOver() ? Reason.BUDGET_SPENT : Reason.IO;
    }

    private static Duration min(Duration a, Duration b) {
        return a.compareTo(b) <= 0 ? a : b;
    }

    private static final class TooLargeException extends IOException {
        TooLargeException() {
            super("too large", null);
        }
    }

    /** Collects the body up to {@code max} bytes; more cancels the subscription (and the connection). */
    private static final class CappedSubscriber implements HttpResponse.BodySubscriber<byte[]> {

        private final int max;
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private Flow.Subscription subscription;

        CappedSubscriber(int max) {
            this.max = max;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer buffer : items) {
                if (out.size() + buffer.remaining() > max) {
                    subscription.cancel();
                    result.completeExceptionally(new TooLargeException());
                    return;
                }
                byte[] chunk = new byte[buffer.remaining()];
                buffer.get(chunk);
                out.write(chunk, 0, chunk.length);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            result.complete(out.toByteArray());
        }
    }
}

package io.floci.aws.core.common;

import io.quarkus.arc.Arc;
import io.quarkus.arc.ArcContainer;
import io.quarkus.arc.ManagedContext;

import java.util.concurrent.Callable;
import java.util.function.Supplier;

/**
 * Runs work that happens outside an HTTP request, such as a background worker, as a given account
 * and, optionally, in a given region.
 */
public final class RequestScopes {

    private RequestScopes() {}

    /**
     * Account-aware storage and S3 read the account from the request context, so a worker on
     * a fresh thread would otherwise fall back to the default account.
     */
    public static void runAs(String accountId, Runnable body) {
        runAs(accountId, null, body);
    }

    /**
     * {@link #runAs(String, Runnable)} that also sets the region, and the region's partition, so
     * {@link RegionResolver#getRegion()}, {@link RegionResolver#getPartition()} and region-keyed
     * lookups inside {@code body} see the resource's region instead of the default one.
     */
    public static void runAs(String accountId, String region, Runnable body) {
        callAs(accountId, region, () -> {
            body.run();
            return null;
        });
    }

    public static <T> T callAs(String accountId, Supplier<T> body) {
        return callAs(accountId, null, body);
    }

    public static <T> T callAs(String accountId, String region, Supplier<T> body) {
        try {
            return callAsChecked(accountId, region, body::get);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // A Supplier cannot throw a checked exception, so this is unreachable in practice.
            throw new IllegalStateException(e);
        }
    }

    /**
     * Runs {@code body} the way an AWS service calls another on a customer's behalf, such as an EventBridge rule
     * delivering to its target: as {@code accountId} and in {@code region}, and with none of the credentials of
     * the request that set it off, so nothing in {@code body} takes the sender of an event for the identity the
     * call runs as. The credentials are restored afterwards when the request scope was already active.
     */
    public static <T> T callAsService(String accountId, String region, Supplier<T> body) {
        return callAs(accountId, region, () -> {
            ArcContainer container = Arc.container();
            if (container == null || !container.isRunning() || !container.requestContext().isActive()) {
                return body.get();
            }
            RequestContext ctx = container.instance(RequestContext.class).get();
            String accessKeyId = ctx.getAccessKeyId();
            String sessionToken = ctx.getSessionToken();
            ctx.setAccessKeyId(null);
            ctx.setSessionToken(null);
            try {
                return body.get();
            } finally {
                ctx.setAccessKeyId(accessKeyId);
                ctx.setSessionToken(sessionToken);
            }
        });
    }

    public static <T> T callAsChecked(String accountId, Callable<T> body) throws Exception {
        return callAsChecked(accountId, null, body);
    }

    /**
     * {@link #callAs} for a body that throws checked exceptions, which propagate unchanged. Sets the
     * account when {@code accountId} is non-null and the region and its partition when
     * {@code region} is non-null; a region outside every published partition leaves the partition
     * unset, so {@link RegionResolver#getPartition()} falls back to the deployment's, as it does for
     * a request. The body is no API request ({@link RequestContext#isApiRequest}). Runs the body
     * directly when Arc is not running, or when both are null and no request scope is active;
     * restores the previous values when the request scope was already active, and terminates the
     * scope it activated.
     */
    public static <T> T callAsChecked(String accountId, String region, Callable<T> body) throws Exception {
        return call(accountId, region, null, body);
    }

    /**
     * A caller a service makes calls as: the credential the calls are signed with, and the service principal that
     * makes them. Either the caller's own credential, which CloudFormation makes a stack's calls with "using forward
     * access sessions (FAS)" ({@code forwardAccessSession}), or the session of a role the service assumed, "service
     * roles used by an AWS service" (CloudTrail userIdentity reference), such as an EventBridge rule target's role or
     * a Step Functions execution role.
     */
    public record OnBehalf(String accessKeyId, String sessionToken, String invokedBy, boolean forwardAccessSession,
                           Client client) {

        /**
         * The client a service makes its calls as when it calls a service's endpoint as any client would, rather
         * than as itself: the source address and user agent its calls come with.
         */
        public record Client(String sourceIp, String userAgent) {
        }

        /** The session of a role {@code invokedBy} assumed to make its calls. */
        public static OnBehalf serviceRoleSession(String accessKeyId, String sessionToken, String invokedBy) {
            return new OnBehalf(accessKeyId, sessionToken, invokedBy, false, null);
        }

        /**
         * The session of a role {@code invokedBy} assumed to make its calls as {@code client}, a client of the
         * endpoint it calls, such as EventBridge Scheduler calling a schedule's target.
         */
        public static OnBehalf serviceRoleSessionAsClient(String accessKeyId, String sessionToken, String invokedBy,
                                                          Client client) {
            return new OnBehalf(accessKeyId, sessionToken, invokedBy, false, client);
        }
    }

    /**
     * The caller of the current request, for {@code invokedBy} to act for later with {@link #runOnBehalf}; null
     * outside a request.
     */
    public static OnBehalf onBehalfOfCaller(String invokedBy) {
        ArcContainer container = Arc.container();
        if (container == null || !container.isRunning() || !container.requestContext().isActive()) {
            return null;
        }
        RequestContext ctx = container.instance(RequestContext.class).get();
        return new OnBehalf(ctx.getAccessKeyId(), ctx.getSessionToken(), invokedBy, true, null);
    }

    /**
     * {@link #runAs(String, String, Runnable)} that also carries {@code onBehalf}'s credential and service, so the
     * calls {@code body} makes are its caller's, made through that service ({@link #invokedBy()}). A null
     * {@code onBehalf} runs as {@link #runAs(String, String, Runnable)} does.
     */
    public static void runOnBehalf(String accountId, String region, OnBehalf onBehalf, Runnable body) {
        try {
            call(accountId, region, onBehalf, () -> {
                body.run();
                return null;
            });
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // A Runnable cannot throw a checked exception, so this is unreachable in practice.
            throw new IllegalStateException(e);
        }
    }

    /**
     * {@link #runOnBehalf} for a body that returns a result and throws checked exceptions, which propagate
     * unchanged.
     */
    public static <T> T callOnBehalf(String accountId, String region, OnBehalf onBehalf, Callable<T> body)
            throws Exception {
        return call(accountId, region, onBehalf, body);
    }

    /**
     * The service principal making the current scope's calls for its caller ({@link #runOnBehalf}), or null for a
     * caller's own request and outside any request.
     */
    public static String invokedBy() {
        ArcContainer container = Arc.container();
        if (container == null || !container.isRunning() || !container.requestContext().isActive()) {
            return null;
        }
        return container.instance(RequestContext.class).get().getInvokedBy();
    }

    /**
     * The credential the current scope's calls are made with for its caller ({@link #runOnBehalf}), or null for a
     * caller's own request and outside any request.
     */
    public static String onBehalfAccessKeyId() {
        ArcContainer container = Arc.container();
        if (container == null || !container.isRunning() || !container.requestContext().isActive()) {
            return null;
        }
        RequestContext ctx = container.instance(RequestContext.class).get();
        return ctx.getInvokedBy() == null ? null : ctx.getAccessKeyId();
    }

    /**
     * Whether the current scope's calls are made with its caller's own credential, forwarded by the service
     * ({@link OnBehalf#forwardAccessSession()}); false for a role session the service assumed, a caller's own
     * request and outside any request.
     */
    public static boolean forwardAccessSession() {
        ArcContainer container = Arc.container();
        if (container == null || !container.isRunning() || !container.requestContext().isActive()) {
            return false;
        }
        return container.instance(RequestContext.class).get().isForwardAccessSession();
    }

    /**
     * The client the current scope's calls are made as for its caller ({@link OnBehalf#client()}), or null when the
     * service makes them as itself, for a caller's own request and outside any request.
     */
    public static OnBehalf.Client onBehalfClient() {
        ArcContainer container = Arc.container();
        if (container == null || !container.isRunning() || !container.requestContext().isActive()) {
            return null;
        }
        return container.instance(RequestContext.class).get().getClient();
    }

    private static <T> T call(String accountId, String region, OnBehalf onBehalf, Callable<T> body)
            throws Exception {
        ArcContainer container = Arc.container();
        if (container == null || !container.isRunning()) {
            return body.call();
        }
        ManagedContext requestContext = container.requestContext();
        boolean alreadyActive = requestContext.isActive();
        if (accountId == null && region == null && onBehalf == null && !alreadyActive) {
            return body.call();
        }
        if (!alreadyActive) {
            requestContext.activate();
        }
        RequestContext ctx = container.instance(RequestContext.class).get();
        String previousAccountId = alreadyActive ? ctx.getAccountId() : null;
        String previousRegion = alreadyActive ? ctx.getRegion() : null;
        String previousPartition = alreadyActive ? ctx.getPartition() : null;
        String previousAccessKeyId = alreadyActive ? ctx.getAccessKeyId() : null;
        String previousSessionToken = alreadyActive ? ctx.getSessionToken() : null;
        String previousInvokedBy = alreadyActive ? ctx.getInvokedBy() : null;
        boolean previousForwardAccessSession = alreadyActive && ctx.isForwardAccessSession();
        OnBehalf.Client previousClient = alreadyActive ? ctx.getClient() : null;
        boolean previousApiRequest = ctx.isApiRequest();
        ctx.setApiRequest(false);
        try {
            if (accountId != null) {
                ctx.setAccountId(accountId);
            }
            if (region != null) {
                ctx.setRegion(region);
                ctx.setPartition(AwsPartitions.forRegion(region).map(AwsPartition::id).orElse(null));
            }
            if (onBehalf != null) {
                ctx.setAccessKeyId(onBehalf.accessKeyId());
                ctx.setSessionToken(onBehalf.sessionToken());
                ctx.setInvokedBy(onBehalf.invokedBy());
                ctx.setForwardAccessSession(onBehalf.forwardAccessSession());
                ctx.setClient(onBehalf.client());
            }
            return body.call();
        } finally {
            if (!alreadyActive) {
                requestContext.terminate();
            } else {
                ctx.setAccountId(previousAccountId);
                ctx.setRegion(previousRegion);
                ctx.setPartition(previousPartition);
                if (onBehalf != null) {
                    ctx.setAccessKeyId(previousAccessKeyId);
                    ctx.setSessionToken(previousSessionToken);
                    ctx.setInvokedBy(previousInvokedBy);
                    ctx.setForwardAccessSession(previousForwardAccessSession);
                    ctx.setClient(previousClient);
                }
                ctx.setApiRequest(previousApiRequest);
            }
        }
    }
}

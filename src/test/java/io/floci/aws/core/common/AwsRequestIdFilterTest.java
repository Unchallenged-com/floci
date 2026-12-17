package io.floci.aws.core.common;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.services.s3.S3Controller;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.HashMap;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A request to S3 switched off is refused before S3 sees it, and its refusal still answers S3's pair of request IDs,
 * {@code x-amz-request-id} in S3's shape and {@code x-amz-id-2}, without {@code x-amzn-RequestId}.
 */
class AwsRequestIdFilterTest {

    private static final String S3_REQUEST_ID = "[0-9ABCDEFGHJKMNPQRSTVWXYZ]{16}";

    @Test
    void aRefusalOfDisabledS3AnswersS3sPairOfRequestIdsWithoutXAmznRequestId() {
        ResourceInfo s3Route = mock(ResourceInfo.class);
        doReturn(S3Controller.class).when(s3Route).getResourceClass();
        Response refused = refusalOfDisabledS3(s3Route);
        assertThat(refused.getStatus(), equalTo(400));
        MultivaluedMap<String, Object> headers = new MultivaluedHashMap<>(refused.getHeaders());
        ContainerResponseContext response = mock(ContainerResponseContext.class);
        when(response.getHeaders()).thenReturn(headers);
        RoutingContext request = request();
        CurrentVertxRequest currentRequest = mock(CurrentVertxRequest.class);
        when(currentRequest.getCurrent()).thenReturn(request);

        new AwsRequestIdFilter(currentRequest, s3Route).filter(mock(ContainerRequestContext.class), response);

        assertThat((String) headers.getFirst("x-amz-request-id"), matchesPattern(S3_REQUEST_ID));
        assertThat(headers.getFirst("x-amz-id-2"), notNullValue());
        assertThat(headers.getFirst("x-amzn-RequestId"), nullValue());
    }

    private static Response refusalOfDisabledS3(ResourceInfo s3Route) {
        ServiceConfigAccess services = mock(ServiceConfigAccess.class);
        when(services.isEnabled("s3")).thenReturn(false);
        ServiceEnabledFilter filter = new ServiceEnabledFilter(services,
                new ResolvedServiceCatalog(mock(EmulatorConfig.class, RETURNS_DEEP_STUBS)));
        filter.resourceInfo = s3Route;
        ContainerRequestContext ctx = mock(ContainerRequestContext.class);

        filter.filter(ctx);

        ArgumentCaptor<Response> refused = ArgumentCaptor.forClass(Response.class);
        verify(ctx).abortWith(refused.capture());
        return refused.getValue();
    }

    private static RoutingContext request() {
        Map<String, Object> data = new HashMap<>();
        RoutingContext request = mock(RoutingContext.class);
        doAnswer(invocation -> data.get(invocation.<String>getArgument(0))).when(request).get(anyString());
        doAnswer(invocation -> {
            data.put(invocation.getArgument(0), invocation.getArgument(1));
            return request;
        }).when(request).put(anyString(), any());
        return request;
    }
}

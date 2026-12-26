package io.floci.aws.core.common;

import io.floci.aws.services.iam.IamActionRegistry;
import jakarta.inject.Inject;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.ext.Provider;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.util.Optional;

/**
 * Finishes REST JSON error responses as the service's model writes them: the modeled AWS error type header, and the
 * message under the member the error's model names ({@link JsonErrorMessageMembers}), read from the botocore model
 * whose route the request matched.
 */
@Provider
public class AwsRestJsonErrorHeaderFilter implements ContainerResponseFilter {

    private static final String ERROR_TYPE_HEADER = "X-Amzn-Errortype";
    private static final String MESSAGE = "Message";

    @Context
    ResourceInfo resourceInfo;

    private final ResolvedServiceCatalog catalog;
    private final IamActionRegistry actionRegistry;
    private final ObjectMapper objectMapper;

    @Inject
    public AwsRestJsonErrorHeaderFilter(ResolvedServiceCatalog catalog, IamActionRegistry actionRegistry,
                                        ObjectMapper objectMapper) {
        this.catalog = catalog;
        this.actionRegistry = actionRegistry;
        this.objectMapper = objectMapper;
    }

    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        if (response.getStatus() < 400) {
            return;
        }
        Object claimValue = request.getProperty(AwsProtocolClaimFilter.CLAIM_PROPERTY);
        if (claimValue instanceof ProtocolClaim claim && claim.protocol() != WireProtocol.REST) {
            return;
        }
        Optional<ServiceDescriptor> descriptor = resolveDescriptor(request)
                .filter(service -> service.supportsProtocol(ServiceProtocol.REST_JSON));
        if (descriptor.isEmpty()) {
            return;
        }

        String sentType = response.getHeaderString(ERROR_TYPE_HEADER);
        Optional<String> type = errorType(response.getEntity());
        if (sentType == null) {
            type.ifPresent(found -> response.getHeaders().putSingle(ERROR_TYPE_HEADER, normalize(found)));
        }
        Optional<String> modeledType = type.or(() -> Optional.ofNullable(sentType)).map(this::normalize);
        modeledType.ifPresent(found -> {
            ObjectNode capitalized = JsonErrorMessageMembers.capitalized(response.getEntity(),
                    messageMember(descriptor.get(), found, request), objectMapper);
            if (capitalized != null) {
                response.setEntity(capitalized);
            }
        });
    }

    /**
     * The member the error's message is written under: as the model whose route the request matched writes it, or,
     * for a request no route of the service matches, as every model signed for its scopes writes it.
     */
    private String messageMember(ServiceDescriptor descriptor, String errorType, ContainerRequestContext request) {
        for (String scope : descriptor.routeScopes()) {
            Optional<IamActionRegistry.ModelOperation> route = actionRegistry.routeModelOperation(scope, request);
            if (route.isPresent()) {
                return JsonErrorMessageMembers.restJsonMemberFor(route.get().model(), errorType);
            }
        }
        return descriptor.routeScopes().stream()
                .anyMatch(scope -> MESSAGE.equals(JsonErrorMessageMembers.scopeMemberFor(scope, errorType)))
                ? MESSAGE : "message";
    }

    private Optional<ServiceDescriptor> resolveDescriptor(ContainerRequestContext request) {
        Object claimValue = request.getProperty(AwsProtocolClaimFilter.CLAIM_PROPERTY);
        if (claimValue instanceof ProtocolClaim claim && claim.service() != null) {
            return Optional.of(claim.service());
        }
        Class<?> resourceClass = RoutedResource.resourceClass(resourceInfo);
        if (resourceClass != null) {
            Optional<ServiceDescriptor> descriptor = catalog.byResourceClass(resourceClass);
            if (descriptor.isPresent()) {
                return descriptor;
            }
        }
        return SigV4CredentialScope.serviceName(request.getHeaderString("Authorization"))
                .flatMap(catalog::byCredentialScope);
    }

    private Optional<String> errorType(Object entity) {
        if (entity instanceof AwsErrorResponse error) {
            return Optional.ofNullable(error.type());
        }
        if (entity instanceof JsonNode node && node.hasNonNull("__type")) {
            return Optional.of(JsonNodes.asText(node.path("__type")));
        }
        return Optional.empty();
    }

    private String normalize(String type) {
        int hash = type.lastIndexOf('#');
        String normalized = hash >= 0 ? type.substring(hash + 1) : type;
        int colon = normalized.indexOf(':');
        return colon >= 0 ? normalized.substring(0, colon) : normalized;
    }
}

package io.floci.aws.services.ec2instanceconnect;

import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.services.ec2.Ec2Service;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.model.AccessKey;
import io.floci.aws.services.iam.model.AccessKeyLastUsed;
import io.floci.aws.testing.TestAccounts;
import io.floci.aws.testing.ValidateSignaturesProfile;
import io.floci.aws.testutil.AwsRequestSigner;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With signature validation on, a tunnel signed by an IAM access key that belongs to another
 * account has to get past the signature check: the secret is stored in that account, so it is only
 * found once the request runs as that account.
 */
@QuarkusTest
@TestProfile(ValidateSignaturesProfile.class)
class InstanceConnectTunnelSignedAccountIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final UnaryOperator<String> LOCALHOST = name -> "host".equals(name) ? "localhost" : null;

    @Inject
    InstanceConnectTunnelHandler handler;
    @Inject
    IamService iam;
    @Inject
    Ec2Service ec2;

    @Test
    void anAccessKeyOfAnotherAccountPassesTheSignatureCheck() throws Exception {
        String account = TestAccounts.randomId();
        AccessKey key = RequestScopes.callAs(account, () -> {
            iam.createUser("eice-user", "/");
            return iam.createAccessKey("eice-user");
        });
        String endpointId = RequestScopes.callAs(account, REGION, () -> {
            String vpcId = ec2.createVpc(REGION, "10.92.0.0/16", false).getVpcId();
            String subnetId = ec2.createSubnet(REGION, vpcId, "10.92.1.0/24", "us-east-1a").getSubnetId();
            return ec2.createInstanceConnectEndpoint(REGION, subnetId, List.of(), null, null, List.of(), null)
                    .getInstanceConnectEndpointId();
        });

        String query = signedQuery(key, endpointId);
        InstanceConnectTunnelHandler.Refusal refusal = assertThrows(InstanceConnectTunnelHandler.Refusal.class,
                () -> handler.resolve("/openTunnel", query, name -> "host".equals(name) ? "localhost" : null));
        // Past the signature and the endpoint lookup, refused only for want of an instance.
        assertEquals(404, refusal.status, refusal.getMessage());
        assertTrue(refusal.getMessage().startsWith("No running instance"), refusal.getMessage());

        String tampered = query.replace("remotePort=22", "remotePort=3389");
        assertEquals(403, assertThrows(InstanceConnectTunnelHandler.Refusal.class,
                () -> handler.resolve("/openTunnel", tampered, name -> "host".equals(name) ? "localhost" : null)).status);
    }

    @Test
    void onlyATunnelWhoseSignatureVerifiesIsAUseOfItsKey() throws Exception {
        String account = TestAccounts.randomId();
        AccessKey used = RequestScopes.callAs(account, () -> {
            iam.createUser("eice-used", "/");
            return iam.createAccessKey("eice-used");
        });
        String endpointId = endpoint(account, "10.93");

        String tampered = signedQuery(used, endpointId, "10.93.1.200").replace("remotePort=22", "remotePort=3389");
        assertEquals(403, assertThrows(InstanceConnectTunnelHandler.Refusal.class,
                () -> handler.resolve("/openTunnel", tampered, LOCALHOST)).status);
        assertNull(lastUsed(account, used));

        assertEquals(404, assertThrows(InstanceConnectTunnelHandler.Refusal.class, () -> handler.resolve(
                "/openTunnel", signedQuery(used, endpointId, "10.93.1.200"), LOCALHOST)).status);

        AccessKeyLastUsed recorded = lastUsed(account, used);
        assertNotNull(recorded);
        assertEquals("ec2-instance-connect", recorded.serviceName());
        assertEquals(REGION, recorded.region());
    }

    private String endpoint(String account, String network) {
        return RequestScopes.callAs(account, REGION, () -> {
            String vpcId = ec2.createVpc(REGION, network + ".0.0/16", false).getVpcId();
            String subnetId = ec2.createSubnet(REGION, vpcId, network + ".1.0/24", "us-east-1a").getSubnetId();
            return ec2.createInstanceConnectEndpoint(REGION, subnetId, List.of(), null, null, List.of(), null)
                    .getInstanceConnectEndpointId();
        });
    }

    /** The key's last use as GetAccessKeyLastUsed reads it, in the account that holds the key. */
    private AccessKeyLastUsed lastUsed(String account, AccessKey key) {
        return RequestScopes.callAs(account, () -> iam.findAccessKeyInThisAccount(key.getAccessKeyId())
                .map(AccessKey::getLastUsed).orElse(null));
    }

    private static String signedQuery(AccessKey key, String endpointId) throws Exception {
        return signedQuery(key, endpointId, "10.92.1.200");
    }

    /** A presigned tunnel URL as the AWS CLI signs it: GET, the query, the host header, an empty body. */
    private static String signedQuery(AccessKey key, String endpointId, String privateIp) throws Exception {
        return AwsRequestSigner.signedAs(key.getAccessKeyId(), key.getSecretAccessKey(), "ec2-instance-connect")
                .presignedUri("GET", URI.create("http://localhost/openTunnel"), Map.of(
                        "instanceConnectEndpointId", endpointId, "remotePort", "22",
                        "privateIpAddress", privateIp), new byte[0]).getRawQuery();
    }
}

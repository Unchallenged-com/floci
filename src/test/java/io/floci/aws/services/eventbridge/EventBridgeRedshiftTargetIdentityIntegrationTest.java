package io.floci.aws.services.eventbridge;

import io.floci.aws.services.redshift.model.Endpoint;
import io.floci.aws.services.redshiftserverless.RedshiftServerlessRuntime;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.InjectMock;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.PutEventsResponse;
import software.amazon.awssdk.services.eventbridge.model.RedshiftDataParameters;
import software.amazon.awssdk.services.eventbridge.model.Target;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.AccessKey;
import software.amazon.awssdk.services.redshiftdata.RedshiftDataClient;
import software.amazon.awssdk.services.redshiftdata.model.StatementData;
import software.amazon.awssdk.services.redshiftserverless.RedshiftServerlessClient;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.when;

/**
 * EventBridge runs a Redshift Data API target as the role the target names: "The RoleArn JSON value contains the IAM
 * role used to run the SQL" (Redshift Management Guide, "Scheduling Amazon Redshift Data API operations with Amazon
 * EventBridge"). A workgroup reached without a secret takes its database user from that IAM identity (Management
 * Guide, "Choosing database authentication credentials"), never from whoever sent the event.
 */
@QuarkusTest
class EventBridgeRedshiftTargetIdentityIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String EVENTS_TRUST = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
            "Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}""";

    @TestHTTPResource("/")
    URI endpoint;

    @InjectMock
    RedshiftServerlessRuntime runtime;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private IamClient iam;
    private RedshiftServerlessClient serverless;
    private RedshiftDataClient data;
    private EventBridgeClient events;

    @BeforeEach
    void setUp() {
        when(runtime.generatePassword()).thenReturn("TargetIdentity123!");
        when(runtime.start(any(String.class), any(String.class), any(String.class), any(String.class),
                any(String.class), any(String.class), any(Endpoint.class), anyBoolean(), any()))
                .thenReturn(new RedshiftServerlessRuntime.Backend("127.0.0.1", 9));
        iam = AwsTestClients.create(IamClient.builder(), ACCOUNT, Region.AWS_GLOBAL, endpoint);
        serverless = AwsTestClients.create(RedshiftServerlessClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        data = AwsTestClients.create(RedshiftDataClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        cleanup.register(iam::close);
        cleanup.register(serverless::close);
        cleanup.register(data::close);
        cleanup.register(events::close);
    }

    @Test
    void aWorkgroupTargetWithoutASecretRunsAsTheTargetRoleNotAsTheSender() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String namespace = "identity-ns-" + suffix;
        String workgroup = "identity-wg-" + suffix;
        String roleName = "events-redshift-" + suffix;
        String senderName = "event-sender-" + suffix;
        String ruleName = "identity-rule-" + suffix;

        serverless.createNamespace(request -> request.namespaceName(namespace)
                .adminUsername("warehouse_admin").adminUserPassword("Warehouse123!").dbName("analytics"));
        cleanup.register(() -> serverless.deleteNamespace(request -> request.namespaceName(namespace)));
        String workgroupArn = serverless.createWorkgroup(request -> request.workgroupName(workgroup)
                .namespaceName(namespace)).workgroup().workgroupArn();
        cleanup.register(() -> serverless.deleteWorkgroup(request -> request.workgroupName(workgroup)));

        String roleArn = iam.createRole(request -> request.roleName(roleName)
                .assumeRolePolicyDocument(EVENTS_TRUST)).role().arn();
        cleanup.register(() -> iam.deleteRole(request -> request.roleName(roleName)));
        iam.createUser(request -> request.userName(senderName));
        cleanup.register(() -> iam.deleteUser(request -> request.userName(senderName)));
        AccessKey senderKey = iam.createAccessKey(request -> request.userName(senderName)).accessKey();
        cleanup.register(() -> iam.deleteAccessKey(request -> request.userName(senderName)
                .accessKeyId(senderKey.accessKeyId())));

        events.putRule(request -> request.name(ruleName).eventPattern("{\"source\":[\"identity." + suffix + "\"]}"));
        cleanup.register(() -> events.deleteRule(request -> request.name(ruleName)));
        events.putTargets(request -> request.rule(ruleName).targets(Target.builder()
                .id("warehouse").arn(workgroupArn).roleArn(roleArn)
                .redshiftDataParameters(RedshiftDataParameters.builder()
                        .database("analytics").sql("SELECT 1").statementName(ruleName).build())
                .build()));
        cleanup.register(() -> events.removeTargets(request -> request.rule(ruleName).ids("warehouse")));

        try (EventBridgeClient sender = AwsTestClients.create(EventBridgeClient.builder(),
                senderKey.accessKeyId(), senderKey.secretAccessKey(), Region.US_EAST_1, endpoint)) {
            PutEventsResponse put = sender.putEvents(request -> request.entries(entry -> entry
                    .source("identity." + suffix).detailType("refresh").detail("{}")));
            assertEquals(0, put.failedEntryCount());
        }

        List<StatementData> statements = data.listStatements(request -> request.statementName(ruleName))
                .statements();
        assertEquals(1, statements.size(), statements.toString());
        String dbUser = data.describeStatement(request -> request.id(statements.getFirst().id())).dbUser();
        assertEquals("IAMR:" + roleName, dbUser);
    }
}

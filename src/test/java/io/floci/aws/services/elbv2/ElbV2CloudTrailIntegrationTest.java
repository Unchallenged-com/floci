package io.floci.aws.services.elbv2;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ec2.Ec2Client;
import software.amazon.awssdk.services.elasticloadbalancing.ElasticLoadBalancingClient;
import software.amazon.awssdk.services.elasticloadbalancingv2.ElasticLoadBalancingV2Client;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.ActionTypeEnum;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.ElasticLoadBalancingV2Exception;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.LoadBalancerNotFoundException;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.LoadBalancerTypeEnum;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.ProtocolEnum;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.TargetTypeEnum;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Elastic Load Balancing's API calls (version 2015-12-01) reach a trail's log files under their own names, with
 * {@code "apiVersion": "2015-12-01"}: the request's members as botocore's model names and types them, the answer in
 * the same form for a call that changes something, null for a read, a call that answers nothing and a failed one,
 * and no {@code resources}.
 */
@QuarkusTest
class ElbV2CloudTrailIntegrationTest {

    private static final Region REGION = Region.US_EAST_1;
    private static final String EVENT_SOURCE = "elasticloadbalancing.amazonaws.com";
    private static final String API_VERSION = "2015-12-01";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void loadBalancerCallsAreRecordedAsTheModelNamesAndTypesThem() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-elb-logs-" + suffix;
        startTrail(account, "ct-elb-" + suffix, logs);
        String name = "ct-elb-" + suffix;

        String loadBalancerArn;
        String targetGroupArn;
        try (Ec2Client ec2 = AwsTestClients.create(Ec2Client.builder(), account, REGION, baseUri);
             ElasticLoadBalancingV2Client elb = AwsTestClients.create(ElasticLoadBalancingV2Client.builder(),
                     account, REGION, baseUri)) {
            String vpc = ec2.createVpc(request -> request.cidrBlock("10.71.0.0/16")).vpc().vpcId();
            String first = ec2.createSubnet(request -> request.vpcId(vpc).cidrBlock("10.71.1.0/24")
                    .availabilityZone("us-east-1a")).subnet().subnetId();
            String second = ec2.createSubnet(request -> request.vpcId(vpc).cidrBlock("10.71.2.0/24")
                    .availabilityZone("us-east-1b")).subnet().subnetId();

            targetGroupArn = elb.createTargetGroup(request -> request.name(name).protocol(ProtocolEnum.HTTP)
                    .port(8080).vpcId(vpc).targetType(TargetTypeEnum.IP).healthCheckIntervalSeconds(10)
                    .tags(tag -> tag.key("Owner").value(name))).targetGroups().getFirst().targetGroupArn();
            loadBalancerArn = elb.createLoadBalancer(request -> request.name(name).subnets(first, second)
                    .type(LoadBalancerTypeEnum.APPLICATION).tags(tag -> tag.key("Owner").value(name)))
                    .loadBalancers().getFirst().loadBalancerArn();
            String listenerArn = elb.createListener(request -> request.loadBalancerArn(loadBalancerArn)
                    .protocol(ProtocolEnum.HTTP).port(8081).defaultActions(action -> action
                            .type(ActionTypeEnum.FORWARD).targetGroupArn(targetGroupArn)))
                    .listeners().getFirst().listenerArn();
            elb.createRule(request -> request.listenerArn(listenerArn).priority(20)
                    .conditions(condition -> condition.field("path-pattern").values("/ct"))
                    .actions(action -> action.type(ActionTypeEnum.FORWARD).targetGroupArn(targetGroupArn)));
            elb.modifyLoadBalancerAttributes(request -> request.loadBalancerArn(loadBalancerArn)
                    .attributes(attribute -> attribute.key("access_logs.s3.prefix").value("")));
            elb.registerTargets(request -> request.targetGroupArn(targetGroupArn)
                    .targets(target -> target.id("10.71.1.10").port(8080)));
            elb.describeLoadBalancers(request -> request.loadBalancerArns(loadBalancerArn));
            elb.deleteLoadBalancer(request -> request.loadBalancerArn(loadBalancerArn));
        }

        List<JsonNode> records = elbRecords(account, logs);
        for (JsonNode record : records) {
            assertThat(record.toString(), record.path("apiVersion").asString(), equalTo(API_VERSION));
            assertThat(record.toString(), record.has("resources"), equalTo(false));
            assertThat(record.path("eventType").asString(), equalTo("AwsApiCall"));
            assertThat(record.path("awsRegion").asString(), equalTo(REGION.id()));
        }

        JsonNode targetGroup = only(records, "CreateTargetGroup");
        assertThat(targetGroup.path("readOnly").asBoolean(true), equalTo(false));
        JsonNode targetGroupRequest = targetGroup.path("requestParameters");
        assertThat(targetGroupRequest.path("name").asString(), equalTo(name));
        assertThat(targetGroupRequest.path("port").isInt(), equalTo(true));
        assertThat(targetGroupRequest.path("port").asInt(), equalTo(8080));
        assertThat(targetGroupRequest.path("healthCheckIntervalSeconds").asInt(), equalTo(10));
        assertThat(targetGroupRequest.path("tags").get(0).path("key").asString(), equalTo("Owner"));
        assertThat(targetGroupRequest.path("tags").get(0).path("value").asString(), equalTo(name));
        JsonNode createdGroup = targetGroup.path("responseElements").path("targetGroups").get(0);
        assertThat(createdGroup.path("targetGroupArn").asString(), equalTo(targetGroupArn));
        assertThat(createdGroup.path("port").isInt(), equalTo(true));

        JsonNode loadBalancer = only(records, "CreateLoadBalancer");
        JsonNode loadBalancerRequest = loadBalancer.path("requestParameters");
        assertThat(loadBalancerRequest.path("name").asString(), equalTo(name));
        assertThat(loadBalancerRequest.path("subnets").isArray(), equalTo(true));
        assertThat(loadBalancerRequest.path("subnets").size(), equalTo(2));
        assertThat(loadBalancerRequest.path("type").asString(), equalTo("application"));
        JsonNode created = loadBalancer.path("responseElements").path("loadBalancers").get(0);
        assertThat(created.path("loadBalancerArn").asString(), equalTo(loadBalancerArn));
        assertThat(created.path("dNSName").asString().isEmpty(), equalTo(false));
        assertThat(created.path("state").path("code").asString(), equalTo("provisioning"));
        // "createdTime": "2026-09-27T03:08:49Z", to the second, as records of CreateLoadBalancer since 2024 write it.
        assertThat(created.path("createdTime").asString(),
                matchesPattern("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z"));

        JsonNode rule = only(records, "CreateRule");
        // The request's priority is an integer, the answer's a string, as the model types each.
        assertThat(rule.path("requestParameters").path("priority").isInt(), equalTo(true));
        assertThat(rule.path("requestParameters").path("priority").asInt(), equalTo(20));
        assertThat(rule.path("requestParameters").path("conditions").get(0).path("field").asString(),
                equalTo("path-pattern"));
        assertThat(rule.path("responseElements").path("rules").get(0).path("priority").isString(), equalTo(true));
        assertThat(rule.path("responseElements").path("rules").get(0).path("priority").asString(), equalTo("20"));

        JsonNode attributes = only(records, "ModifyLoadBalancerAttributes");
        // The answer carries every attribute of the load balancer, not only the one the request changed.
        JsonNode answered = null;
        for (JsonNode attribute : attributes.path("responseElements").path("attributes")) {
            if ("access_logs.s3.prefix".equals(attribute.path("key").asString())) {
                answered = attribute;
            }
        }
        assertThat(attributes.toString(), answered != null, equalTo(true));
        // An empty value is written as one, as records of ModifyTargetGroupAttributes since 2024 write it.
        assertThat(answered.toString(), answered.path("value").isString(), equalTo(true));
        assertThat(answered.path("value").asString(), equalTo(""));

        JsonNode register = only(records, "RegisterTargets");
        assertThat(register.path("requestParameters").path("targets").get(0).path("id").asString(),
                equalTo("10.71.1.10"));
        assertThat(register.path("requestParameters").path("targets").get(0).path("port").asInt(), equalTo(8080));
        assertThat(register.path("responseElements").isNull(), equalTo(true));

        JsonNode describe = only(records, "DescribeLoadBalancers");
        assertThat(describe.path("readOnly").asBoolean(), equalTo(true));
        assertThat(describe.path("requestParameters").path("loadBalancerArns").get(0).asString(),
                equalTo(loadBalancerArn));
        assertThat(describe.path("responseElements").isNull(), equalTo(true));

        JsonNode delete = only(records, "DeleteLoadBalancer");
        assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(delete.path("requestParameters").path("loadBalancerArn").asString(), equalTo(loadBalancerArn));
        assertThat(delete.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aFailedCallIsRecordedUnderItsErrorShapesName() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-elb-failed-" + suffix;
        startTrail(account, "ct-elb-failed-" + suffix, logs);
        String absent = "ct-elb-absent-" + suffix;

        try (ElasticLoadBalancingV2Client elb = AwsTestClients.create(ElasticLoadBalancingV2Client.builder(),
                account, REGION, baseUri)) {
            assertThrows(LoadBalancerNotFoundException.class,
                    () -> elb.describeLoadBalancers(request -> request.names(absent)));
            ElasticLoadBalancingV2Exception invalid = assertThrows(ElasticLoadBalancingV2Exception.class,
                    () -> elb.createTargetGroup(request -> request.name(absent).protocol(ProtocolEnum.HTTP)
                            .targetType(TargetTypeEnum.IP)));
            assertThat(invalid.awsErrorDetails().errorCode(), equalTo("ValidationError"));
        }

        List<JsonNode> records = elbRecords(account, logs);
        JsonNode notFound = only(records, "DescribeLoadBalancers");
        // LoadBalancerNotFound is answered by the LoadBalancerNotFoundException shape, which the record names.
        assertThat(notFound.path("errorCode").asString(), equalTo("LoadBalancerNotFoundException"));
        assertThat(notFound.path("errorMessage").asString().isEmpty(), equalTo(false));
        assertThat(notFound.path("readOnly").asBoolean(), equalTo(true));
        assertThat(notFound.path("requestParameters").path("names").get(0).asString(), equalTo(absent));
        assertThat(notFound.path("responseElements").isNull(), equalTo(true));

        JsonNode validation = only(records, "CreateTargetGroup");
        // ValidationError, which the model does not declare, is recorded as ValidationException.
        assertThat(validation.path("errorCode").asString(), equalTo("ValidationException"));
        assertThat(validation.path("requestParameters").path("name").asString(), equalTo(absent));
        assertThat(validation.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void neitherACallFlociDoesNotServeNorAClassicCallIsRecordedAsOne() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-elb-unserved-" + suffix;
        startTrail(account, "ct-elb-unserved-" + suffix, logs);

        // A call AWS serves and Floci does not: Floci's own refusal is no answer AWS records.
        given().port(baseUri.getPort()).header("Authorization", auth(account, REGION.id(), "elasticloadbalancing"))
                .contentType("application/x-www-form-urlencoded").formParam("Action", "CreateTrustStore")
                .formParam("Version", API_VERSION).formParam("Name", "ct-store-" + suffix)
                .formParam("CaCertificatesBundleS3Bucket", "absent").formParam("CaCertificatesBundleS3Key", "absent")
                .when().post("/").then().statusCode(400);
        try (ElasticLoadBalancingClient classic = AwsTestClients.create(ElasticLoadBalancingClient.builder(),
                account, REGION, baseUri)) {
            classic.describeLoadBalancers();
        }
        try (ElasticLoadBalancingV2Client elb = AwsTestClients.create(ElasticLoadBalancingV2Client.builder(),
                account, REGION, baseUri)) {
            elb.describeLoadBalancers();
        }

        List<JsonNode> records = elbRecords(account, logs);
        assertThat(named(records, "CreateTrustStore"), empty());
        JsonNode describe = only(records, "DescribeLoadBalancers");
        assertThat(describe.path("apiVersion").asString(), equalTo(API_VERSION));
        assertThat(describe.path("requestParameters").isNull(), equalTo(true));
    }

    @Test
    void aCallReachesEventHistoryWithoutATrail() {
        String account = account();
        String name = "ct-elb-history-" + UUID.randomUUID().toString().substring(0, 8);

        try (ElasticLoadBalancingV2Client elb = AwsTestClients.create(ElasticLoadBalancingV2Client.builder(),
                account, REGION, baseUri)) {
            elb.createTargetGroup(request -> request.name(name).targetType(TargetTypeEnum.LAMBDA));
        }

        List<String> events = CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents",
                        "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\","
                                + "\"AttributeValue\":\"CreateTargetGroup\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class);
        List<String> ours = events.stream().filter(event -> event.contains("\"eventSource\":\"" + EVENT_SOURCE + "\"")
                && event.contains("\"name\":\"" + name + "\"")).toList();
        assertThat(ours, hasSize(1));
    }

    private static String account() {
        return "6687" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private void startTrail(String account, String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Elastic Load Balancing records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> elbRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asString())).toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName) {
        List<JsonNode> found = named(records, eventName);
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}

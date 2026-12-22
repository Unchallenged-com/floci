package io.floci.aws.services.ec2;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static io.floci.aws.services.ec2.Ec2KeyPairFixtures.createdKeyPairId;
import static io.floci.aws.services.ec2.Ec2KeyPairFixtures.ec2;
import static org.hamcrest.Matchers.equalTo;

/**
 * DeleteKeyPair's refusals and answers, as captured EC2 responses show them: a request naming no key pair, a
 * KeyPairId that is not a key pair ID, one no key pair has had, and one whose key pair is already deleted.
 *
 * @see <a href="https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteKeyPair.html">DeleteKeyPair</a>
 */
@QuarkusTest
class Ec2DeleteKeyPairIntegrationTest {

    @Test
    void aDeleteNamingNoKeyPairIsRefusedWithEc2sMessage() {
        ec2("DeleteKeyPair").post("/").then()
                .statusCode(400)
                .body("Response.Errors.Error.Code", equalTo("MissingParameter"))
                .body("Response.Errors.Error.Message", equalTo("KeyName or KeyPairId must be provided"));
    }

    @Test
    void aKeyPairIdThatIsNotAKeyPairIdIsRefused() {
        ec2("DeleteKeyPair").formParam("KeyPairId", "bad").post("/").then()
                .statusCode(400)
                .body("Response.Errors.Error.Code", equalTo("InvalidParameterValue"))
                .body("Response.Errors.Error.Message", equalTo("Value for parameter keyPairId is invalid."));
    }

    @Test
    void aKeyPairIdNoKeyPairHasHadIsRefused() {
        ec2("DeleteKeyPair").formParam("KeyPairId", "key-00000000000000000").post("/").then()
                .statusCode(400)
                .body("Response.Errors.Error.Code", equalTo("InvalidParameterValue"))
                .body("Response.Errors.Error.Message", equalTo("Invalid value 'key-00000000000000000' for keyPairId."));
    }

    @Test
    void aDryRunIsAnsweredBeforeTheKeyPairIdIsRead() {
        ec2("DeleteKeyPair").formParam("KeyPairId", "bad").formParam("DryRun", "true").post("/").then()
                .statusCode(412)
                .body("Response.Errors.Error.Code", equalTo("DryRunOperation"));
    }

    @Test
    void anAlreadyDeletedKeyPairsIdIsDeletedAgainWithoutNamingIt() {
        String id = createdKeyPairId("deleted-twice-" + UUID.randomUUID());
        ec2("DeleteKeyPair").formParam("KeyPairId", id).post("/").then()
                .statusCode(200)
                .body("DeleteKeyPairResponse.return", equalTo("true"))
                .body("DeleteKeyPairResponse.keyPairId", equalTo(id));

        ec2("DeleteKeyPair").formParam("KeyPairId", id).post("/").then()
                .statusCode(200)
                .body("DeleteKeyPairResponse.return", equalTo("true"))
                .body("DeleteKeyPairResponse.keyPairId.size()", equalTo(0));
    }

}

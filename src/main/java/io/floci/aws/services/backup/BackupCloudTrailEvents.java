package io.floci.aws.services.backup;

import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.cloudtrail.RestJsonCallRecorder;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.ext.Provider;

/**
 * Records AWS Backup's API calls as CloudTrail management events: "CloudTrail captures all API calls for
 * AWS Backup as events" (https://docs.aws.amazon.com/aws-backup/latest/devguide/logging-using-cloudtrail.html).
 * Which calls, and which are read-only, are the vendored {@code aws/backup-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}); each is recorded under its own name, as the guide's examples record
 * {@code StartBackupJob} and {@code DeleteRecoveryPoint}.
 *
 * <p>AWS Backup's API is REST-JSON, so a call is told by the route of botocore's AWS Backup model it matches,
 * as IAM enforcement tells it, and its record is written by {@link RestJsonCallRecorder}, around the controller
 * method that serves it:
 * <ul>
 *   <li>{@code requestParameters} are the members the call carries in its path, its query and its body, each
 *   with a lower first letter and typed as botocore's AWS Backup model types it, as the guide's examples write
 *   them ({@code "backupVaultName"}, {@code "recoveryPointArn"}, {@code "startWindowMinutes": 60}), without the
 *   members the model marks sensitive (the tags).</li>
 *   <li>{@code responseElements} is the call's answer in the same form, with timestamps written as the guide's
 *   StartBackupJob example writes its {@code creationDate} ({@code "Jan 10, 2019 1:45:24 PM"}); null for a
 *   read-only call, a call that answers nothing (the guide's DeleteRecoveryPoint example) and a failed one.</li>
 *   <li>A failed call keeps its members and is recorded under its error's type
 *   ({@code ResourceNotFoundException}).</li>
 * </ul>
 *
 * <p>The tag routes are the shared tags controller's: a call there is AWS Backup's when it is signed for it.
 * The events AWS Backup logs on its own ({@code AwsServiceEvent}, such as {@code BackupJobCompleted}) are not
 * API calls and are not recorded here.
 */
@Provider
@Priority(Priorities.USER + 100)
public class BackupCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter {

    private static final String SERVICE = "backup";
    /** The guide's StartBackupJob example: {@code "creationDate": "Jan 10, 2019 1:45:24 PM"}. */
    private static final CloudTrailShapes.JsonStyle RESULT_STYLE = new CloudTrailShapes.JsonStyle(false,
            CloudTrailShapes.RECORD_TIMESTAMP);

    private final RestJsonCallRecorder recorder;

    @Inject
    public BackupCloudTrailEvents(RestJsonCallRecorder recorder) {
        this.recorder = recorder;
    }

    /** Notes the call a request makes, with its members, before its controller reads them. */
    @Override
    public void filter(ContainerRequestContext request) {
        recorder.note(SERVICE, request);
    }

    /** Records the call {@link #filter(ContainerRequestContext)} noted, as {@code response} answered it. */
    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        recorder.record(SERVICE, request, response, RESULT_STYLE, draft -> { });
    }
}

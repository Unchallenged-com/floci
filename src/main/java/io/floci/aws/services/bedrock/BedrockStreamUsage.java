package io.floci.aws.services.bedrock;

import io.floci.aws.core.common.AwsEventStreamDecoder;
import jakarta.ws.rs.core.StreamingOutput;
import org.jboss.logging.Logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Base64;
import java.util.function.Consumer;

/**
 * A streamed model answer, written to the caller as it is, and read on the way for the token counts its events
 * report: ConverseStream's {@code metadata} event ({@code usage.inputTokens}, {@code usage.outputTokens}), or the
 * {@code amazon-bedrock-invocationMetrics} InvokeModelWithResponseStream adds to the last {@code chunk}
 * ({@code inputTokenCount}, {@code outputTokenCount}). Once the whole answer is written, and only when it carried
 * no exception and reported its counts, {@code onFinished} receives them.
 */
final class BedrockStreamUsage implements StreamingOutput {

    private static final Logger LOG = Logger.getLogger(BedrockStreamUsage.class);
    private static final int PRELUDE_LENGTH = 4;

    /** The token counts a finished stream reported. */
    record Usage(long inputTokens, long outputTokens) {
    }

    private final StreamingOutput answer;
    private final ObjectMapper mapper;
    private final Consumer<Usage> onFinished;

    BedrockStreamUsage(StreamingOutput answer, ObjectMapper mapper, Consumer<Usage> onFinished) {
        this.answer = answer;
        this.mapper = mapper;
        this.onFinished = onFinished;
    }

    @Override
    public void write(OutputStream output) throws IOException {
        Reader reader = new Reader(output);
        answer.write(reader);
        if (!reader.failed && reader.usage != null) {
            onFinished.accept(reader.usage);
        }
    }

    /** Passes every byte on, and reads each event-stream message once it is whole. */
    private final class Reader extends FilterOutputStream {

        private byte[] pending = new byte[0];
        private boolean failed;
        private Usage usage;

        Reader(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            read(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            read(b, off, len);
        }

        private void read(byte[] b, int off, int len) {
            byte[] joined = Arrays.copyOf(pending, pending.length + len);
            System.arraycopy(b, off, joined, pending.length, len);
            int start = 0;
            while (joined.length - start >= PRELUDE_LENGTH) {
                int total = ((joined[start] & 0xff) << 24) | ((joined[start + 1] & 0xff) << 16)
                        | ((joined[start + 2] & 0xff) << 8) | (joined[start + 3] & 0xff);
                if (total < PRELUDE_LENGTH || joined.length - start < total) {
                    break;
                }
                inspect(Arrays.copyOfRange(joined, start, start + total));
                start += total;
            }
            pending = Arrays.copyOfRange(joined, start, joined.length);
        }

        private void inspect(byte[] frame) {
            try {
                for (AwsEventStreamDecoder.Message message : AwsEventStreamDecoder.decode(frame)) {
                    if (!"event".equals(message.headers().get(":message-type"))) {
                        failed = true;
                    } else if ("metadata".equals(message.type())) {
                        counts(mapper.readTree(message.payload()).path("usage"), "inputTokens", "outputTokens");
                    } else if ("chunk".equals(message.type())) {
                        JsonNode bytes = mapper.readTree(message.payload()).path("bytes");
                        if (bytes.isString()) {
                            counts(mapper.readTree(Base64.getDecoder().decode(bytes.stringValue()))
                                    .path("amazon-bedrock-invocationMetrics"), "inputTokenCount", "outputTokenCount");
                        }
                    }
                }
            } catch (RuntimeException e) {
                // The caller gets the answer either way; a message that cannot be read reports no counts.
                LOG.debugv(e, "Could not read a streamed Amazon Bedrock answer's token counts");
            }
        }

        private void counts(JsonNode node, String input, String output) {
            if (node.path(input).isNumber() && node.path(output).isNumber()) {
                usage = new Usage(node.path(input).asLong(), node.path(output).asLong());
            }
        }
    }
}

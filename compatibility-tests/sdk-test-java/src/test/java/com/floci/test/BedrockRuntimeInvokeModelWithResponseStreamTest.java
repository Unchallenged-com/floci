package com.floci.test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.bedrockruntime.BedrockRuntimeAsyncClient;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamRequest;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamResponse;
import software.amazon.awssdk.services.bedrockruntime.model.InvokeModelWithResponseStreamResponseHandler;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies Bedrock Runtime's InvokeModelWithResponseStream through the AWS SDK's event-stream decoder: each
 * {@code chunk} event carries one piece of the model's own body in {@code bytes}, which the caller parses as the
 * model family's JSON.
 */
@DisplayName("Bedrock Runtime InvokeModelWithResponseStream")
class BedrockRuntimeInvokeModelWithResponseStreamTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    void anthropicModelStreamsTheMessagesApiEventsOnePerChunk() throws Exception {
        String modelId = "anthropic.claude-3-haiku-20240307-v1:0";
        Streamed streamed = invoke(modelId, """
                {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 64,
                 "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]}
                """);

        assertThat(streamed.contentType()).isEqualTo("application/json");
        assertThat(streamed.chunks()).extracting(chunk -> chunk.path("type").asText()).containsExactly(
                "message_start", "content_block_start", "content_block_delta", "content_block_delta",
                "content_block_stop", "message_delta", "message_stop");
        assertThat(streamed.chunks().get(0).path("message").path("model").asText()).isEqualTo(modelId);
        StringBuilder text = new StringBuilder();
        streamed.chunks().stream()
                .filter(chunk -> "content_block_delta".equals(chunk.path("type").asText()))
                .forEach(chunk -> text.append(chunk.path("delta").path("text").asText()));
        assertThat(text.toString()).isEqualTo("Floci stub response");
        assertThat(streamed.chunks().get(5).path("delta").path("stop_reason").asText()).isEqualTo("end_turn");
    }

    @Test
    void otherModelStreamsTheBodyInvokeModelReturns() throws Exception {
        Streamed streamed = invoke("meta.llama3-8b-instruct-v1:0", """
                {"prompt": "hi", "max_gen_len": 64}
                """);

        assertThat(streamed.chunks()).hasSize(1);
        assertThat(streamed.chunks().get(0).path("outputs").path(0).path("text").asText())
                .isEqualTo("Floci stub response");
    }

    private static Streamed invoke(String modelId, String body) throws Exception {
        List<JsonNode> chunks = new ArrayList<>();
        AtomicReference<String> contentType = new AtomicReference<>();
        AtomicReference<Throwable> error = new AtomicReference<>();
        InvokeModelWithResponseStreamResponseHandler handler = InvokeModelWithResponseStreamResponseHandler.builder()
                .onResponse((InvokeModelWithResponseStreamResponse response) -> contentType.set(response.contentType()))
                .subscriber(InvokeModelWithResponseStreamResponseHandler.Visitor.builder()
                        .onChunk(part -> chunks.add(parse(part.bytes())))
                        .build())
                .onError(error::set)
                .build();
        try (BedrockRuntimeAsyncClient client = TestFixtures.bedrockRuntimeAsyncClient()) {
            client.invokeModelWithResponseStream(InvokeModelWithResponseStreamRequest.builder()
                            .modelId(modelId)
                            .contentType("application/json")
                            .body(SdkBytes.fromUtf8String(body))
                            .build(), handler)
                    .get(15, TimeUnit.SECONDS);
        }
        assertThat(error.get()).as("no stream error expected").isNull();
        return new Streamed(contentType.get(), chunks);
    }

    private static JsonNode parse(SdkBytes bytes) {
        try {
            return JSON.readTree(bytes.asUtf8String());
        } catch (Exception e) {
            throw new AssertionError("a chunk is not JSON: " + bytes.asUtf8String(), e);
        }
    }

    private record Streamed(String contentType, List<JsonNode> chunks) {
    }
}

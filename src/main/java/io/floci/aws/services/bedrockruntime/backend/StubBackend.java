package io.floci.aws.services.bedrockruntime.backend;

import io.floci.aws.core.common.AwsEventStreamWriter;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Dummy response builder for Bedrock Runtime. Stateless.
 * No real model inference: returns a fixed assistant turn plus token usage metadata.
 */
@ApplicationScoped
public class StubBackend implements BedrockBackend {

    private static final String STUB_TEXT = "Floci stub response";

    private final ObjectMapper objectMapper;

    @Inject
    public StubBackend(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public ObjectNode converse(String modelId, ObjectNode bedrockRequest) {
        ObjectNode root = objectMapper.createObjectNode();

        ObjectNode output = root.putObject("output");
        ObjectNode message = output.putObject("message");
        message.put("role", "assistant");
        ArrayNode content = message.putArray("content");
        ObjectNode textBlock = content.addObject();
        textBlock.put("text", "Floci stub response for model=" + modelId);

        root.put("stopReason", "end_turn");

        ObjectNode usage = root.putObject("usage");
        usage.put("inputTokens", 10);
        usage.put("outputTokens", 12);
        usage.put("totalTokens", 22);

        ObjectNode metrics = root.putObject("metrics");
        metrics.put("latencyMs", 1);

        return root;
    }

    @Override
    public byte[] invokeModel(String modelId, byte[] body) {
        ObjectNode root;
        if (isAnthropic(modelId)) {
            root = objectMapper.createObjectNode();
            root.put("id", "msg_stub");
            root.put("type", "message");
            root.put("role", "assistant");
            ArrayNode content = root.putArray("content");
            ObjectNode block = content.addObject();
            block.put("type", "text");
            block.put("text", STUB_TEXT);
            root.put("model", modelId);
            root.put("stop_reason", "end_turn");
            ObjectNode usage = root.putObject("usage");
            usage.put("input_tokens", 10);
            usage.put("output_tokens", 12);
        } else {
            root = genericBody();
        }
        return toBytes(root);
    }

    /**
     * Each chunk carries one piece of the model's own streaming body, as InvokeModel's response
     * carries its whole body: for Anthropic models the Messages API's stream events, one per
     * chunk (message_start, content_block_start, content_block_delta..., content_block_stop,
     * message_delta, message_stop); for others the generic body InvokeModel returns, in one chunk.
     */
    @Override
    public Consumer<OutputStream> invokeModelWithResponseStream(String modelId, byte[] body) {
        List<ObjectNode> parts = isAnthropic(modelId) ? anthropicStreamEvents(modelId) : List.of(genericBody());
        return output -> {
            for (ObjectNode part : parts) {
                AwsEventStreamWriter.writeEvent(objectMapper, output, "chunk",
                        objectMapper.createObjectNode().put("bytes", toBytes(part)));
            }
        };
    }

    private List<ObjectNode> anthropicStreamEvents(String modelId) {
        List<ObjectNode> events = new ArrayList<>();

        ObjectNode messageStart = objectMapper.createObjectNode().put("type", "message_start");
        ObjectNode message = messageStart.putObject("message");
        message.put("id", "msg_stub");
        message.put("type", "message");
        message.put("role", "assistant");
        message.putArray("content");
        message.put("model", modelId);
        message.putNull("stop_reason");
        message.putNull("stop_sequence");
        message.putObject("usage").put("input_tokens", 10).put("output_tokens", 1);
        events.add(messageStart);

        ObjectNode blockStart = objectMapper.createObjectNode().put("type", "content_block_start").put("index", 0);
        blockStart.putObject("content_block").put("type", "text").put("text", "");
        events.add(blockStart);

        for (String fragment : List.of("Floci stub", " response")) {
            ObjectNode delta = objectMapper.createObjectNode().put("type", "content_block_delta").put("index", 0);
            delta.putObject("delta").put("type", "text_delta").put("text", fragment);
            events.add(delta);
        }

        events.add(objectMapper.createObjectNode().put("type", "content_block_stop").put("index", 0));

        ObjectNode messageDelta = objectMapper.createObjectNode().put("type", "message_delta");
        messageDelta.putObject("delta").put("stop_reason", "end_turn").putNull("stop_sequence");
        messageDelta.putObject("usage").put("output_tokens", 12);
        events.add(messageDelta);

        events.add(objectMapper.createObjectNode().put("type", "message_stop"));
        return events;
    }

    /** Generic minimal shape for Meta, Mistral, Titan and others; callers parse by model family. */
    private ObjectNode genericBody() {
        ObjectNode root = objectMapper.createObjectNode();
        root.putArray("outputs").addObject().put("text", STUB_TEXT);
        return root;
    }

    private static boolean isAnthropic(String modelId) {
        String lower = modelId == null ? "" : modelId.toLowerCase();
        return lower.startsWith("anthropic.") || lower.contains(".anthropic.");
    }

    private byte[] toBytes(ObjectNode root) {
        try {
            return objectMapper.writeValueAsBytes(root);
        } catch (Exception e) {
            throw new RuntimeException("Failed to serialize InvokeModel response", e);
        }
    }

    @Override
    public Consumer<OutputStream> converseStream(String modelId, ObjectNode bedrockRequest) {
        return output -> {
            AwsEventStreamWriter.writeEvent(objectMapper, output, "messageStart",
                    objectMapper.createObjectNode().put("role", "assistant"));

            List<String> flociStubResponse = List.of("Floci stub response", " for model=", modelId);
            for (String fragment : flociStubResponse) {
                ObjectNode contentBlockDelta = objectMapper.createObjectNode();
                contentBlockDelta.put("contentBlockIndex", 0);
                contentBlockDelta.putObject("delta").put("text", fragment);
                AwsEventStreamWriter.writeEvent(objectMapper, output, "contentBlockDelta", contentBlockDelta);
            }

            AwsEventStreamWriter.writeEvent(objectMapper, output, "contentBlockStop",
                    objectMapper.createObjectNode().put("contentBlockIndex", 0));

            AwsEventStreamWriter.writeEvent(objectMapper, output, "messageStop",
                    objectMapper.createObjectNode().put("stopReason", "end_turn"));

            ObjectNode metadata = objectMapper.createObjectNode();
            metadata.putObject("usage")
                    .put("inputTokens", 10)
                    .put("outputTokens", 12)
                    .put("totalTokens", 22);
            metadata.putObject("metrics").put("latencyMs", 1);
            AwsEventStreamWriter.writeEvent(objectMapper, output, "metadata", metadata);
        };
    }
}

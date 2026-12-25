package com.chaosshield.engine.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

@Service
public class OllamaEmbeddingService {

    private static final Logger log = LoggerFactory.getLogger(OllamaEmbeddingService.class);

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final String baseUrl;
    private final String model;
    private final Duration requestTimeout;
    private final int vectorDim;

    public OllamaEmbeddingService(
            @Value("${chaosshield.ollama.base-url:http://localhost:11434}") String baseUrl,
            @Value("${chaosshield.ollama.embedding-model:nomic-embed-text}") String model,
            @Value("${chaosshield.ollama.connect-timeout-seconds:5}") long connectTimeoutSeconds,
            @Value("${chaosshield.ollama.request-timeout-seconds:30}") long requestTimeoutSeconds,
            @Value("${chaosshield.redis.vector-dim:768}") int vectorDim) {
        this.baseUrl = baseUrl.replaceAll("/+$", "");
        this.model = model;
        this.requestTimeout = Duration.ofSeconds(requestTimeoutSeconds);
        this.vectorDim = vectorDim;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(connectTimeoutSeconds))
                .build();
    }

    public float[] getEmbedding(String textPrompt) {
        try {
            Map<String, Object> requestBody = new HashMap<>();
            requestBody.put("model", model);
            requestBody.put("prompt", textPrompt);

            String jsonPayload = objectMapper.writeValueAsString(requestBody);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/embeddings"))
                    .header("Content-Type", "application/json")
                    .timeout(requestTimeout)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                JsonNode root = objectMapper.readTree(response.body());
                JsonNode embeddingNode = root.get("embedding");
                if (embeddingNode == null || !embeddingNode.isArray() || embeddingNode.isEmpty()) {
                    throw new IllegalStateException("Ollama returned empty or missing 'embedding' array");
                }

                if (embeddingNode.size() != vectorDim) {
                    log.warn("Expected embedding dimension {} from model '{}', got {}",
                            vectorDim, model, embeddingNode.size());
                }

                float[] vector = new float[embeddingNode.size()];
                for (int i = 0; i < embeddingNode.size(); i++) {
                    vector[i] = (float) embeddingNode.get(i).asDouble();
                }
                return vector;
            }

            throw new IllegalStateException("Ollama returned HTTP status " + response.statusCode());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.error("Embedding request interrupted");
            return new float[vectorDim];
        } catch (Exception e) {
            log.error("AI embedding error: {}", e.getMessage());
            return new float[vectorDim];
        }
    }
}

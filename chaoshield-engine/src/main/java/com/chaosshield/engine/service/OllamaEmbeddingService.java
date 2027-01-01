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
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.Locale;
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
    private final boolean ollamaEnabled;
    private final boolean fallbackEnabled;
    private volatile String activeMode;

    public OllamaEmbeddingService(
            @Value("${chaosshield.ollama.base-url:http://localhost:11434}") String baseUrl,
            @Value("${chaosshield.ollama.embedding-model:nomic-embed-text}") String model,
            @Value("${chaosshield.ollama.connect-timeout-seconds:3}") long connectTimeoutSeconds,
            @Value("${chaosshield.ollama.request-timeout-seconds:20}") long requestTimeoutSeconds,
            @Value("${chaosshield.redis.vector-dim:768}") int vectorDim,
            @Value("${chaosshield.ollama.enabled:true}") boolean ollamaEnabled,
            @Value("${chaosshield.vector.fallback-enabled:true}") boolean fallbackEnabled) {
        this.baseUrl = baseUrl.replaceAll("/+$", "");
        this.model = model;
        this.requestTimeout = Duration.ofSeconds(requestTimeoutSeconds);
        this.vectorDim = vectorDim;
        this.ollamaEnabled = ollamaEnabled;
        this.fallbackEnabled = fallbackEnabled;
        this.activeMode = ollamaEnabled ? "ollama-" + model : "local-hashed-768d";
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(connectTimeoutSeconds))
                .build();
    }

    public String getActiveMode() {
        return activeMode;
    }

    public float[] getEmbedding(String textPrompt) {
        if (!ollamaEnabled) {
            activeMode = "local-hashed-768d";
            return fallbackEnabled ? computeHashedEmbedding(textPrompt) : new float[vectorDim];
        }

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
                activeMode = "ollama-" + model;
                return vector;
            }

            throw new IllegalStateException("Ollama returned HTTP status " + response.statusCode());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.error("Embedding request interrupted");
            activeMode = fallbackEnabled ? "local-hashed-768d" : "unavailable";
            return fallbackEnabled ? computeHashedEmbedding(textPrompt) : new float[vectorDim];
        } catch (Exception e) {
            log.warn("Ollama embedding unavailable ({}); using {}", e.getMessage(),
                    fallbackEnabled ? "local hashed 768D fallback" : "zero vector");
            activeMode = fallbackEnabled ? "local-hashed-768d" : "unavailable";
            return fallbackEnabled ? computeHashedEmbedding(textPrompt) : new float[vectorDim];
        }
    }

    /**
     * Deterministic L2-normalized feature-hashed embedding (token unigrams, bigrams, and character 3-grams).
     * Used transparently when Ollama is disabled or unreachable on constrained cloud deployments.
     */
    float[] computeHashedEmbedding(String rawText) {
        float[] vec = new float[vectorDim];
        if (rawText == null || rawText.isBlank()) {
            return vec;
        }
        String normalized = rawText.toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9_'\"<>/;=:\\-.\\s]", " ")
                .trim();

        String[] tokens = normalized.split("\\s+");
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) continue;
            addFeature(vec, "tok:" + tok, 2.4f);
            // Strip punctuation variant so `'or` matches `or`
            String alpha = tok.replaceAll("[^a-z0-9]", "");
            if (!alpha.isEmpty() && !alpha.equals(tok)) {
                addFeature(vec, "tok:" + alpha, 2.0f);
            }
            if (i + 1 < tokens.length && !tokens[i + 1].isEmpty()) {
                addFeature(vec, "bi:" + tok + "_" + tokens[i + 1], 1.8f);
            }
            if (alpha.length() >= 3) {
                for (int c = 0; c <= alpha.length() - 3; c++) {
                    addFeature(vec, "c3:" + alpha.substring(c, c + 3), 0.7f);
                }
            }
        }

        // Security syntax signal buckets so compact exploit payloads match descriptive threat signatures
        if (normalized.matches(".*(\\bselect\\b|\\bunion\\b|\\bdrop\\b|\\binsert\\b|\\bor\\s+1\\s*=\\s*1\\b|--|'\\s*or).*")) {
            addFeature(vec, "sig:sqli", 4.5f);
            addFeature(vec, "tok:sql", 3.0f);
            addFeature(vec, "tok:injection", 3.0f);
        }
        if (normalized.matches(".*(<script|onerror\\s*=|onload\\s*=|javascript:|document\\.cookie|document\\.location|alert\\().*")) {
            addFeature(vec, "sig:xss", 4.5f);
            addFeature(vec, "tok:xss", 3.0f);
            addFeature(vec, "tok:script", 3.0f);
        }
        if (normalized.matches(".*(\\.\\./|/etc/passwd|/etc/shadow|win\\.ini|path traversal).*")) {
            addFeature(vec, "sig:traversal", 4.5f);
            addFeature(vec, "tok:traversal", 3.0f);
        }
        if (normalized.matches(".*(;\\s*(cat|ls|whoami|id|rm|curl|wget|bash|sh)\\b|\\|\\s*(bash|sh|nc)\\b|\\$\\(|`.*`).*")) {
            addFeature(vec, "sig:cmdi", 4.5f);
            addFeature(vec, "tok:command", 3.0f);
            addFeature(vec, "tok:injection", 2.5f);
        }
        if (normalized.matches(".*(exfiltrat|dump|export.*database|backup.*sql|customer.*table|sensitive.*data).*")) {
            addFeature(vec, "sig:exfil", 4.5f);
            addFeature(vec, "tok:exfiltrating", 3.0f);
            addFeature(vec, "tok:database", 2.5f);
        }
        if (normalized.matches(".*(ssh|brute\\s*force|password\\s*crack|failed\\s*login|credential\\s*stuff).*")) {
            addFeature(vec, "sig:bruteforce", 4.5f);
            addFeature(vec, "tok:brute", 3.0f);
            addFeature(vec, "tok:ssh", 3.0f);
        }

        double norm = 0.0;
        for (float v : vec) {
            norm += (double) v * v;
        }
        if (norm > 0.0) {
            float inv = (float) (1.0 / Math.sqrt(norm));
            for (int i = 0; i < vec.length; i++) {
                vec[i] *= inv;
            }
        }
        return vec;
    }

    private void addFeature(float[] vec, String feature, float weight) {
        byte[] bytes = feature.getBytes(StandardCharsets.UTF_8);
        int h = 0x811c9dc5;
        for (byte b : bytes) {
            h ^= (b & 0xff);
            h *= 0x01000193;
        }
        int idx = Math.floorMod(h, vectorDim);
        float sign = ((h >>> 31) == 0) ? 1.0f : -1.0f;
        vec[idx] += sign * weight;
    }
}

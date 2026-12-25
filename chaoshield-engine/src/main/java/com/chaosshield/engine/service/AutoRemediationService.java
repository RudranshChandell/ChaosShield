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
public class AutoRemediationService {

    private static final Logger log = LoggerFactory.getLogger(AutoRemediationService.class);

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final String baseUrl;
    private final String model;
    private final Duration requestTimeout;
    private final boolean enabled;

    public AutoRemediationService(
            @Value("${chaosshield.ollama.base-url:http://localhost:11434}") String baseUrl,
            @Value("${chaosshield.ollama.remediation-model:llama3}") String model,
            @Value("${chaosshield.ollama.connect-timeout-seconds:5}") long connectTimeoutSeconds,
            @Value("${chaosshield.ollama.request-timeout-seconds:30}") long requestTimeoutSeconds,
            @Value("${chaosshield.remediation.enabled:true}") boolean enabled) {
        this.baseUrl = baseUrl.replaceAll("/+$", "");
        this.model = model;
        this.requestTimeout = Duration.ofSeconds(requestTimeoutSeconds);
        this.enabled = enabled;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(connectTimeoutSeconds))
                .build();
    }

    public String generateFixSnippet(String attackType, String userPayload) {
        if (!enabled) {
            return "// Automated remediation is disabled (chaosshield.remediation.enabled=false)";
        }

        try {
            String systemPrompt = "You are a senior Application Security AI. "
                    + "A threat was just blocked. Generate a concise Spring Security filter or rule to patch it.\n"
                    + "Attack Type: " + attackType + "\n"
                    + "Payload: " + userPayload;

            Map<String, Object> requestBody = new HashMap<>();
            requestBody.put("model", model);
            requestBody.put("prompt", systemPrompt);
            requestBody.put("stream", false);

            String jsonPayload = objectMapper.writeValueAsString(requestBody);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/generate"))
                    .header("Content-Type", "application/json")
                    .timeout(requestTimeout)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                JsonNode root = objectMapper.readTree(response.body());
                JsonNode responseNode = root.get("response");
                if (responseNode != null && !responseNode.isNull()) {
                    return responseNode.asText();
                }
                return "// Ollama response did not contain a 'response' field";
            }

            log.warn("Ollama remediation request failed with HTTP status {}", response.statusCode());
            return "// Error generating patch. Ollama status: " + response.statusCode();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("Remediation patch generation interrupted");
            return "// Remediation patch generation interrupted";
        } catch (Exception e) {
            log.warn("Exception generating remediation patch: {}", e.getMessage());
            return "// Exception generating remediation patch: " + e.getMessage();
        }
    }
}

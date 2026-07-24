package com.chaosshield.engine.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.Map;

@Service
public class AutoRemediationService {

    private final HttpClient httpClient = HttpClient.newHttpClient();
    private final ObjectMapper objectMapper = new ObjectMapper();

    public String generateFixSnippet(String attackType, String userPayload) {
        try {
            String systemPrompt = "You are a senior Application Security AI. "
                    + "A threat was just blocked. Generate a concise Spring Security filter or rule to patch it.\n"
                    + "Attack Type: " + attackType + "\n"
                    + "Payload: " + userPayload;

            Map<String, Object> requestBody = new HashMap<>();
            requestBody.put("model", "llama3"); // Change to "codellama" or "llama3.2" if preferred
            requestBody.put("prompt", systemPrompt);
            requestBody.put("stream", false);

            String jsonPayload = objectMapper.writeValueAsString(requestBody);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("http://localhost:11434/api/generate"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                JsonNode root = objectMapper.readTree(response.body());
                return root.get("response").asText();
            } else {
                return "// Error generating patch. Ollama status: " + response.statusCode();
            }
        } catch (Exception e) {
            return "// Exception generating remediation patch: " + e.getMessage();
        }
    }
}
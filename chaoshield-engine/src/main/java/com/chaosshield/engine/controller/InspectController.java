package com.chaosshield.engine.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Sample protected endpoint that passes through ThreatDefenseFilter.
 * Malicious payloads are intercepted with HTTP 403 JSON before reaching this handler.
 */
@RestController
public class InspectController {

    @GetMapping("/api/inspect")
    public Map<String, Object> inspect(@RequestParam(value = "prompt", defaultValue = "") String prompt) {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("status", 200);
        res.put("decision", "ALLOWED");
        res.put("message", "Request passed ThreatDefenseFilter and reached the protected endpoint.");
        res.put("prompt", prompt);
        res.put("timestamp", Instant.now().toString());
        return res;
    }
}

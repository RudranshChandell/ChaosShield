package com.chaosshield.engine.controller;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@RestController
@RequestMapping("/api/threats")
public class ThreatController {

    private final ThreatSearchService threatSearchService;
    private final AutomatedDefenseService automatedDefenseService;

    public ThreatController(ThreatSearchService threatSearchService, AutomatedDefenseService automatedDefenseService) {
        this.threatSearchService = threatSearchService;
        this.automatedDefenseService = automatedDefenseService;
    }

    @GetMapping("/search")
    public List<String> searchThreatPatterns(
            @RequestParam(value = "type", defaultValue = "DATA_EXFILTRATION") String type) {
        if (type == null || type.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Query parameter 'type' must not be blank");
        }
        return threatSearchService.scanNeighborhood(type);
    }

    @GetMapping("/evaluate")
    public ThreatEvaluationResult evaluateIncomingRequest(@RequestParam(value = "prompt") String prompt) {
        if (prompt == null || prompt.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Query parameter 'prompt' must not be blank");
        }
        return threatSearchService.analyzeAndDecide(prompt, automatedDefenseService);
    }
}

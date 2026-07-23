package com.chaosshield.engine.controller;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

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

    // 1. Existing endpoint: Returns top 3 KNN matches in list format
    @GetMapping("/search")
    public List<String> searchThreatPatterns(@RequestParam(value = "type", defaultValue = "DATA_EXFILTRATION") String type) {
        return threatSearchService.scanNeighborhood(type);
    }

    // 2. New Defense endpoint: Evaluates nearest KNN score and triggers automated action
    @GetMapping("/evaluate")
    public ThreatEvaluationResult evaluateIncomingRequest(@RequestParam(value = "prompt") String prompt) {
        return threatSearchService.analyzeAndDecide(prompt, automatedDefenseService);
    }
}
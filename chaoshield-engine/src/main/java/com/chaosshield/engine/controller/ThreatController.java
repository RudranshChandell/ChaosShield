package com.chaosshield.engine.controller;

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

    public ThreatController(ThreatSearchService threatSearchService) {
        this.threatSearchService = threatSearchService;
    }

    @GetMapping("/search")
    public List<String> searchThreatPatterns(@RequestParam(value = "type", defaultValue = "DATA_EXFILTRATION") String type) {
        return threatSearchService.scanNeighborhood(type);
    }
}
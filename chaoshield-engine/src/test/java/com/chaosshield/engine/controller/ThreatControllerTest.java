package com.chaosshield.engine.controller;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ThreatControllerTest {

    @Test
    void rejectsBlankPromptOnEvaluate() {
        ThreatController controller = new ThreatController(
                mock(ThreatSearchService.class),
                mock(AutomatedDefenseService.class)
        );

        ResponseStatusException ex = assertThrows(
                ResponseStatusException.class,
                () -> controller.evaluateIncomingRequest("   ")
        );
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
    }

    @Test
    void rejectsBlankTypeOnSearch() {
        ThreatController controller = new ThreatController(
                mock(ThreatSearchService.class),
                mock(AutomatedDefenseService.class)
        );

        ResponseStatusException ex = assertThrows(
                ResponseStatusException.class,
                () -> controller.searchThreatPatterns("")
        );
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatusCode());
    }

    @Test
    void delegatesValidRequestsToSearchService() {
        ThreatSearchService searchService = mock(ThreatSearchService.class);
        AutomatedDefenseService defenseService = mock(AutomatedDefenseService.class);
        ThreatEvaluationResult expected = new ThreatEvaluationResult(DefenseAction.ALLOW_TRAFFIC, 0.8, "None", "ok", null);

        when(searchService.scanNeighborhood("SQL_INJECTION")).thenReturn(List.of("match"));
        when(searchService.analyzeAndDecide("hello", defenseService)).thenReturn(expected);

        ThreatController controller = new ThreatController(searchService, defenseService);

        assertEquals(List.of("match"), controller.searchThreatPatterns("SQL_INJECTION"));
        assertEquals(expected, controller.evaluateIncomingRequest("hello"));
    }
}

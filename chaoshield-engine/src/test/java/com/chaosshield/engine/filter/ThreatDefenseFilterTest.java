package com.chaosshield.engine.filter;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ThreatDefenseFilterTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void skipsInternalAndActuatorEndpoints() throws Exception {
        ThreatSearchService searchService = mock(ThreatSearchService.class);
        AutomatedDefenseService defenseService = mock(AutomatedDefenseService.class);
        ThreatDefenseFilter filter = new ThreatDefenseFilter(searchService, defenseService);

        for (String uri : new String[]{"/api/threats/evaluate", "/actuator/health", "/actuator/health/liveness", "/error"}) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", uri);
            request.setQueryString("prompt=malicious");
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();

            filter.doFilter(request, response, chain);
            assertNotNull(chain.getRequest());
        }

        verifyNoInteractions(searchService, defenseService);
    }

    @Test
    void returnsValidJson403WhenThreatContainsSpecialCharacters() throws Exception {
        ThreatSearchService searchService = mock(ThreatSearchService.class);
        AutomatedDefenseService defenseService = mock(AutomatedDefenseService.class);
        ThreatDefenseFilter filter = new ThreatDefenseFilter(searchService, defenseService);

        String attackType = "SQL \"quoted\" \\\\ injection";
        String message = "Blocked payload \"drop table\";\nline2";
        when(searchService.analyzeAndDecide("bad input", defenseService))
                .thenReturn(new ThreatEvaluationResult(DefenseAction.BLOCK_IMMEDIATELY, 0.12, attackType, message, null));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.setParameter("prompt", "bad input");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(403, response.getStatus());
        assertNull(chain.getRequest());
        JsonNode json = objectMapper.readTree(response.getContentAsString());
        assertEquals(403, json.get("status").asInt());
        assertEquals("Forbidden", json.get("error").asText());
        assertEquals(attackType, json.get("attackType").asText());
        assertEquals(message, json.get("message").asText());
        assertEquals(0.12, json.get("score").asDouble());
    }

    @Test
    void allowsSafeTrafficThroughFilterChain() throws Exception {
        ThreatSearchService searchService = mock(ThreatSearchService.class);
        AutomatedDefenseService defenseService = mock(AutomatedDefenseService.class);
        ThreatDefenseFilter filter = new ThreatDefenseFilter(searchService, defenseService);

        when(searchService.analyzeAndDecide("hello", defenseService))
                .thenReturn(new ThreatEvaluationResult(DefenseAction.ALLOW_TRAFFIC, 0.90, "None", "Allowed", null));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.setParameter("prompt", "hello");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(200, response.getStatus());
        assertNotNull(chain.getRequest());
    }
}

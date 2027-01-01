package com.chaosshield.engine.filter;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class ThreatDefenseFilter extends OncePerRequestFilter {

    private final ThreatSearchService searchService;
    private final AutomatedDefenseService defenseService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public ThreatDefenseFilter(ThreatSearchService searchService, AutomatedDefenseService defenseService) {
        this.searchService = searchService;
        this.defenseService = defenseService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            filterChain.doFilter(request, response);
            return;
        }

        String path = normalizePath(request);
        if (shouldSkipFiltering(path)) {
            filterChain.doFilter(request, response);
            return;
        }

        String payloadToEvaluate = request.getParameter("prompt");
        if (payloadToEvaluate == null || payloadToEvaluate.trim().isEmpty()) {
            payloadToEvaluate = request.getQueryString();
        }

        if (payloadToEvaluate != null && !payloadToEvaluate.trim().isEmpty()) {
            ThreatEvaluationResult result = searchService.analyzeAndDecide(payloadToEvaluate, defenseService);

            if (result.getAction() == ThreatEvaluationResult.DefenseAction.BLOCK_IMMEDIATELY) {
                response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                response.setContentType("application/json");
                response.setCharacterEncoding(StandardCharsets.UTF_8.name());

                Map<String, Object> body = new LinkedHashMap<>();
                body.put("status", HttpServletResponse.SC_FORBIDDEN);
                body.put("error", "Forbidden");
                body.put("message", result.getMessage());
                body.put("attackType", result.getMatchedAttackType());
                body.put("score", result.getLowestScore());

                objectMapper.writeValue(response.getWriter(), body);
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private String normalizePath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String contextPath = request.getContextPath();
        if (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath)) {
            return uri.substring(contextPath.length());
        }
        return uri;
    }

    private boolean shouldSkipFiltering(String path) {
        return path.equals("/api/threats")
                || path.startsWith("/api/threats/")
                || path.equals("/actuator")
                || path.startsWith("/actuator/")
                || path.equals("/error");
    }
}

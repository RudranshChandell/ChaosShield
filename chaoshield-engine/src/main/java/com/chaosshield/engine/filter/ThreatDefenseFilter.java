package com.chaosshield.engine.filter;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.service.AutomatedDefenseService;
import com.chaosshield.engine.service.ThreatSearchService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class ThreatDefenseFilter extends OncePerRequestFilter {

    private final ThreatSearchService searchService;
    private final AutomatedDefenseService defenseService;

    public ThreatDefenseFilter(ThreatSearchService searchService, AutomatedDefenseService defenseService) {
        this.searchService = searchService;
        this.defenseService = defenseService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        // 1. Skip filtering internal evaluation endpoints to avoid infinite loops
        String requestURI = request.getRequestURI();
        if (requestURI.contains("/api/threats/")) {
            filterChain.doFilter(request, response);
            return;
        }

        // 2. Extract potential input payload (from query string or custom security header)
        String payloadToEvaluate = request.getParameter("prompt");
        if (payloadToEvaluate == null || payloadToEvaluate.trim().isEmpty()) {
            payloadToEvaluate = request.getQueryString(); // inspect full URL query string
        }

        // 3. Evaluate threat via Ollama -> Redis KNN if a payload exists
        if (payloadToEvaluate != null && !payloadToEvaluate.trim().isEmpty()) {
            ThreatEvaluationResult result = searchService.analyzeAndDecide(payloadToEvaluate, defenseService);

            // 🛑 4. HARD BLOCK: Drop request if critical threat detected
            if (result.getAction() == ThreatEvaluationResult.DefenseAction.BLOCK_IMMEDIATELY) {
                response.setStatus(HttpServletResponse.SC_FORBIDDEN); // HTTP 403
                response.setContentType("application/json");
                response.getWriter().write("""
                    {
                        "status": 403,
                        "error": "Forbidden",
                        "message": "%s",
                        "attackType": "%s"
                    }
                    """.formatted(result.getMessage(), result.getMatchedAttackType()));

                // ⛔ Terminate request execution here!
                return;
            }
        }

        // ✅ 5. Traffic is safe: Allow request through to Controller
        filterChain.doFilter(request, response);
    }
}
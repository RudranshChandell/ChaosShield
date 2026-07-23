package com.chaosshield.engine.service;

import com.chaosshield.engine.model.ThreatEvaluationResult;
import com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction;
import org.springframework.stereotype.Service;

@Service
public class AutomatedDefenseService {

    // Threshold definitions (Cosine Distance)
    private static final double BLOCK_THRESHOLD = 0.38; // Below this = Block
    private static final double AUDIT_THRESHOLD = 0.50; // Between 0.38 and 0.50 = Flag

    public ThreatEvaluationResult evaluateThreatScore(double topScore, String attackType) {

        if (topScore <= BLOCK_THRESHOLD) {
            // 🛑 CRITICAL THREAT MATCH
            triggerFirewallBlock(attackType, topScore);
            return new ThreatEvaluationResult(
                    DefenseAction.BLOCK_IMMEDIATELY,
                    topScore,
                    attackType,
                    "🛑 [AUTOMATED BLOCK] Traffic matched known attack vector '" + attackType + "' with distance score " + topScore
            );
        } else if (topScore <= AUDIT_THRESHOLD) {
            // ⚠️ SUSPICIOUS PATTERN
            triggerAuditLog(attackType, topScore);
            return new ThreatEvaluationResult(
                    DefenseAction.FLAG_FOR_AUDIT,
                    topScore,
                    attackType,
                    "⚠️ [FLAGGED FOR AUDIT] Traffic exhibits similar traits to '" + attackType + "' with distance score " + topScore
            );
        } else {
            // ✅ SAFE TRAFFIC
            return new ThreatEvaluationResult(
                    DefenseAction.ALLOW_TRAFFIC,
                    topScore,
                    attackType,
                    "✅ [TRAFFIC ALLOWED] No similar threat clusters detected. Score: " + topScore
            );
        }
    }

    private void triggerFirewallBlock(String attackType, double score) {
        System.err.println("🚨 [FIREWALL ACTION] Executing automated mitigation rules for: " + attackType + " (Score: " + score + ")");
        // Here you would connect your IP blocking, token revocation, or firewall filter logic
    }

    private void triggerAuditLog(String attackType, double score) {
        System.out.println("📋 [SECURITY AUDIT] Logged suspicious event pattern matching: " + attackType);
    }
}
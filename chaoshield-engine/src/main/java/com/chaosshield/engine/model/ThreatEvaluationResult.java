package com.chaosshield.engine.model;

public class ThreatEvaluationResult {

    public enum DefenseAction {
        BLOCK_IMMEDIATELY,
        FLAG_FOR_AUDIT,
        ALLOW_TRAFFIC
    }

    private final DefenseAction action;
    private final double lowestScore;
    private final String matchedAttackType;
    private final String message;

    public ThreatEvaluationResult(DefenseAction action, double lowestScore, String matchedAttackType, String message) {
        this.action = action;
        this.lowestScore = lowestScore;
        this.matchedAttackType = matchedAttackType;
        this.message = message;
    }

    public DefenseAction getAction() { return action; }
    public double getLowestScore() { return lowestScore; }
    public String getMatchedAttackType() { return matchedAttackType; }
    public String getMessage() { return message; }
}
package com.chaosshield.engine.service;

import com.chaosshield.engine.model.ThreatEvaluationResult.DefenseAction;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

@Service
public class InMemoryThreatStore {

    private static final int MAX_EVENTS = 40;

    public record ThreatSignature(String id, String attackType, String source, float[] vector) {}

    public record MatchResult(ThreatSignature signature, double cosineDistance) {}

    public record ThreatEventRecord(
            String timestamp,
            String payload,
            DefenseAction action,
            double score,
            String matchedAttackType,
            String vectorBackend
    ) {}

    private final List<ThreatSignature> signatures = new CopyOnWriteArrayList<>();
    private final Deque<ThreatEventRecord> recentEvents = new ArrayDeque<>();

    public void save(String id, String attackType, String source, float[] vector) {
        signatures.removeIf(s -> s.id().equals(id));
        signatures.add(new ThreatSignature(id, attackType, source, vector));
    }

    public List<MatchResult> searchTopK(float[] queryVector, int topK) {
        if (signatures.isEmpty() || queryVector == null || queryVector.length == 0) {
            return List.of();
        }
        return signatures.stream()
                .map(sig -> new MatchResult(sig, cosineDistance(queryVector, sig.vector())))
                .sorted(Comparator.comparingDouble(MatchResult::cosineDistance))
                .limit(Math.max(1, topK))
                .toList();
    }

    public List<Map<String, Object>> listSignatures() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ThreatSignature s : signatures) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", s.id());
            m.put("attackType", s.attackType());
            m.put("source", s.source());
            m.put("dimensions", s.vector() != null ? s.vector().length : 0);
            out.add(m);
        }
        return out;
    }

    public int countSignatures() {
        return signatures.size();
    }

    public void recordEvent(String payload, DefenseAction action, double score, String matchedAttackType, String vectorBackend) {
        String truncated = payload == null ? "" : (payload.length() > 140 ? payload.substring(0, 140) + "..." : payload);
        ThreatEventRecord record = new ThreatEventRecord(
                Instant.now().toString(),
                truncated,
                action,
                Math.round(score * 10000.0) / 10000.0,
                matchedAttackType,
                vectorBackend
        );
        synchronized (recentEvents) {
            recentEvents.addFirst(record);
            while (recentEvents.size() > MAX_EVENTS) {
                recentEvents.removeLast();
            }
        }
    }

    public List<ThreatEventRecord> getRecentEvents() {
        synchronized (recentEvents) {
            return new ArrayList<>(recentEvents);
        }
    }

    static double cosineDistance(float[] a, float[] b) {
        if (a == null || b == null || a.length == 0 || b.length == 0) {
            return 1.0;
        }
        int len = Math.min(a.length, b.length);
        double dot = 0.0;
        double normA = 0.0;
        double normB = 0.0;
        for (int i = 0; i < len; i++) {
            dot += (double) a[i] * b[i];
            normA += (double) a[i] * a[i];
            normB += (double) b[i] * b[i];
        }
        if (normA == 0.0 || normB == 0.0) {
            return 1.0;
        }
        double cosineSimilarity = dot / (Math.sqrt(normA) * Math.sqrt(normB));
        return Math.max(0.0, Math.min(2.0, 1.0 - cosineSimilarity));
    }
}

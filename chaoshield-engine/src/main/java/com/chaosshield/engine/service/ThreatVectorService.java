package com.chaosshield.engine.service;

import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

@Service
public class ThreatVectorService {

    private final StringRedisTemplate redisTemplate;
    private final OllamaEmbeddingService embeddingService;

    public ThreatVectorService(StringRedisTemplate redisTemplate, OllamaEmbeddingService embeddingService) {
        this.redisTemplate = redisTemplate;
        this.embeddingService = embeddingService;
    }

    /**
     * Converts a threat description into a 768D AI vector
     * and saves it into Redis.
     */
    public void convertAndSaveThreat(String eventId, String attackType) {
        // 1. Generate real 768D coordinates using Ollama
        float[] coordinates = embeddingService.getEmbedding(attackType);

        // 2. Convert float array into bytes (768 * 4 bytes)
        byte[] vectorBytes = new byte[coordinates.length * 4];
        ByteBuffer.wrap(vectorBytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer().put(coordinates);

        // 3. Save to Redis
        String redisKey = "SecurityEvent:" + eventId;

        redisTemplate.execute((RedisCallback<Object>) connection -> {
            byte[] keyBytes = redisKey.getBytes();

            // Save text field
            connection.hashCommands().hSet(keyBytes, "attackType".getBytes(), attackType.getBytes());

            // Save 768D AI vector
            connection.hashCommands().hSet(keyBytes, "threat_vector".getBytes(), vectorBytes);

            return null;
        });

        System.out.println("🚀 [AI INDEX] Threat " + eventId + " converted to 768D vector & saved!");
    }
}
package com.chaosshield.engine.service;

import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;

@Service
public class ThreatVectorService {

    private final StringRedisTemplate redisTemplate;

    public ThreatVectorService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    /**
     * Converts a text attack type into a mock 4D coordinate map
     * and saves it into our Redis AI Vector Index.
     */
    public void convertAndSaveThreat(String eventId, String attackType) {
        // 1. Assign coordinates based on the type of attack (4 Dimensions)
        float[] coordinates = switch (attackType) {
            case "DATA_EXFILTRATION" -> new float[]{0.9f, 0.1f, 0.0f, 0.2f};
            case "BRUTE_FORCE"      -> new float[]{0.1f, 0.8f, 0.4f, 0.0f};
            case "PRIVILEGE_ESCALATION" -> new float[]{0.3f, 0.3f, 0.9f, 0.1f};
            default                 -> new float[]{0.0f, 0.0f, 0.0f, 1.0f};
        };

        // 2. Convert the float array into a raw byte array (Redis requires this format)
        byte[] vectorBytes = new byte[coordinates.length * 4];
        ByteBuffer.wrap(vectorBytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer().put(coordinates);

        // 3. Build the data package for Redis
        String redisKey = "SecurityEvent:" + eventId;

        redisTemplate.execute((RedisCallback<Object>) connection -> {
            byte[] keyBytes = redisKey.getBytes();

            // Save standard text field for filtering
            connection.hashCommands().hSet(keyBytes, "attackType".getBytes(), attackType.getBytes());

            // Save the raw AI vector coordinates
            connection.hashCommands().hSet(keyBytes, "threat_vector".getBytes(), vectorBytes);

            return null;
        });

        System.out.println("🚀 Threat " + eventId + " mapped to spatial coordinates and saved to AI Index!");
    }
}
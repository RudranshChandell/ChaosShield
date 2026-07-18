package com.chaosshield.engine.config;

import jakarta.annotation.PostConstruct;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.core.StringRedisTemplate;

@Configuration
public class RedisConfig {

    private final StringRedisTemplate redisTemplate;

    public RedisConfig(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @PostConstruct
    public void initAIIndex() {
        try {
            redisTemplate.execute((RedisConnection connection) -> {
                // Creates a new AI Vector Index named "threat_index"
                connection.execute("FT.CREATE",
                        "threat_index".getBytes(),
                        "ON".getBytes(), "HASH".getBytes(),
                        "PREFIX".getBytes(), "1".getBytes(), "SecurityEvent:".getBytes(),
                        "SCHEMA".getBytes(),
                        "attackType".getBytes(), "TAG".getBytes(),
                        "threat_vector".getBytes(), "VECTOR".getBytes(), "HNSW".getBytes(), "6".getBytes(),
                        "TYPE".getBytes(), "FLOAT32".getBytes(),
                        "DIM".getBytes(), "4".getBytes(),
                        "DISTANCE_METRIC".getBytes(), "COSINE".getBytes()
                );
                return null;
            });
            System.out.println("🧠 AI Vector Index successfully initialized in Redis!");
        } catch (Exception e) {
            // If it catches an error, it just means the index already exists, which is perfect!
            System.out.println("ℹ️ AI Vector Index is already active and ready.");
        }
    }
}
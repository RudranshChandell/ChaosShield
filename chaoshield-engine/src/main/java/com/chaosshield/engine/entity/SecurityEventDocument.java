package com.chaosshield.engine.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.redis.core.RedisHash;

// Tells Spring to save this data into a Redis folder named "SecurityEvent"
@RedisHash("SecurityEvent")
public record SecurityEventDocument(
        @Id String id,
        String timestamp,
        String attackType,
        String containerId,
        String destinationIp,
        long bytesTransferred
) {}
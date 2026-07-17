package com.chaosshield.engine.model;

public record ContainerSecurityEvent(
        String eventId,
        String timestamp,
        String attackType,
        String containerId,
        String sourceIp,
        String destinationIp,
        long bytesTransferred
) {}
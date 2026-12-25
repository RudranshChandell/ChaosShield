package com.chaosshield.engine.config;

import com.chaosshield.engine.service.ThreatVectorService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConditionalOnProperty(name = "chaosshield.seed.enabled", havingValue = "true", matchIfMissing = false)
public class DataSeeder {

    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);

    @Bean
    CommandLineRunner initDatabase(ThreatVectorService vectorService) {
        return args -> {
            log.info("Seeding initial AI threat vectors...");

            vectorService.convertAndSaveThreat("101", "Unauthorized SQL injection attempt on user login");
            vectorService.convertAndSaveThreat("102", "Exfiltrating sensitive customer database files via HTTP");
            vectorService.convertAndSaveThreat("103", "Brute force password cracking on admin SSH port");

            log.info("Initial threat vectors seeded successfully");
        };
    }
}

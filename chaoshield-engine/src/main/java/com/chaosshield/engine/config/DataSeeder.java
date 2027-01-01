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
            log.info("Seeding baseline AI threat vectors...");

            vectorService.convertAndSaveThreat("101", "Unauthorized SQL injection attempt on user login SELECT UNION DROP TABLE", "seed");
            vectorService.convertAndSaveThreat("102", "Exfiltrating sensitive customer database dump files via HTTP curl", "seed");
            vectorService.convertAndSaveThreat("103", "Brute force password cracking on admin SSH port failed login", "seed");
            vectorService.convertAndSaveThreat("104", "Cross-site scripting XSS script tag document.cookie injection payload", "seed");
            vectorService.convertAndSaveThreat("105", "OS command injection shell execution via semicolon cat /etc/passwd", "seed");
            vectorService.convertAndSaveThreat("106", "Directory path traversal reading /etc/passwd via dot dot slash", "seed");

            log.info("Baseline threat vectors seeded successfully");
        };
    }
}

package com.phishing.PhishingDetector;

import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

@Service
public class PhishingService {

    private final ScanHistoryRepository scanHistoryRepository;

    public PhishingService(ScanHistoryRepository scanHistoryRepository) {
        this.scanHistoryRepository = scanHistoryRepository;
    }

    public AnalysisResult analyze(String url) {

        int score = 0;
        List<String> reasons = new ArrayList<>();

        String lowerUrl = url.toLowerCase();

        // 1. HTTP check
        if (lowerUrl.startsWith("http://")) {
            score++;
            reasons.add("Website does not use HTTPS.");
        }

        // 2. @ symbol
        if (url.contains("@")) {
            score += 2;
            reasons.add("URL contains @ symbol.");
        }

        // 3. URL length
        if (url.length() > 75) {
            score++;
            reasons.add("URL is unusually long.");
        }

        // 4. Suspicious words
        String[] suspiciousWords = {
                "login",
                "verify",
                "secure",
                "account",
                "update",
                "bank",
                "password"
        };

        for (String word : suspiciousWords) {
            if (lowerUrl.contains(word)) {
                score++;
                reasons.add("Suspicious keyword found: " + word);
            }
        }

        // 5. Too many hyphens
        long hyphenCount = url.chars()
                .filter(ch -> ch == '-')
                .count();

        if (hyphenCount >= 3) {
            score++;
            reasons.add("URL contains many hyphens.");
        }

        // 6. IP address instead of domain name
        try {
            URI uri = new URI(url);
            String host = uri.getHost();

            if (host != null && isIpAddress(host)) {
                score += 2;
                reasons.add("URL uses an IP address instead of a domain name.");
            }

            // 7. Subdomain check
            if (host != null) {
                String[] parts = host.split("\\.");

                if (parts.length > 4) {
                    score++;
                    reasons.add("URL contains many subdomains.");
                }
            }

        } catch (Exception e) {
            score += 2;
            reasons.add("URL format is invalid or unusual.");
        }

        String riskLevel;

        if (score >= 6) {
            riskLevel = "High Risk";
        } else if (score >= 3) {
            riskLevel = "Suspicious";
        } else {
            riskLevel = "Low Risk";
        }

        // Save scan result to database
        ScanHistory history = new ScanHistory(url, score, riskLevel);

        scanHistoryRepository.save(history);

        return new AnalysisResult(score, riskLevel, reasons);
    }

    private boolean isIpAddress(String host) {

        String ipRegex = "^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}"
                + "(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$";

        return Pattern.matches(ipRegex, host);
    }

    public static class AnalysisResult {

        private final int score;
        private final String riskLevel;
        private final List<String> reasons;

        public AnalysisResult(
                int score,
                String riskLevel,
                List<String> reasons) {

            this.score = score;
            this.riskLevel = riskLevel;
            this.reasons = reasons;
        }

        public int getScore() {
            return score;
        }

        public String getRiskLevel() {
            return riskLevel;
        }

        public List<String> getReasons() {
            return reasons;
        }
    }
}
package com.phishing.PhishingDetector;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;

import java.time.LocalDateTime;

@Entity
public class ScanHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String url;
    private int score;
    private String riskLevel;
    private LocalDateTime scannedAt;

    public ScanHistory() {
    }

    public ScanHistory(String url, int score, String riskLevel) {
        this.url = url;
        this.score = score;
        this.riskLevel = riskLevel;
        this.scannedAt = LocalDateTime.now();
    }

    public Long getId() {
        return id;
    }

    public String getUrl() {
        return url;
    }

    public int getScore() {
        return score;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public LocalDateTime getScannedAt() {
        return scannedAt;
    }
}
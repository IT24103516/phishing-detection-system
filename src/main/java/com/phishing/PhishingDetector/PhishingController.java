package com.phishing.PhishingDetector;

import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@Controller
public class PhishingController {

    private final PhishingService phishingService;
    private final ScanHistoryRepository scanHistoryRepository;

    public PhishingController(
            PhishingService phishingService,
            ScanHistoryRepository scanHistoryRepository) {
        this.phishingService = phishingService;
        this.scanHistoryRepository = scanHistoryRepository;
    }

    @GetMapping("/")
    public String home(Model model) {
        addDashboardData(model);
        return "index";
    }

    @PostMapping("/check")
    public String checkUrl(
            @RequestParam String url,
            Model model) {

        PhishingService.AnalysisResult result = phishingService.analyze(url);

        if (!result.isValid()) {
            model.addAttribute("error", result.getReasons().get(0));
            model.addAttribute("url", url);
            addDashboardData(model);
            return "index";
        }

        model.addAttribute("url", url);
        model.addAttribute("score", result.getScore());
        model.addAttribute("riskPercentage", result.getRiskPercentage());
        model.addAttribute("result", result.getRiskLevel());
        model.addAttribute("reasons", result.getReasons());

        addDashboardData(model);
        return "index";
    }

    @GetMapping("/history")
    public String history(Model model) {
        List<ScanHistory> history = scanHistoryRepository.findAllByOrderByScannedAtDesc();

        long totalScans = history.size();
        long highRisk = history.stream().filter(s -> "High Risk".equals(s.getRiskLevel())).count();
        long suspicious = history.stream().filter(s -> "Suspicious".equals(s.getRiskLevel())).count();
        long lowRisk = history.stream().filter(s -> "Low Risk".equals(s.getRiskLevel())).count();
        double avgScore = totalScans > 0 
                ? history.stream().mapToInt(ScanHistory::getScore).average().orElse(0.0) 
                : 0.0;

        model.addAttribute("history", history);
        model.addAttribute("totalScans", totalScans);
        model.addAttribute("highRisk", highRisk);
        model.addAttribute("suspicious", suspicious);
        model.addAttribute("lowRisk", lowRisk);
        model.addAttribute("avgScore", String.format("%.1f", avgScore));

        return "history";
    }

    @PostMapping("/history/clear")
    public String clearHistory() {
        scanHistoryRepository.deleteAll();
        return "redirect:/history";
    }

    @PostMapping("/history/delete/{id}")
    public String deleteHistory(@PathVariable Long id) {
        scanHistoryRepository.deleteById(id);
        return "redirect:/history";
    }

    @PostMapping("/history/delete-batch")
    public String deleteBatchHistory(@RequestParam List<Long> ids) {
        if (ids != null && !ids.isEmpty()) {
            scanHistoryRepository.deleteAllById(ids);
        }
        return "redirect:/history";
    }

    // --- REST API Endpoints for interactive UI features ---

    @PostMapping("/api/check")
    @ResponseBody
    public ResponseEntity<PhishingService.AnalysisResult> apiCheckUrl(@RequestBody Map<String, String> body) {
        String url = body.get("url");
        PhishingService.AnalysisResult result = phishingService.analyze(url);
        return ResponseEntity.ok(result);
    }

    @GetMapping("/api/history")
    @ResponseBody
    public ResponseEntity<List<ScanHistory>> apiGetHistory() {
        return ResponseEntity.ok(scanHistoryRepository.findAllByOrderByScannedAtDesc());
    }

    private void addDashboardData(Model model) {
        List<ScanHistory> history = scanHistoryRepository.findAllByOrderByScannedAtDesc();

        long totalScans = history.size();
        long highRisk = history.stream().filter(scan -> "High Risk".equals(scan.getRiskLevel())).count();
        long suspicious = history.stream().filter(scan -> "Suspicious".equals(scan.getRiskLevel())).count();
        long lowRisk = history.stream().filter(scan -> "Low Risk".equals(scan.getRiskLevel())).count();

        List<ScanHistory> recentScans = scanHistoryRepository.findTop5ByOrderByScannedAtDesc();

        model.addAttribute("totalScans", totalScans);
        model.addAttribute("highRisk", highRisk);
        model.addAttribute("suspicious", suspicious);
        model.addAttribute("lowRisk", lowRisk);
        model.addAttribute("recentScans", recentScans);
    }
}
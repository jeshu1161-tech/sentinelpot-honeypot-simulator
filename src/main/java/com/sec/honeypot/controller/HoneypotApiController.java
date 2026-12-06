package com.sec.honeypot.controller;

import com.sec.honeypot.model.*;
import com.sec.honeypot.repository.*;
import com.sec.honeypot.service.DashboardService;
import com.sec.honeypot.service.ReportExportService;
import com.sec.honeypot.service.SseBroadcaster;
import com.sec.honeypot.service.ThreatIngestionService;
import com.sec.honeypot.simulator.SimulationEngine;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class HoneypotApiController {

    private final DashboardService dashboardService;
    private final SimulationEngine simulationEngine;
    private final HoneypotNodeRepository nodeRepository;
    private final AttackEventRepository eventRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final SecurityAlertRepository alertRepository;
    private final ThreatIngestionService ingestionService;
    private final SseBroadcaster sseBroadcaster;
    private final ReportExportService reportExportService;

    public HoneypotApiController(
            DashboardService dashboardService,
            SimulationEngine simulationEngine,
            HoneypotNodeRepository nodeRepository,
            AttackEventRepository eventRepository,
            BlockedIpRepository blockedIpRepository,
            SecurityAlertRepository alertRepository,
            ThreatIngestionService ingestionService,
            SseBroadcaster sseBroadcaster,
            ReportExportService reportExportService) {
        this.dashboardService = dashboardService;
        this.simulationEngine = simulationEngine;
        this.nodeRepository = nodeRepository;
        this.eventRepository = eventRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.alertRepository = alertRepository;
        this.ingestionService = ingestionService;
        this.sseBroadcaster = sseBroadcaster;
        this.reportExportService = reportExportService;
    }

    @GetMapping("/dashboard")
    public Map<String, Object> getDashboard() {
        return dashboardService.getDashboardSnapshot();
    }

    @GetMapping(value = "/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamEvents() {
        return sseBroadcaster.register();
    }

    @PostMapping("/sim/start")
    public Map<String, Object> startSimulation() {
        simulationEngine.start();
        return simulationEngine.getStatus();
    }

    @PostMapping("/sim/pause")
    public Map<String, Object> pauseSimulation() {
        simulationEngine.pause();
        return simulationEngine.getStatus();
    }

    @PostMapping("/sim/reset")
    public Map<String, Object> resetSimulation() {
        simulationEngine.resetData();
        return simulationEngine.getStatus();
    }

    @PostMapping("/sim/config")
    public Map<String, Object> configureSimulation(@RequestBody Map<String, Object> body) {
        if (body.containsKey("intensity")) {
            simulationEngine.setIntensity(((Number) body.get("intensity")).intValue());
        }
        if (body.containsKey("preset")) {
            simulationEngine.setPreset(ScenarioPreset.valueOf(String.valueOf(body.get("preset"))));
        }
        return simulationEngine.getStatus();
    }

    @PostMapping("/sim/inject")
    public AttackEvent injectAttack(@RequestBody Map<String, String> body) {
        String sourceIp = body.getOrDefault("sourceIp", "203.0.113.99");
        String nodeCode = body.getOrDefault("nodeCode", "WEB-01");
        String payload = body.getOrDefault("payload", "POST /login?user=admin' OR 1=1 --");
        return simulationEngine.injectManualAttack(sourceIp, nodeCode, payload);
    }

    @PostMapping("/nodes/{nodeCode}/toggle")
    public HoneypotNode toggleNode(@PathVariable String nodeCode) {
        HoneypotNode node = nodeRepository.findByNodeCode(nodeCode)
                .orElseThrow(() -> new IllegalArgumentException("Node not found: " + nodeCode));
        node.setActive(!node.isActive());
        return nodeRepository.save(node);
    }

    @PostMapping("/defense/auto")
    public Map<String, Object> toggleAutoDefense(@RequestBody Map<String, Boolean> body) {
        boolean enabled = Boolean.TRUE.equals(body.get("enabled"));
        ingestionService.setAutoDefenseEnabled(enabled);
        return Map.of("autoDefenseEnabled", ingestionService.isAutoDefenseEnabled());
    }

    @PostMapping("/defense/block")
    public BlockedIp blockIp(@RequestBody Map<String, String> body) {
        String ip = body.get("ip");
        String reason = body.getOrDefault("reason", "Manual SOC quarantine");
        return blockedIpRepository.findByIpAddress(ip)
                .orElseGet(() -> blockedIpRepository.save(new BlockedIp(ip, reason, false)));
    }

    @DeleteMapping("/defense/block/{ip}")
    public ResponseEntity<Void> unblockIp(@PathVariable String ip) {
        blockedIpRepository.findByIpAddress(ip).ifPresent(blockedIpRepository::delete);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/alerts/{id}/ack")
    public ResponseEntity<Void> acknowledgeAlert(@PathVariable Long id) {
        alertRepository.findById(id).ifPresent(a -> {
            a.setAcknowledged(true);
            alertRepository.save(a);
        });
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/alerts/ack-all")
    public ResponseEntity<Void> acknowledgeAllAlerts() {
        List<SecurityAlert> alerts = alertRepository.findByAcknowledgedFalseOrderByCreatedAtDesc(
                org.springframework.data.domain.PageRequest.of(0, 100));
        alerts.forEach(a -> a.setAcknowledged(true));
        alertRepository.saveAll(alerts);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/sessions/{ip}/timeline")
    public Map<String, Object> getSessionTimeline(@PathVariable String ip) {
        List<AttackEvent> events = eventRepository.findBySourceIpOrderByTimestampAsc(ip);
        boolean blocked = blockedIpRepository.existsByIpAddress(ip);
        return Map.of(
                "ip", ip,
                "blocked", blocked,
                "events", events
        );
    }

    @GetMapping("/reports/markdown")
    public ResponseEntity<String> exportMarkdown() {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"honeypot-case-study.md\"")
                .contentType(MediaType.TEXT_MARKDOWN)
                .body(reportExportService.generateMarkdownCaseStudy());
    }

    @GetMapping("/reports/csv")
    public ResponseEntity<String> exportCsv() {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"honeypot-events.csv\"")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(reportExportService.generateCsvExport());
    }
}

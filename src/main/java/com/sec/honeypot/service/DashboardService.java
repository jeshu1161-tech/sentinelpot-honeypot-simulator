package com.sec.honeypot.service;

import com.sec.honeypot.model.*;
import com.sec.honeypot.repository.*;
import com.sec.honeypot.simulator.SimulationEngine;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.stream.Collectors;

@Service
public class DashboardService {

    private final AttackEventRepository eventRepository;
    private final AttackerSessionRepository sessionRepository;
    private final HoneypotNodeRepository nodeRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final SecurityAlertRepository alertRepository;
    private final ThreatIngestionService ingestionService;
    private final SimulationEngine simulationEngine;

    public DashboardService(
            AttackEventRepository eventRepository,
            AttackerSessionRepository sessionRepository,
            HoneypotNodeRepository nodeRepository,
            BlockedIpRepository blockedIpRepository,
            SecurityAlertRepository alertRepository,
            ThreatIngestionService ingestionService,
            SimulationEngine simulationEngine) {
        this.eventRepository = eventRepository;
        this.sessionRepository = sessionRepository;
        this.nodeRepository = nodeRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.alertRepository = alertRepository;
        this.ingestionService = ingestionService;
        this.simulationEngine = simulationEngine;
    }

    public Map<String, Object> getDashboardSnapshot() {
        long totalEvents = eventRepository.count();
        long criticalCount = eventRepository.countBySeverity(Severity.CRITICAL);
        long highCount = eventRepository.countBySeverity(Severity.HIGH);
        long uniqueAttackers = sessionRepository.count();
        Double avgRisk = eventRepository.findAverageRiskScore();

        List<Map<String, Object>> mitreBreakdown = eventRepository.countByMitreTechnique().stream()
                .map(row -> Map.<String, Object>of(
                        "id", String.valueOf(row[0]),
                        "name", String.valueOf(row[1]),
                        "count", ((Number) row[2]).longValue()
                ))
                .toList();

        Map<String, Long> serviceBreakdown = new LinkedHashMap<>();
        for (Object[] row : eventRepository.countByServiceType()) {
            serviceBreakdown.put(String.valueOf(row[0]), ((Number) row[1]).longValue());
        }

        List<Map<String, Object>> countryBreakdown = eventRepository.countByCountryCode().stream()
                .map(row -> Map.<String, Object>of(
                        "country", String.valueOf(row[0]),
                        "count", ((Number) row[1]).longValue()
                ))
                .toList();

        List<AttackEvent> recentEvents = eventRepository.findAllByOrderByTimestampDesc(PageRequest.of(0, 60));
        List<AttackerSession> topSessions = sessionRepository.findAllByOrderByMaxRiskScoreDescEventCountDesc(PageRequest.of(0, 20));
        List<HoneypotNode> nodes = nodeRepository.findAll();
        List<BlockedIp> blockedIps = blockedIpRepository.findAll();
        Set<String> blockedSet = blockedIps.stream().map(BlockedIp::getIpAddress).collect(Collectors.toSet());
        List<SecurityAlert> activeAlerts = alertRepository.findByAcknowledgedFalseOrderByCreatedAtDesc(PageRequest.of(0, 12));

        // Build chronological timeline (oldest -> newest from last 25 events)
        List<AttackEvent> timelineSource = new ArrayList<>(recentEvents.subList(0, Math.min(25, recentEvents.size())));
        Collections.reverse(timelineSource);
        List<Map<String, Object>> timeline = timelineSource.stream()
                .map(e -> Map.<String, Object>of(
                        "timestamp", e.getTimestamp().toString(),
                        "riskScore", e.getRiskScore(),
                        "category", e.getAttackCategory()
                ))
                .toList();

        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("simulation", simulationEngine.getStatus());
        snapshot.put("defense", Map.of(
                "autoDefenseEnabled", ingestionService.isAutoDefenseEnabled(),
                "blockedCount", blockedIps.size(),
                "blockedIps", blockedSet
        ));
        snapshot.put("kpis", Map.of(
                "totalEvents", totalEvents,
                "criticalCount", criticalCount,
                "highCount", highCount,
                "uniqueAttackers", uniqueAttackers,
                "avgRiskScore", avgRisk == null ? 0.0 : Math.round(avgRisk * 10.0) / 10.0,
                "activeAlertCount", alertRepository.countByAcknowledgedFalse()
        ));
        snapshot.put("mitreBreakdown", mitreBreakdown);
        snapshot.put("serviceBreakdown", serviceBreakdown);
        snapshot.put("countryBreakdown", countryBreakdown);
        snapshot.put("timeline", timeline);
        snapshot.put("recentEvents", recentEvents);
        snapshot.put("topSessions", topSessions);
        snapshot.put("nodes", nodes);
        snapshot.put("activeAlerts", activeAlerts);
        return snapshot;
    }
}

package com.sec.honeypot.service;

import com.sec.honeypot.analyzer.ThreatAnalyzer;
import com.sec.honeypot.model.*;
import com.sec.honeypot.repository.*;
import com.sec.honeypot.simulator.DecoySensorEmulator;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class ThreatIngestionService {

    private final ThreatAnalyzer threatAnalyzer;
    private final DecoySensorEmulator decoySensorEmulator;
    private final AttackEventRepository eventRepository;
    private final AttackerSessionRepository sessionRepository;
    private final HoneypotNodeRepository nodeRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final SecurityAlertRepository alertRepository;
    private final SseBroadcaster sseBroadcaster;

    private final AtomicBoolean autoDefenseEnabled = new AtomicBoolean(false);

    public ThreatIngestionService(
            ThreatAnalyzer threatAnalyzer,
            DecoySensorEmulator decoySensorEmulator,
            AttackEventRepository eventRepository,
            AttackerSessionRepository sessionRepository,
            HoneypotNodeRepository nodeRepository,
            BlockedIpRepository blockedIpRepository,
            SecurityAlertRepository alertRepository,
            SseBroadcaster sseBroadcaster) {
        this.threatAnalyzer = threatAnalyzer;
        this.decoySensorEmulator = decoySensorEmulator;
        this.eventRepository = eventRepository;
        this.sessionRepository = sessionRepository;
        this.nodeRepository = nodeRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.alertRepository = alertRepository;
        this.sseBroadcaster = sseBroadcaster;
    }

    public boolean isAutoDefenseEnabled() {
        return autoDefenseEnabled.get();
    }

    public void setAutoDefenseEnabled(boolean enabled) {
        autoDefenseEnabled.set(enabled);
    }

    @Transactional
    public AttackEvent ingest(AttackEvent event) {
        if (event.getTimestamp() == null) {
            event.setTimestamp(Instant.now());
        }

        boolean isBlocked = blockedIpRepository.existsByIpAddress(event.getSourceIp());
        if (isBlocked) {
            event.setEmulatedResponse("[ACTIVE DEFENSE] Connection dropped at virtual perimeter (IP quarantined).");
            event.setAttackCategory("Blocked Perimeter Attempt");
            event.setMitreTactic("Initial Access");
            event.setMitreTechniqueId("T1190");
            event.setMitreTechniqueName("Exploit Public-Facing Application");
            event.setRiskScore(10);
            event.setSeverity(Severity.LOW);
            event.setIocs("ip:" + event.getSourceIp() + ", status:quarantined");
            AttackEvent saved = eventRepository.save(event);
            sseBroadcaster.broadcast(saved);
            return saved;
        }

        if (event.getEmulatedResponse() == null || event.getEmulatedResponse().isBlank()) {
            event.setEmulatedResponse(decoySensorEmulator.emulateResponse(event.getServiceType(), event.getPayload()));
        }

        threatAnalyzer.analyze(event);
        AttackEvent saved = eventRepository.save(event);

        nodeRepository.findByNodeCode(event.getNodeCode()).ifPresent(node -> {
            node.setTotalHits(node.getTotalHits() + 1);
            nodeRepository.save(node);
        });

        updateAttackerSession(saved);
        evaluateAlertsAndDefense(saved);
        sseBroadcaster.broadcast(saved);
        return saved;
    }

    private void evaluateAlertsAndDefense(AttackEvent event) {
        if (event.getSeverity() == Severity.CRITICAL) {
            SecurityAlert alert = new SecurityAlert();
            alert.setCreatedAt(event.getTimestamp());
            alert.setTitle("Critical Threat: " + event.getAttackCategory());
            alert.setSourceIp(event.getSourceIp());
            alert.setMitreTechniqueId(event.getMitreTechniqueId());
            alert.setSeverity(event.getSeverity());
            alert.setDescription("Node " + event.getNodeCode() + " received critical payload (score " + event.getRiskScore() + ").");
            alertRepository.save(alert);
        }

        if (autoDefenseEnabled.get() && event.getRiskScore() >= 90 && !blockedIpRepository.existsByIpAddress(event.getSourceIp())) {
            blockedIpRepository.save(new BlockedIp(
                    event.getSourceIp(),
                    "Auto-quarantined: " + event.getAttackCategory() + " (Score " + event.getRiskScore() + ")",
                    true
            ));
        }
    }

    private void updateAttackerSession(AttackEvent event) {
        AttackerSession session = sessionRepository.findBySourceIp(event.getSourceIp())
                .orElseGet(() -> {
                    AttackerSession s = new AttackerSession();
                    s.setSourceIp(event.getSourceIp());
                    s.setCountryCode(event.getCountryCode());
                    s.setAsn(event.getAsn());
                    s.setPrimaryProfile(event.getAdversaryProfile());
                    s.setFirstSeen(event.getTimestamp());
                    s.setEventCount(0);
                    s.setMaxRiskScore(0);
                    s.setAvgRiskScore(0.0);
                    s.setHighestSeverity(event.getSeverity());
                    s.setObservedTechniques("");
                    return s;
                });

        long prevCount = session.getEventCount();
        long newCount = prevCount + 1;
        double newAvg = ((session.getAvgRiskScore() * prevCount) + event.getRiskScore()) / newCount;

        session.setEventCount(newCount);
        session.setLastSeen(event.getTimestamp());
        session.setAvgRiskScore(Math.round(newAvg * 10.0) / 10.0);
        if (event.getRiskScore() > session.getMaxRiskScore()) {
            session.setMaxRiskScore(event.getRiskScore());
        }
        if (session.getHighestSeverity() == null || event.getSeverity().getWeight() > session.getHighestSeverity().getWeight()) {
            session.setHighestSeverity(event.getSeverity());
        }

        Set<String> techniques = new LinkedHashSet<>();
        if (session.getObservedTechniques() != null && !session.getObservedTechniques().isBlank()) {
            techniques.addAll(Arrays.asList(session.getObservedTechniques().split(",\\s*")));
        }
        if (event.getMitreTechniqueId() != null) {
            techniques.add(event.getMitreTechniqueId());
        }
        session.setObservedTechniques(String.join(", ", techniques));
        sessionRepository.save(session);
    }
}

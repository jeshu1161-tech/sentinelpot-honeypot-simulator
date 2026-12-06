package com.sec.honeypot.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "attack_events", indexes = {
        @Index(name = "idx_event_ts", columnList = "timestamp"),
        @Index(name = "idx_event_ip", columnList = "sourceIp")
})
public class AttackEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant timestamp;

    @Column(nullable = false)
    private String sourceIp;

    private String countryCode;
    private String asn;

    @Column(nullable = false)
    private String nodeCode;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ServiceType serviceType;

    private int targetPort;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AdversaryProfile adversaryProfile;

    private String attackCategory;

    @Column(length = 2000)
    private String payload;

    @Column(length = 1000)
    private String emulatedResponse;

    private String mitreTactic;
    private String mitreTechniqueId;
    private String mitreTechniqueName;

    private int riskScore;

    @Enumerated(EnumType.STRING)
    private Severity severity;

    @Column(length = 1000)
    private String iocs;

    public Long getId() { return id; }
    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }
    public String getAsn() { return asn; }
    public void setAsn(String asn) { this.asn = asn; }
    public String getNodeCode() { return nodeCode; }
    public void setNodeCode(String nodeCode) { this.nodeCode = nodeCode; }
    public ServiceType getServiceType() { return serviceType; }
    public void setServiceType(ServiceType serviceType) { this.serviceType = serviceType; }
    public int getTargetPort() { return targetPort; }
    public void setTargetPort(int targetPort) { this.targetPort = targetPort; }
    public AdversaryProfile getAdversaryProfile() { return adversaryProfile; }
    public void setAdversaryProfile(AdversaryProfile adversaryProfile) { this.adversaryProfile = adversaryProfile; }
    public String getAttackCategory() { return attackCategory; }
    public void setAttackCategory(String attackCategory) { this.attackCategory = attackCategory; }
    public String getPayload() { return payload; }
    public void setPayload(String payload) { this.payload = payload; }
    public String getEmulatedResponse() { return emulatedResponse; }
    public void setEmulatedResponse(String emulatedResponse) { this.emulatedResponse = emulatedResponse; }
    public String getMitreTactic() { return mitreTactic; }
    public void setMitreTactic(String mitreTactic) { this.mitreTactic = mitreTactic; }
    public String getMitreTechniqueId() { return mitreTechniqueId; }
    public void setMitreTechniqueId(String mitreTechniqueId) { this.mitreTechniqueId = mitreTechniqueId; }
    public String getMitreTechniqueName() { return mitreTechniqueName; }
    public void setMitreTechniqueName(String mitreTechniqueName) { this.mitreTechniqueName = mitreTechniqueName; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getIocs() { return iocs; }
    public void setIocs(String iocs) { this.iocs = iocs; }
}

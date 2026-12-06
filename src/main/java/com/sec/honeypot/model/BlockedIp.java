package com.sec.honeypot.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "blocked_ips")
public class BlockedIp {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String ipAddress;

    private String reason;
    private boolean autoBlocked;
    private Instant blockedAt;

    public BlockedIp() {}

    public BlockedIp(String ipAddress, String reason, boolean autoBlocked) {
        this.ipAddress = ipAddress;
        this.reason = reason;
        this.autoBlocked = autoBlocked;
        this.blockedAt = Instant.now();
    }

    public Long getId() { return id; }
    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }
    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }
    public boolean isAutoBlocked() { return autoBlocked; }
    public void setAutoBlocked(boolean autoBlocked) { this.autoBlocked = autoBlocked; }
    public Instant getBlockedAt() { return blockedAt; }
    public void setBlockedAt(Instant blockedAt) { this.blockedAt = blockedAt; }
}

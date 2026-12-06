package com.sec.honeypot.model;

import jakarta.persistence.*;

@Entity
@Table(name = "honeypot_nodes")
public class HoneypotNode {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String nodeCode;

    @Column(nullable = false)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ServiceType serviceType;

    private int port;
    private boolean active = true;
    private long totalHits = 0L;

    public HoneypotNode() {}

    public HoneypotNode(String nodeCode, String name, ServiceType serviceType, int port) {
        this.nodeCode = nodeCode;
        this.name = name;
        this.serviceType = serviceType;
        this.port = port;
        this.active = true;
    }

    public Long getId() { return id; }
    public String getNodeCode() { return nodeCode; }
    public void setNodeCode(String nodeCode) { this.nodeCode = nodeCode; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public ServiceType getServiceType() { return serviceType; }
    public void setServiceType(ServiceType serviceType) { this.serviceType = serviceType; }
    public int getPort() { return port; }
    public void setPort(int port) { this.port = port; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public long getTotalHits() { return totalHits; }
    public void setTotalHits(long totalHits) { this.totalHits = totalHits; }
}

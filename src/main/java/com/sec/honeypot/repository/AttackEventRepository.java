package com.sec.honeypot.repository;

import com.sec.honeypot.model.AttackEvent;
import com.sec.honeypot.model.Severity;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface AttackEventRepository extends JpaRepository<AttackEvent, Long> {
    List<AttackEvent> findAllByOrderByTimestampDesc(Pageable pageable);

    List<AttackEvent> findBySourceIpOrderByTimestampAsc(String sourceIp);

    long countBySeverity(Severity severity);

    @Query("SELECT e.countryCode, COUNT(e) FROM AttackEvent e GROUP BY e.countryCode ORDER BY COUNT(e) DESC")
    List<Object[]> countByCountryCode();

    @Query("SELECT e.mitreTechniqueId, e.mitreTechniqueName, COUNT(e) FROM AttackEvent e GROUP BY e.mitreTechniqueId, e.mitreTechniqueName ORDER BY COUNT(e) DESC")
    List<Object[]> countByMitreTechnique();

    @Query("SELECT e.serviceType, COUNT(e) FROM AttackEvent e GROUP BY e.serviceType")
    List<Object[]> countByServiceType();

    @Query("SELECT AVG(e.riskScore) FROM AttackEvent e")
    Double findAverageRiskScore();
}

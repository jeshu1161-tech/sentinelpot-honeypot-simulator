package com.sec.honeypot.repository;

import com.sec.honeypot.model.SecurityAlert;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SecurityAlertRepository extends JpaRepository<SecurityAlert, Long> {
    List<SecurityAlert> findByAcknowledgedFalseOrderByCreatedAtDesc(Pageable pageable);
    long countByAcknowledgedFalse();
}

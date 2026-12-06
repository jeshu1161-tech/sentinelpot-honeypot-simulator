package com.sec.honeypot.repository;

import com.sec.honeypot.model.AttackerSession;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface AttackerSessionRepository extends JpaRepository<AttackerSession, Long> {
    Optional<AttackerSession> findBySourceIp(String sourceIp);
    List<AttackerSession> findAllByOrderByMaxRiskScoreDescEventCountDesc(Pageable pageable);
}

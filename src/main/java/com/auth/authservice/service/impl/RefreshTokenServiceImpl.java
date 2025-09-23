package com.auth.authservice.service.impl;

import com.auth.authservice.model.RefreshToken;
import com.auth.authservice.repository.RefreshTokenRepository;
import com.auth.authservice.service.RefreshTokenService;
import com.auth.authservice.service.TokenGeneratorService;
import lombok.AllArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
@AllArgsConstructor
public class RefreshTokenServiceImpl implements RefreshTokenService {

    private static final int ONE_WEEK = 7;

    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenGeneratorService tokenGeneratorService;

    @Override
    public String generateRefreshFor(Long userId) {
        var token = tokenGeneratorService.generateSecureRefreshToken();
        var hashedRefreshToken = tokenGeneratorService.sha256(token);

        RefreshToken refreshToken = new RefreshToken(
                hashedRefreshToken, userId, Instant.now().plus(ONE_WEEK, ChronoUnit.DAYS));

        refreshTokenRepository.save(refreshToken);

        return token;
    }

    @Transactional(readOnly = true)
    @Override
    public RefreshToken requireActiveByRaw(String raw) {
        String hash = tokenGeneratorService.sha256(raw);

        var refreshToken = refreshTokenRepository.findByToken(hash).orElseThrow(
                () -> new IllegalArgumentException("Invalid refresh token"));

        if (refreshToken.isRevoked() || refreshToken.getExpiresAt().isBefore(Instant.now())) {
            throw new IllegalArgumentException("Expired or revoked token");
        }

        return refreshToken;
    }

    @Transactional
    @Override
    public void revoke(RefreshToken refreshToken) {
        refreshToken.setRevoked(true);

        refreshTokenRepository.save(refreshToken);
    }

    @Transactional
    @Override
    public int revokeAllForUser(Long userId) {
        return refreshTokenRepository.revokeAllByUserId(userId);
    }
}

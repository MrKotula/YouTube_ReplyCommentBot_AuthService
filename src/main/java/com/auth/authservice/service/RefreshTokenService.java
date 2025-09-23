package com.auth.authservice.service;

import com.auth.authservice.model.RefreshToken;
import org.springframework.transaction.annotation.Transactional;

public interface RefreshTokenService {
    String generateRefreshFor(Long userId);

    @Transactional(readOnly = true)
    RefreshToken requireActiveByRaw(String raw);

    @Transactional
    void revoke(RefreshToken refreshToken);

    @Transactional
    int revokeAllForUser(Long userId);
}

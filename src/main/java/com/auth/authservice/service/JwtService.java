package com.auth.authservice.service;

import org.springframework.stereotype.Service;

@Service
public interface JwtService {
    String generateAccessToken(String username, String role);

    String generateRefreshToken(String username);

    String extractUsername(String token);

    boolean isValid(String token);
}

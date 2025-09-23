package com.auth.authservice.service;

public interface TokenGeneratorService {
    String generateSecureRefreshToken();

    String sha256(String value);
}

package com.auth.authservice.model.dto;

public record AuthResponse(String accessToken, String refreshToken) {
}

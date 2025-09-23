package com.auth.authservice.service;

import com.auth.authservice.model.dto.AuthResponse;
import com.auth.authservice.model.dto.LoginRequest;
import com.auth.authservice.model.dto.RegisterRequest;
import org.springframework.stereotype.Service;

@Service
public interface AuthService {
    AuthResponse register(RegisterRequest registerRequest);

    AuthResponse login(LoginRequest loginRequest);

    AuthResponse refreshToken(String refreshToken);
}

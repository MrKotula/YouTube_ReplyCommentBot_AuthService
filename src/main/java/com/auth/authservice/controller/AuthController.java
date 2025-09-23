package com.auth.authservice.controller;

import com.auth.authservice.model.dto.AuthResponse;
import com.auth.authservice.model.dto.LoginRequest;
import com.auth.authservice.model.dto.RegisterRequest;
import com.auth.authservice.service.AuthService;
import lombok.AllArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
@AllArgsConstructor
public class AuthController {

    private final AuthService authService;

    @PostMapping("/register")
    public AuthResponse register(RegisterRequest registerRequest) {
        return authService.register(registerRequest);
    }

    @PostMapping("/login")
    public AuthResponse login(LoginRequest loginRequest) {
        return authService.login(loginRequest);
    }
}

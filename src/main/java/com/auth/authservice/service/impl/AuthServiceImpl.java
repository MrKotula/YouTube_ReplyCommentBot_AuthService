package com.auth.authservice.service.impl;

import com.auth.authservice.model.Role;
import com.auth.authservice.model.User;
import com.auth.authservice.model.dto.AuthResponse;
import com.auth.authservice.model.dto.LoginRequest;
import com.auth.authservice.model.dto.RegisterRequest;
import com.auth.authservice.repository.UserRepository;
import com.auth.authservice.service.AuthService;
import com.auth.authservice.service.JwtService;
import com.auth.authservice.service.RefreshTokenService;
import lombok.AllArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@AllArgsConstructor
public class AuthServiceImpl implements AuthService {

    private static final String USERNAME_ALREADY_TAKEN_EXCEPTION_MESSAGE = "Username is already taken!";

    private final UserRepository userRepository;
    private final RefreshTokenService refreshTokenService;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final PasswordEncoder passwordEncoder;

    @Override
    @Transactional
    public AuthResponse register(RegisterRequest registerRequest) {
        if (userRepository.existsByUsername(registerRequest.username())) {
            throw new IllegalArgumentException(USERNAME_ALREADY_TAKEN_EXCEPTION_MESSAGE);
        }

        User user = User.builder()
                .username(registerRequest.username())
                .password(passwordEncoder.encode(registerRequest.password()))
                .role(Role.USER)
                .build();

        userRepository.save(user);

        var access = jwtService.generateAccessToken(user.getUsername(), user.getRole().name());
        var refresh = refreshTokenService.generateRefreshFor(user.getId());

        return new AuthResponse(access, refresh);
    }

    @Override
    @Transactional
    public AuthResponse login(LoginRequest loginRequest) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        loginRequest.username(), loginRequest.password()));

        var user = userRepository.findByUsername(loginRequest.username()).orElseThrow();
        var access = jwtService.generateAccessToken(user.getUsername(), user.getRole().name());
        var refresh = refreshTokenService.generateRefreshFor(user.getId());

        return new AuthResponse(access, refresh);
    }

    @Override
    public AuthResponse refreshToken(String refreshToken) {
        var rt = refreshTokenService.requireActiveByRaw(refreshToken);
        var user = userRepository.findById(rt.getUserId()).orElseThrow();

        refreshTokenService.revoke(rt);

        var newRefreshToken = refreshTokenService.generateRefreshFor(user.getId());
        var newAccess = jwtService.generateAccessToken(user.getUsername(), user.getRole().name());

        return new AuthResponse(newAccess, newRefreshToken);
    }
}

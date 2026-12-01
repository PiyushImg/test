package com.t.controller;


import com.t.entity.RefreshToken;
import com.t.entity.User;
import com.t.repository.UserRepository;
import com.t.security.JwtService;
import com.t.service.RefreshTokenService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequiredArgsConstructor
public class DemoController {

    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final UserRepository userRepository;

    // 1. REGISTER: User detail seedha DB mein save
    @PostMapping("/auth/register")
    public String register(@RequestBody User user) {
        if (userRepository.existsByUsername(user.getUsername())) {
            throw new RuntimeException("Username pehle se exist karta hai!");
        }
        if (userRepository.existsByEmail(user.getEmail())) {
            throw new RuntimeException("Email pehle se exist karta hai!");
        }

        // Default role agar body mein na aaye
        if (user.getRole() == null || user.getRole().isBlank()) {
            user.setRole("USER");
        }

        userRepository.save(user);
        return "User registered successfully: " + user.getUsername();
    }

    // 2. LOGIN: DB se verify -> Access Token (JWT) + Refresh Token (UUID) return
    @PostMapping("/auth/login")
    public Map<String, String> login(@RequestBody Map<String, String> request) {
        String username = request.get("username");
        String password = request.get("password");

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User nahi mila! Pehle register karo."));

        if (!user.getPassword().equals(password)) {
            throw new RuntimeException("Galat password!");
        }

        String accessToken = jwtService.generateToken(user.getUsername(), user.getRole());
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user.getUsername(), user.getRole());

        return Map.of(
                "accessToken", accessToken,
                "refreshToken", refreshToken.getToken()
        );
    }

    // 3. REFRESH: Purana Refresh Token bhejo -> Naya Access Token + Naya Refresh Token pao (Rotation)
    @PostMapping("/auth/refresh")
    public Map<String, String> refresh(@RequestBody Map<String, String> request) {
        String oldRefreshToken = request.get("refreshToken");

        // DB mein verify karo
        RefreshToken validToken = refreshTokenService.verifyRefreshToken(oldRefreshToken);

        // Token Rotation: purana uda do, naya banao
        refreshTokenService.deleteByToken(oldRefreshToken);
        RefreshToken newRefreshToken = refreshTokenService.createRefreshToken(
                validToken.getUsername(),
                validToken.getRole()
        );

        String newAccessToken = jwtService.generateToken(
                validToken.getUsername(),
                validToken.getRole()
        );

        return Map.of(
                "accessToken", newAccessToken,
                "refreshToken", newRefreshToken.getToken()
        );
    }

    // 4. LOGOUT: DB se Refresh Token delete
    @PostMapping("/auth/logout")
    public String logout(@RequestBody Map<String, String> request) {
        String refreshToken = request.get("refreshToken");
        refreshTokenService.deleteByToken(refreshToken);
        return "Logged out successfully!";
    }

    // 5. Protected APIs
    @GetMapping("/user/profile")
    public String userProfile(Authentication authentication) {
        return "Hello " + authentication.getName() + "! Tumhara role hai: " + authentication.getAuthorities();
    }

    @GetMapping("/admin/dashboard")
    public String adminDashboard(Authentication authentication) {
        return "Welcome Admin " + authentication.getName() + "! Secret data yahan hai.";
    }
}
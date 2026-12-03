package com.t.security;


//import com.fasterxml.jackson.databind.ObjectMapper;
import com.t.entity.RefreshToken;
import com.t.entity.User;
import com.t.repository.UserRepository;
import com.t.service.RefreshTokenService;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.Map;

@Component
@RequiredArgsConstructor
public class OAuth2SuccessHandler implements AuthenticationSuccessHandler {

    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final UserRepository userRepository;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {

        // 1. Google se aaye user ka data (OIDC ID Token / UserInfo claims) nikalo
        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();
        String email = oAuth2User.getAttribute("email");
        String name = oAuth2User.getAttribute("name");

        // 2. Check karo ki yeh user piyush_db mein pehle se hai ya nahi
        User user = userRepository.findByEmail(email)
                .orElseGet(() -> {
                    // Naya Google user hai -> Auto-register kar do!
                    User newUser = User.builder()
                            .username(email)
                            .email(email)
                            .fullName(name != null ? name : "Google User")
                            .password("OAUTH2_GOOGLE_USER") // DB mein nullable=false hai isliye dummy value
                            .role("USER")
                            .build();
                    return userRepository.save(newUser);
                });

        // 3. Apne system ke JWT Access Token aur UUID Refresh Token banao
        String accessToken = jwtService.generateToken(user.getUsername(), user.getRole());
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user.getUsername(), user.getRole());

        // 4. Response mein JSON bhej do
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");

        Map<String, String> tokens = Map.of(
                "message", "Google Login Successful!",
                "email", user.getEmail(),
                "accessToken", accessToken,
                "refreshToken", refreshToken.getToken()
        );

        new ObjectMapper().writeValue(response.getWriter(), tokens);
    }
}

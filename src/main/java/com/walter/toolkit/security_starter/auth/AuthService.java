package com.walter.toolkit.security_starter.auth;

import com.walter.toolkit.security_starter.dto.AuthResponse;
import com.walter.toolkit.security_starter.dto.LoginRequest;
import com.walter.toolkit.security_starter.exception.ApiException;
import com.walter.toolkit.security_starter.security.JwtProperties;
import com.walter.toolkit.security_starter.security.JwtService;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;


@ConditionalOnMissingBean(name = "authService")
public class AuthService {

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCKOUT_WINDOW_SECONDS = 900L;

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final JwtProperties jwtProperties;
    private final Map<String, FailedAttempt> failedLogins = new ConcurrentHashMap<>();


    public AuthService(AuthenticationManager authenticationManager, JwtService jwtService, JwtProperties jwtProperties){
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.jwtProperties = jwtProperties;
    }

    public AuthResponse login(LoginRequest loginRequest){
        Objects.requireNonNull(loginRequest,"Login must not be null");
        String normalizedEmail = loginRequest.emailAddress().trim().toLowerCase(Locale.ROOT);
        long now = Instant.now().getEpochSecond();

        // <--- ADDED: Block brute-force login attempts per email address after 5 failures
        failedLogins.entrySet().removeIf(entry -> now - entry.getValue().windowStartEpoch() >= LOCKOUT_WINDOW_SECONDS);
        FailedAttempt attempt = failedLogins.get(normalizedEmail);
        if (attempt != null && attempt.count() >= MAX_FAILED_ATTEMPTS) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "ERR_RATE_LIMIT_EXCEEDED",
                    "Too many failed login attempts for this account. Please try again in 15 minutes.");
        }

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(normalizedEmail, loginRequest.password())
            );
            failedLogins.remove(normalizedEmail); // <--- ADDED: Clear failed attempts on valid login

            if (!(authentication.getPrincipal() instanceof UserDetails userDetails)) {
                throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "ERR_AUTH_PRINCIPAL", "Unexpected authentication principal type");
            }
            List<String> authorities = userDetails.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .toList();
            String token = jwtService.generateAccessToken(userDetails.getUsername(), authorities);
            return new AuthResponse(token, jwtProperties.accessTokenExpiration());
        } catch (BadCredentialsException exception) {
            // <--- ADDED: Record failed login attempt per email
            failedLogins.compute(normalizedEmail, (k, existing) -> {
                if (existing == null || now - existing.windowStartEpoch() >= LOCKOUT_WINDOW_SECONDS) {
                    return new FailedAttempt(1, now);
                }
                return new FailedAttempt(existing.count() + 1, existing.windowStartEpoch());
            });
            throw new ApiException(HttpStatus.UNAUTHORIZED, "ERR_BAD_CREDENTIALS", "Invalid EmailAddress or Password");
        } catch (DisabledException | LockedException exception) {
            throw new ApiException(HttpStatus.FORBIDDEN, "ERR_ACCOUNT_RESTRICTED", "User account has been disabled or locked");
        }
    }

    private record FailedAttempt(int count, long windowStartEpoch) {} // <--- ADDED
}
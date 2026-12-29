package com.ashishdev.userservice.config.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Map;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {
    private final JwtSecurity jwtSecurity;

    public JwtAuthenticationFilter(JwtSecurity jwtSecurity) { this.jwtSecurity = jwtSecurity; }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        String authorization = request.getHeader("Authorization");
        if (authorization != null && authorization.startsWith("Bearer ")) {
            Map<String, Object> claims = jwtSecurity.verifyAndRead(authorization.substring(7));
            if (claims != null && claims.get("sub") != null) {
                Object rawRole = claims.get("role");
                String role = (rawRole == null || String.valueOf(rawRole).isBlank()) ? "USER" : String.valueOf(rawRole);
                var auth = new UsernamePasswordAuthenticationToken(claims.get("sub"), null, List.of(new SimpleGrantedAuthority("ROLE_" + role)));
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
        }
        chain.doFilter(request, response);
    }
}

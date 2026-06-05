package org.example.security.jwt;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.example.exception.CustomException;
import org.example.model.entity.User;
import org.example.security.principal.UserPrincipal;
import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collection;
import java.util.List;

@Component
public class JwtAuthencationFilter extends OncePerRequestFilter {
    @Autowired
    private JwtProvider jwtProvider ;

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response, @NonNull FilterChain filterChain) throws ServletException, IOException {
        try {
            String token = getTokenFromHeader(request);
            if(token!=null && jwtProvider.validateJwtToken(token)){
                String username = jwtProvider.getUsernameFromToken(token);
                String role = jwtProvider.getRoleFromToken(token);
                User user = User
                        .builder()
                        .username(username)
                        .build();
                Collection<GrantedAuthority> grantedAuthorities = List.of(new SimpleGrantedAuthority("ROLE_" +  role));
                UserDetails userDetails = UserPrincipal
                        .builder()
                        .user(user)
                        .authorities(grantedAuthorities)
                        .build();
                UsernamePasswordAuthenticationToken userAuthentication = new UsernamePasswordAuthenticationToken(userDetails, null, grantedAuthorities);
                SecurityContextHolder.getContext().setAuthentication(userAuthentication);
            }
            filterChain.doFilter(request,response);
        } catch (CustomException ex) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType("application/json");
            response.getWriter().write("{\"message\":\"" + ex.getMessage().replace("\"", "'") + "\"}");
        }
    }

    private String getTokenFromHeader(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            return header.substring(7);
        }
        return null;
    }

}

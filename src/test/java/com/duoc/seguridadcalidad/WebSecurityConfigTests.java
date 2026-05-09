package com.duoc.seguridadcalidad;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

import static org.junit.jupiter.api.Assertions.*;

class WebSecurityConfigTests {

    private final WebSecurityConfig config = new WebSecurityConfig();

    @Test
    void passwordEncoderShouldBeBCryptEncoder() {
        PasswordEncoder passwordEncoder = config.passwordEncoder();

        assertNotNull(passwordEncoder);
        assertTrue(passwordEncoder.matches("password", passwordEncoder.encode("password")));
    }

    @Test
    void usersShouldReturnInMemoryUserDetailsManagerWithExpectedUsers() {
        UserDetailsService service = config.users();

        assertNotNull(service);
        assertTrue(service instanceof InMemoryUserDetailsManager);

        UserDetails user = service.loadUserByUsername("user");
        UserDetails admin = service.loadUserByUsername("admin");

        assertEquals("user", user.getUsername());
        assertEquals("admin", admin.getUsername());
        assertTrue(user.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals("ROLE_USER")));
        assertTrue(admin.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN")));
    }

    @Test
    void restTemplateShouldBeCreated() {
        assertNotNull(config.restTemplate());
    }
}

package com.duoc.seguridadcalidad;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.HttpClientErrorException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuthControllerTests {

    private BackendService backendService;
    private JwtCookieService jwtCookieService;
    private AuthController authController;

    @BeforeEach
    void setUp() {
        backendService = mock(BackendService.class);
        jwtCookieService = new JwtCookieService(false, 3600, "Strict");
        authController = new AuthController(backendService, jwtCookieService);
    }

    @Test
    void createAuthenticationTokenShouldReturnNoContentAndSetCookie() {
        AuthRequest request = new AuthRequest();
        request.setUsername("user");
        request.setPassword("pass");

        when(backendService.login(request)).thenReturn(new AuthResponse("my-jwt-token"));

        ResponseEntity<?> response = authController.createAuthenticationToken(request);

        assertEquals(HttpStatus.NO_CONTENT, response.getStatusCode());
        assertNotNull(response.getHeaders().getFirst(HttpHeaders.SET_COOKIE));
        assertTrue(response.getHeaders().getFirst(HttpHeaders.SET_COOKIE).contains(JwtCookieService.COOKIE_NAME + "=my-jwt-token"));
    }

    @Test
    void createAuthenticationTokenShouldReturnUnauthorizedWhenBackendReturnsError() {
        AuthRequest request = new AuthRequest();
        request.setUsername("user");
        request.setPassword("wrong");

        when(backendService.login(request)).thenThrow(
                HttpClientErrorException.create(HttpStatus.UNAUTHORIZED, "Unauthorized", null, null, null)
        );

        ResponseEntity<?> response = authController.createAuthenticationToken(request);

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
    }

    @Test
    void logoutShouldReturnNoContentAndClearCookie() {
        ResponseEntity<Void> response = authController.logout();

        assertEquals(HttpStatus.NO_CONTENT, response.getStatusCode());
        assertNotNull(response.getHeaders().getFirst(HttpHeaders.SET_COOKIE));
        assertTrue(response.getHeaders().getFirst(HttpHeaders.SET_COOKIE).contains(JwtCookieService.COOKIE_NAME + "="));
        assertTrue(response.getHeaders().getFirst(HttpHeaders.SET_COOKIE).contains("Max-Age=0"));
    }

    @Test
    void sessionShouldReturnUnauthorizedWhenTokenIsMissing() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader("Authorization")).thenReturn(null);
        when(request.getCookies()).thenReturn(null);

        ResponseEntity<Void> response = authController.session(request);

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
    }

    @Test
    void sessionShouldReturnNoContentWhenTokenPresentInAuthorizationHeader() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader("Authorization")).thenReturn("Bearer my-jwt-token");

        ResponseEntity<Void> response = authController.session(request);

        assertEquals(HttpStatus.NO_CONTENT, response.getStatusCode());
    }

    @Test
    void sessionShouldReturnNoContentWhenTokenPresentInCookie() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader("Authorization")).thenReturn(null);
        when(request.getCookies()).thenReturn(new Cookie[]{new Cookie(JwtCookieService.COOKIE_NAME, "my-jwt-token")});

        ResponseEntity<Void> response = authController.session(request);

        assertEquals(HttpStatus.NO_CONTENT, response.getStatusCode());
    }
}

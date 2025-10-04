package com.security.controller;

import java.util.List;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.security.jwt.JwtUtils;
import com.security.jwt.LoginRequest;
import com.security.jwt.LoginResponse;

@RestController
@RequestMapping("/security")
public class SecurityTestController {

	@Autowired
	private JwtUtils jwtUtil;

	@Autowired
	private AuthenticationManager authenticationManager;

	@GetMapping("/admin")
	@PreAuthorize("hasRole('ADMIN')")
	public String securityTest() {
		return "Spring Secrity Admin";
	}

	@GetMapping("/user")
	@PreAuthorize("hasRole('USER')")
	public String securityTest2() {
		return "Spring Secrity User";
	}

	@PostMapping("/signin")
	public ResponseEntity<?> authenticate(@RequestBody LoginRequest loginrequest) {
		Authentication authentication;

		try {
			authentication = authenticationManager.authenticate(
					new UsernamePasswordAuthenticationToken(loginrequest.getUsername(), loginrequest.getPassword()));
			// Set authentication in security context
			SecurityContextHolder.getContext().setAuthentication(authentication);

			// Extract username and roles
			String username = authentication.getName();
			List<String> roles = authentication.getAuthorities().stream()
					.map(grantedAuthority -> grantedAuthority.getAuthority()).collect(Collectors.toList());

			UserDetails userDetails = (UserDetails) authentication.getPrincipal();
			String jwt = jwtUtil.generateTokenFromUserName(userDetails);

			// Generate JWT (placeholder — implement if needed)

			LoginResponse response = new LoginResponse(jwt, userDetails.getUsername(), roles);

			// Return response (could also return JWT here)
			return ResponseEntity.ok(response);

		} catch (BadCredentialsException e) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid username or password");
		} catch (AuthenticationException e) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Authentication failed");
		} catch (Exception e) {
			return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("An error occurred");
		}
	}
}

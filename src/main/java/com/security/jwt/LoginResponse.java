package com.security.jwt;

import java.util.List;

import lombok.AllArgsConstructor;

@AllArgsConstructor
public class LoginResponse {
	private String jwt;
	private String username;
	private List<String> roles;
}

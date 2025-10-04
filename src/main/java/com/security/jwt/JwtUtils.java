package com.security.jwt;

import java.security.Key;
import java.util.Date;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import jakarta.servlet.http.HttpServletRequest;

@Component
public class JwtUtils {
	
	private static final Logger logger = LoggerFactory.getLogger(JwtUtils.class);
	
	@Value("${spring.app.jwtExpirationMs}")
	private Long jwtExpirationMs;
	
	@Value("${spring.app.jwtSecret}")
	private String jwtSecret;
	
	//Getting Jwt From Header
	public String getJwtFromHeader(HttpServletRequest request) {
		String bearerToken = request.getHeader("Authorization");
		logger.debug("Authorization Header: {}",bearerToken);
		
		if(bearerToken != null && bearerToken.startsWith("Bearer ")) {
				return bearerToken.substring(7);
		}
		
		return  null;
	}
	
	//Generating Jwt Token From User name
	public String generateTokenFromUserName(UserDetails userDetails) {
		
		String username = userDetails.getUsername();
		
		return Jwts.builder()
				.subject(username)
				.issuedAt(new Date())
				.expiration(new Date((new Date().getTime() + jwtExpirationMs)))
				.signWith(key())
				.compact();
	}
	
	//Getting Username From JWT
	public String getUserNameFromJwt(String token) {
		return Jwts.parser()
				.verifyWith((SecretKey) key())
				.build()
				.parseSignedClaims(token)
				.getPayload()
				.getSubject();
	}
	
	//Generate Signin Key
	public Key key() {
		return Keys.hmacShaKeyFor(Decoders.BASE64.decode(jwtSecret));
	}
	
	//Validate JWT Token
	public boolean validateJwtToken(String authToken) {
		try {
			System.out.println("Validate");
			Jwts.parser()
			.verifyWith((SecretKey) key())
			.build()
			.parseSignedClaims(authToken);
			
			return true;
			
		}catch (MalformedJwtException exception) {
            System.out.println("Invalid JWT token: " + exception.getMessage());
        } catch (ExpiredJwtException exception) {
            System.out.println("JWT token is expired: " + exception.getMessage());
        } catch (UnsupportedJwtException exception) {
            System.out.println("JWT token is unsupported: " + exception.getMessage());
        } catch (SignatureException exception) {
            System.out.println("JWT signature does not match: " + exception.getMessage());
        } catch (IllegalArgumentException exception) {
            System.out.println("JWT claims string is empty: " + exception.getMessage());
        } catch (JwtException exception) {
            System.out.println("General JWT exception: " + exception.getMessage());
        }

        return false; // Token is invalid if any exception is thrown
	}
}

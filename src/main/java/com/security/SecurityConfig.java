package com.security;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.security.jwt.AuthEntryPointJwt;
import com.security.jwt.AuthTokenFilter;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

	@Autowired
	AuthEntryPointJwt unauthorizedHandler;

	@Autowired
	DataSource dataSource;

	@Bean
    public AuthTokenFilter authTokenFilter() {
    	return new AuthTokenFilter();
    }

	@Bean
	SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
		
//		http.authorizeHttpRequests((requests) -> requests.requestMatchers("/security/signin")
//				.permitAll().anyRequest()
//				.authenticated())
//				.csrf(csrf -> csrf.disable());

		http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll());

		http.sessionManagement(session-> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
		
		http.exceptionHandling(exception -> exception.authenticationEntryPoint(unauthorizedHandler));
	
		http.headers(headers -> headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin));
		
		http.csrf(AbstractHttpConfigurer::disable);
		
		http.addFilterBefore(authTokenFilter(), UsernamePasswordAuthenticationFilter.class);
		
		return http.build();
	}

	@Bean
	public UserDetailsService userDetailsSerivce(DataSource dataSource) {
		return new JdbcUserDetailsManager(dataSource);
	}

	@Bean
	public AuthenticationManager authenticationManager(AuthenticationConfiguration builder) throws Exception {
		return builder.getAuthenticationManager();
	}

	@Bean
	public PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}

	@Bean
	public CommandLineRunner initData(UserDetailsService userDetailsService) {
		return args -> {
			JdbcUserDetailsManager detailsManager = new JdbcUserDetailsManager(dataSource);
			
			UserDetails user1 = User.withUsername("user").password(passwordEncoder().encode("password1")).roles("USER")
					.build();

			UserDetails admin = User.withUsername("admin").password(passwordEncoder().encode("adminpass"))
					.roles("ADMIN").build();

			detailsManager.createUser(user1);
			detailsManager.createUser(admin);

		};
	}

}

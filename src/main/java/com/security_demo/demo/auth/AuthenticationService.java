package com.security_demo.demo.auth;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.security_demo.demo.config.JwtService;
import com.security_demo.demo.user.Role;
import com.security_demo.demo.user.User;
import com.security_demo.demo.user.UserRepository;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class AuthenticationService {

    private final UserRepository userRepository;

    private final PasswordEncoder passwordEncoder;

    private final JwtService jwtService;

    private final AuthenticationManager authenticationManager;


    
    
    
    public AuthenticationResponse register(RegisterRequest request) {
       var user = User.builder()
       .firstName(request.getFirstname())
       .lastName(request.getLastname())
       .email(request.getEmail())
       .password(passwordEncoder.encode(request.getPassword()))
       .role(Role.USER)
       .build();
       userRepository.save(user);

       var jwtToken = jwtService.generateToken(user);
       return AuthenticationResponse.builder()
       .token(jwtToken)
       .build();
    }

    public AuthenticationResponse authenticate(AuthenticationRequest request) {
        authenticationManager.authenticate(
            new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword())
        );

        var user = userRepository.findByEmail(request.getEmail())
        .orElseThrow(()-> new UsernameNotFoundException("Email not found"));
         var jwtToken = jwtService.generateToken(user);
       return AuthenticationResponse.builder()
       .token(jwtToken)
       .build();
    }
    
}

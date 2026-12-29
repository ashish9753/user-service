package com.ashishdev.userservice.service;


import com.ashishdev.userservice.dto.UserRequestDTO;
import com.ashishdev.userservice.dto.LoginResponseDTO;
import com.ashishdev.userservice.config.security.JwtSecurity;
import com.ashishdev.userservice.dto.UserResponseDTO;
import com.ashishdev.userservice.entity.UserEntiry;
import com.ashishdev.userservice.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtSecurity jwtSecurity;

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder, JwtSecurity jwtSecurity){
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtSecurity = jwtSecurity;
    }

    public ResponseEntity<UserResponseDTO> registerUser(UserRequestDTO userRequestDTO){
        if (userRequestDTO.getEmail() == null || userRequestDTO.getEmail().isBlank() || userRequestDTO.getPassword() == null || userRequestDTO.getPassword().isBlank() || userRequestDTO.getName() == null || userRequestDTO.getName().isBlank()) {
            return ResponseEntity.badRequest().build();
        }
        if (userRepository.findByEmail(userRequestDTO.getEmail()).isPresent()) return ResponseEntity.status(HttpStatus.CONFLICT).build();
        UserEntiry user = new UserEntiry();

        user.setEmail(userRequestDTO.getEmail());
        user.setName(userRequestDTO.getName());
        user.setPassword(passwordEncoder.encode(userRequestDTO.getPassword()));
        user.setRole(UserEntiry.Role.USER);
        user.setProfileImage(userRequestDTO.getProfileImage());

        UserEntiry saved = userRepository.save(user);

        UserResponseDTO response = new UserResponseDTO();

        response.setProfileImage(saved.getProfileImage());
        response.setName(saved.getName());
        response.setEmail(saved.getEmail());
        response.setId(saved.getId());

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(response);

    }

    public ResponseEntity<List<UserResponseDTO>> getAllUsers(){

        List<UserEntiry> users = userRepository.findAll();

        List<UserResponseDTO> response = new ArrayList<>();

        for(UserEntiry u: users){
            UserResponseDTO dto = new UserResponseDTO();

            dto.setEmail(u.getEmail());
            dto.setId(u.getId());
            dto.setName(u.getName());
            dto.setProfileImage(u.getProfileImage());

            response.add(dto);
        }

        return ResponseEntity.status(HttpStatus.OK)
                .body(response);
    }

    public ResponseEntity<UserResponseDTO> getUser(Long id){
        Optional<UserEntiry> user = userRepository.findById(id);

        if(user.isEmpty()){
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .build();
        }

        UserResponseDTO response = new UserResponseDTO();

        response.setId(user.get().getId());
        response.setEmail(user.get().getEmail());
        response.setName(user.get().getName());
        response.setProfileImage(user.get().getProfileImage());

        return ResponseEntity.status(HttpStatus.OK)
                .body(response);
    }

    public ResponseEntity<UserResponseDTO> updateUser(UserRequestDTO userRequestDTO, Long id){
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        boolean isAdmin = authentication != null && authentication.getAuthorities().stream()
                .anyMatch(authority -> "ROLE_ADMIN".equals(authority.getAuthority()));
        if (!isAdmin && (authentication == null || !String.valueOf(id).equals(authentication.getName()))) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }

        Optional<UserEntiry> user = userRepository.findById(id);

        if(user.isEmpty()){
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .build();
        }

        UserEntiry existingUser = user.get();

        if (userRequestDTO.getName() != null && !userRequestDTO.getName().isBlank()) existingUser.setName(userRequestDTO.getName());
        if (userRequestDTO.getEmail() != null && !userRequestDTO.getEmail().isBlank() && !userRequestDTO.getEmail().equals(existingUser.getEmail())) {
            if (userRepository.findByEmail(userRequestDTO.getEmail()).isPresent()) return ResponseEntity.status(HttpStatus.CONFLICT).build();
            existingUser.setEmail(userRequestDTO.getEmail());
        }
        if (userRequestDTO.getProfileImage() != null) existingUser.setProfileImage(userRequestDTO.getProfileImage());
        if (userRequestDTO.getPassword() != null && !userRequestDTO.getPassword().isBlank()) existingUser.setPassword(passwordEncoder.encode(userRequestDTO.getPassword()));

        UserEntiry saved = userRepository.save(existingUser);

        UserResponseDTO response = new UserResponseDTO();
        response.setId(saved.getId());
        response.setName(saved.getName());
        response.setEmail(saved.getEmail());
        response.setProfileImage(saved.getProfileImage());

        return ResponseEntity.status(HttpStatus.OK)
                .body(response);
    }

    public ResponseEntity<String> deleteUser(Long id){
        Optional<UserEntiry> user = userRepository.findById(id);

        if(user.isEmpty()){
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body("User not found. ID: " + id);
        }

        UserEntiry existUser = user.get();

        userRepository.delete(existUser);

        return ResponseEntity.status(HttpStatus.OK).body("User deleted successfully. ID: " + id);
    }

    public ResponseEntity<LoginResponseDTO> login(UserRequestDTO userRequestDTO){

        if (userRequestDTO.getEmail() == null ||
                userRequestDTO.getEmail().isBlank() ||
                userRequestDTO.getPassword() == null ||
                userRequestDTO.getPassword().isBlank()) {

            return ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
        }


        Optional<UserEntiry> existUser = userRepository.findByEmail(userRequestDTO.getEmail());

        if(existUser.isEmpty()){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        if(!passwordEncoder.matches(userRequestDTO.getPassword(), existUser.get().getPassword())){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        UserEntiry user = existUser.get();
        String role = user.getRole() != null ? user.getRole().name() : UserEntiry.Role.USER.name();
        String token = jwtSecurity.createToken(user.getId(), user.getEmail(), role);
        return ResponseEntity.ok(new LoginResponseDTO(token, "Bearer", jwtSecurity.getTokenLifetimeSeconds()));
    }
}
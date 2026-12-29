package com.ashishdev.userservice.controller;

import com.ashishdev.userservice.dto.UserRequestDTO;
import com.ashishdev.userservice.dto.LoginResponseDTO;
import com.ashishdev.userservice.dto.UserResponseDTO;
import com.ashishdev.userservice.service.UserService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/user")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService){
        this.userService = userService;
    }

    @GetMapping("/getusers")
    public ResponseEntity<List<UserResponseDTO>> getAllUsers(){
        return userService.getAllUsers();
    }

    @PostMapping("/register")
    public ResponseEntity<UserResponseDTO> registerUser(@RequestBody UserRequestDTO userRequestDTO){
        return userService.registerUser(userRequestDTO);
    }

    @GetMapping("/getuser/{id}")
    public ResponseEntity<UserResponseDTO> getUser(@PathVariable Long id){
        return userService.getUser(id);
    }

    @PatchMapping("/updateuser/{id}")
    public ResponseEntity<UserResponseDTO> updateUser(@RequestBody UserRequestDTO userRequestDTO, @PathVariable Long id){
        return userService.updateUser(userRequestDTO, id);
    }

    @DeleteMapping("/deleteuser/{id}")
    public ResponseEntity<String> deleteUser(@PathVariable Long id){
        return userService.deleteUser(id);
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponseDTO> login(@RequestBody UserRequestDTO userRequestDTO){
        return userService.login(userRequestDTO);
    }
}

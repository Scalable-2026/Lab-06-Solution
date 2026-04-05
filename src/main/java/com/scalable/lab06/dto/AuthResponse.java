package com.scalable.lab06.dto;

public record AuthResponse(String token, long expiresIn) {
}

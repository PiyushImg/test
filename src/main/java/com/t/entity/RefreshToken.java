package com.t.entity;


import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;

@Entity
@Table(name = "refresh_tokens")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String token; // Yeh hamara UUID hoga

    @Column(nullable = false)
    private String username; // Kis user ka token hai

    @Column(nullable = false)
    private String role; // USER ya ADMIN (naya access token banate time kaam aayega)

    @Column(nullable = false)
    private Instant expiryDate; // Kab expire hoga (UTC time)
}

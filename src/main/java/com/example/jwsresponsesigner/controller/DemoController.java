package com.example.jwsresponsesigner.controller;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.Map;


@RestController
public class DemoController {

    @GetMapping("/api/hello")
    public Map<String, String> getHello() {
        return Collections.singletonMap("message", "Hello, this response is signed!");
    }

    @PostMapping("/api/echo")
    public Map<String, Object> postEcho(@RequestBody Map<String, Object> payload) {
        return Map.of(
            "status", "received",
            "yourData", payload
        );
    }
    
    @GetMapping(value = "/api/plain", produces = MediaType.TEXT_PLAIN_VALUE)
    public String getPlainText() {
        return "This plain text response will not be signed.";
    }
}


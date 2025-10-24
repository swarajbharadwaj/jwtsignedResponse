package com.example.jwsresponsesigner.controller;

import com.example.jwsresponsesigner.jws.KeyService;
import com.nimbusds.jose.jwk.JWKSet;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class JwksController {

    private final KeyService keyService;

    public JwksController(KeyService keyService) {
        this.keyService = keyService;
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> getJwks() {

        JWKSet jwkSet = new JWKSet(keyService.getPublicKey());
        

        return jwkSet.toJSONObject();
    }
}

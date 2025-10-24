package com.example.jwsresponsesigner.jws;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.springframework.stereotype.Service;

import java.util.UUID;


@Service
public class KeyService {

    private final ECKey ecKey;
    private final String keyId;

    public KeyService() {
        try {

            this.keyId = "es256-" + UUID.randomUUID().toString().substring(0, 8);
            

            this.ecKey = new ECKeyGenerator(Curve.P_256)
                    .keyID(this.keyId)
                    .generate();
            
            System.out.println("************************************************************");
            System.out.println("Generated EC P-256 Key with kid: " + this.keyId);
            System.out.println("************************************************************");
            
        } catch (JOSEException e) {
            throw new RuntimeException("Failed to generate EC key pair", e);
        }
    }


    public ECKey getSigningKey() {
        return this.ecKey;
    }

    public JWK getPublicKey() {
        return this.ecKey.toPublicJWK();
    }
}

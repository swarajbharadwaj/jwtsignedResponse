package com.example.jwsresponsesigner.jws;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.ECKey;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@Service
public class JwsSigningService {

    private final KeyService keyService;
    private final ObjectMapper objectMapper;
    private final JWSHeader jwsHeader;
    private final ECDSASigner signer;

    public JwsSigningService(KeyService keyService, ObjectMapper objectMapper) {
        this.keyService = keyService;
        this.objectMapper = objectMapper;
        
        try {
            // Get the private key for signing
            ECKey signingKey = keyService.getSigningKey();

            // Create the JWS header with algorithm (ES256) and Key ID (kid)
            this.jwsHeader = new JWSHeader.Builder(JWSAlgorithm.ES256)
                    .keyID(signingKey.getKeyID())
                    .build();
            
            // Create the signer instance using the private key
            this.signer = new ECDSASigner(signingKey.toECPrivateKey());

        } catch (JOSEException e) {
            throw new RuntimeException("Failed to initialize JWS signer", e);
        }
    }

    /**
     * Takes an original response body, wraps it, signs it, and returns
     * the new SignedResponse object.
     *
     * @param originalData The original controller response.
     * @return A SignedResponse object containing the data and signature.
     */
    public SignedResponse signResponse(Object originalData) {
        try {
            // Get current timestamp
            long timestamp = Instant.now().getEpochSecond();
            
            // 1. Create the JWS Payload
            // The payload must contain the data AND the timestamp to prevent tampering
            // with either. A client will verify that the 'ts' in the payload
            // matches the 'ts' in the outer response.
            Map<String, Object> payloadMap = new HashMap<>();
            payloadMap.put("data", originalData);
            payloadMap.put("ts", timestamp);

            String payloadJson = objectMapper.writeValueAsString(payloadMap);
            Payload payload = new Payload(payloadJson);

            // 2. Create the JWS Object
            JWSObject jwsObject = new JWSObject(this.jwsHeader, payload);

            // 3. Sign the JWS Object
            jwsObject.sign(this.signer);

            // 4. Serialize to compact JWS string (header.payload.signature)
            String compactJws = jwsObject.serialize();

            // 5. Build the final response wrapper
            return new SignedResponse(
                    originalData,
                    compactJws,
                    keyService.getSigningKey().getKeyID(),
                    JWSAlgorithm.ES256.getName(),
                    timestamp
            );

        } catch (JsonProcessingException e) {
            // Handle JSON serialization errors
            throw new RuntimeException("Failed to serialize response data for signing", e);
        } catch (JOSEException e) {
            // Handle JWS signing errors
            throw new RuntimeException("Failed to sign JWS object", e);
        }
    }
}

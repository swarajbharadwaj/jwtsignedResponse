Spring Boot JWS Response Signer

This project is a Spring Boot application that automatically signs all JSON API responses using a JSON Web Signature (JWS) with the ES256 algorithm (ECDSA P-256 + SHA-256).

This ensures that clients (like mobile apps or other microservices) can verify that the response they receive has not been tampered with in transit.

How It Works

Key Generation: A KeyService generates an in-memory EC P-256 key pair on startup. In production, this service would be modified to load a key from a secure keystore (e.g., PKCS12 file, Vault).

JWKS Endpoint: The JwksController exposes the public key at the standard /.well-known/jwks.json URL. Clients fetch this to get the key for verification.

Response Interception: A ResponseBodyAdvice implementation (SignedResponseAdvice) intercepts all outgoing JSON responses from any @RestController.

Signing: The advice passes the original response body to the JwsSigningService.

Payload Wrapping: The service creates a new response object (SignedResponse) that follows the required structure:

data: The original JSON response.

ts: A Unix timestamp to prevent replay attacks.

alg: "ES256".

kid: The Key ID, so the client knows which key to use from the JWKS endpoint.

sig: The compact-serialized JWS. The payload of this JWS contains a JSON object with both the data and the ts fields, ensuring neither can be tampered with independently.

Endpoints

GET /api/hello: A demo endpoint that returns a simple signed JSON object.

POST /api/echo: A demo endpoint that echoes back a signed version of your POSTed JSON.

GET /.well-known/jwks.json: The public JSON Web Key Set (JWKS) endpoint.

Postman Demo: Proving Tamper-Proofing

This demonstrates how a client can detect a "man-in-the-middle" attack.

1. Get a Valid, Signed Response

Make a GET request to http://localhost:8080/api/hello in Postman.

You will receive a valid, signed response:

{
    "data": {
        "message": "Hello, this response is signed!"
    },
    "sig": "eyJhbGciOiJFUzI1NiIsImtpZCI6ImVzMjU2LTY4M2E4ZjU2In0.eyJkYXRhIjp7Im1lc3NhZ2UiOiJIZWxsbywgdGhpcyByZXNwb25zZSBpcyBzaWduZWQhIn0sInRzIjoxNzI5Nzk4OTg2fQ.h-AIa7eUvB_T1fM0AMP-vB2k7YdYZqpO-h8vflh9YpAX88A-Qo6C5uXFmE-VMp5oHvMfGDBqVV1W-rVRxMvjCw",
    "kid": "es256-683a8f56",
    "alg": "ES256",
    "ts": 1729798986
}


2. Simulate an Attack

Now, copy the raw text of this response. We will simulate an attacker intercepting this response and changing the data without re-signing it.

Change the data.message field:

{
    "data": {
        "message": "Hello, I HAVE TAMPERED WITH THIS!"
    },
    "sig": "eyJhbGciOiJFUzI1NiIsImtpZCI6ImVzMjU2LTY4M2E4ZjU2In0.eyJkYXRhIjp7Im1lc3NhZ2UiOiJIZWxsbywgdGhpcyByZXNwb25zZSBpcyBzaWduZWQhIn0sInRzIjoxNzI5Nzk4OTg2fQ.h-AIa7eUvB_T1fM0AMP-vB2k7YdYZqpO-h8vflh9YpAX88A-Qo6C5uXFmE-VMp5oHvMfGDBqVV1W-rVRxMvjCw",
    "kid": "es256-683a8f56",
    "alg": "ES256",
    "ts": 1729798986
}


This response is now invalid. The sig field still contains the original payload, but the data field has been changed.

3. Verification Fails

A client performing verification will:

Parse the sig string and verify its signature using the public key from /.well-known/jwks.json.

This step will pass! The signature itself is valid.

Extract the payload from inside the sig. The payload will be:
{"data":{"message":"Hello, this response is signed!"},"ts":1729798986}

Compare the data from the payload against the data from the outer response object.

VERIFICATION FAILS!

Payload data: {"message":"Hello, this response is signed!"}

Outer data: {"message":"Hello, I HAVE TAMPERED WITH THIS!"}

The client detects the mismatch and must reject the response.

This proves that any change to the data or ts fields will be caught.

Simple Java Verification Example

Here is a simple Java-based test (e.g., in a client application) to show how to verify the signature.

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;

import java.net.URL;

public class VerifyResponse {

    // This is the tampered response from our Postman demo
    public static final String TAMPERED_RESPONSE = """
    {
        "data": {
            "message": "Hello, I HAVE TAMPERED WITH THIS!"
        },
        "sig": "eyJhbGciOiJFUzI1NiIsImtpZCI6ImVzMjU2LTY4M2E4ZjU2In0.eyJkYXRhIjp7Im1lc3NhZ2UiOiJIZWxsbywgdGhpcyByZXNwb25zZSBpcyBzaWduZWQhIn0sInRzIjoxNzI5Nzk4OTg2fQ.h-AIa7eUvB_T1fM0AMP-vB2k7YdYZqpO-h8vflh9YpAX88A-Qo6C5uXFmE-VMp5oHvMfGDBqVV1W-rVRxMvjCw",
        "kid": "es256-683a8f56",
        "alg": "ES256",
        "ts": 1729798986
    }
    """;

    public static void main(String[] args) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        
        // 1. Fetch the public key set from the server
        JWKSet jwkSet = JWKSet.load(new URL("http://localhost:8080/.well-known/jwks.json"));

        // 2. Parse the (potentially tampered) response
        JsonNode response = mapper.readTree(TAMPERED_RESPONSE);
        
        String kid = response.get("kid").asText();
        String sig = response.get("sig").asText();
        long outerTs = response.get("ts").asLong();
        JsonNode outerData = response.get("data");

        // 3. Find the correct public key
        JWK jwk = jwkSet.getKeyByKeyId(kid);
        if (jwk == null) {
            throw new RuntimeException("No public key found with kid: " + kid);
        }
        ECKey ecPublicKey = jwk.toECKey();

        // 4. Verify the JWS signature
        JWSObject jwsObject = JWSObject.parse(sig);
        JWSVerifier verifier = new ECDSAVerifier(ecPublicKey);

        if (!jwsObject.verify(verifier)) {
            System.out.println("VERIFICATION FAILED: Invalid Signature!");
            return;
        }
        
        System.out.println("JWS Signature is cryptographically valid.");

        // 5. CRITICAL: Verify the payload *matches* the outer data
        String jwsPayloadString = jwsObject.getPayload().toString();
        JsonNode jwsPayload = mapper.readTree(jwsPayloadString);

        JsonNode innerData = jwsPayload.get("data");
        long innerTs = jwsPayload.get("ts").asLong();

        // Check 1: Does the data match?
        if (!innerData.equals(outerData)) {
            System.out.println("VERIFICATION FAILED: Data Tampering Detected!");
            System.out.println("  Expected (from sig): " + innerData);
            System.out.println("  Got (from response): " + outerData);
            return;
        }

        // Check 2: Does the timestamp match?
        if (innerTs != outerTs) {
            System.out.println("VERIFICATION FAILED: Timestamp Tampering Detected!");
            return;
        }
        
        System.out.println("SUCCESS! Response is valid and has not been tampered with.");
    }
}

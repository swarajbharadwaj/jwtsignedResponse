package com.example.jwsresponsesigner.jws;

import com.nimbusds.jose.jwk.JWKSet;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

import java.util.Map;


@RestControllerAdvice
public class SignedResponseAdvice implements ResponseBodyAdvice<Object> {

    private final JwsSigningService jwsSigningService;

    public SignedResponseAdvice(JwsSigningService jwsSigningService) {
        this.jwsSigningService = jwsSigningService;
    }

    @Override
    public boolean supports(MethodParameter returnType, Class<? extends HttpMessageConverter<?>> converterType) {
        return true;
    }

    /**
     * This method is called before the response body is written.
     *
     * @param body The original response body from the controller.
     * @return The new, modified body (our SignedResponse).
     */
    @Override
    public Object beforeBodyWrite(Object body,
                                  MethodParameter returnType,
                                  MediaType selectedContentType,
                                  Class<? extends HttpMessageConverter<?>> selectedConverterType,
                                  ServerHttpRequest request,
                                  ServerHttpResponse response) {

        if (body instanceof SignedResponse) {
            return body;
        }


        if (body instanceof Map && ((Map<?,?>) body).containsKey("keys")) {

             return body;
        }


        if (body instanceof Map && ((Map<?,?>) body).containsKey("error")) {
            return body;
        }


        if (!selectedContentType.includes(MediaType.APPLICATION_JSON)) {
            return body;
        }
        

        if (body == null || body instanceof String) {
            return body;
        }


        System.out.println("SignedResponseAdvice: Signing response for " + request.getURI().getPath());
        return jwsSigningService.signResponse(body);
    }
}

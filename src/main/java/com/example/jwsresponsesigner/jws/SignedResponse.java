package com.example.jwsresponsesigner.jws;

public class SignedResponse {

    private Object data;

    private String sig;

    private String kid;

    private String alg;

    private long ts;


    public SignedResponse(Object data, String sig, String kid, String alg, long ts) {
        this.data = data;
        this.sig = sig;
        this.kid = kid;
        this.alg = alg;
        this.ts = ts;
    }

    public Object getData() {
        return data;
    }

    public void setData(Object data) {
        this.data = data;
    }

    public String getSig() {
        return sig;
    }

    public void setSig(String sig) {
        this.sig = sig;
    }

    public String getKid() {
        return kid;
    }

    public void setKid(String kid) {
        this.kid = kid;
    }

    public String getAlg() {
        return alg;
    }

    public void setAlg(String alg) {
        this.alg = alg;
    }

    public long getTs() {
        return ts;
    }

    public void setTs(long ts) {
        this.ts = ts;
    }
}

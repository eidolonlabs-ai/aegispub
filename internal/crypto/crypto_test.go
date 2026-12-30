package crypto

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestSealerRoundTripAndAAD(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	sealed, err := sealer.Seal([]byte("super-secret-rsa-pem"), "actor-123")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	plain, err := sealer.Open(sealed, "actor-123")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(plain) != "super-secret-rsa-pem" {
		t.Fatalf("got %q, want super-secret-rsa-pem", string(plain))
	}
	if _, err := sealer.Open(sealed, "wrong-actor"); err == nil {
		t.Fatal("expected AAD mismatch error")
	}
}

func TestSignAndVerifyHTTPRequest(t *testing.T) {
	privPEM, pubPEM, err := GenerateRSAKeypair()
	if err != nil {
		t.Fatalf("GenerateRSAKeypair: %v", err)
	}
	priv, err := ParseRSAPrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParseRSAPrivateKey: %v", err)
	}
	pub, err := ParseRSAPublicKey(pubPEM)
	if err != nil {
		t.Fatalf("ParseRSAPublicKey: %v", err)
	}

	body := []byte(`{"type":"Create","id":"https://example.com/act/1"}`)
	req, err := http.NewRequest(http.MethodPost, "https://remote.example/inbox", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := SignRequest(req, body, "https://agents.example.com/users/aria#main-key", priv, now); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if req.Header.Get("Signature-Input") != "" {
		t.Fatal("must not emit RFC 9421 Signature-Input next to a Cavage Signature header")
	}

	parsed, err := ParseCavageSignature(req.Header.Get("Signature"))
	if err != nil {
		t.Fatalf("ParseCavageSignature: %v", err)
	}
	if err := VerifyRequestSignature(req, body, parsed, pub, now); err != nil {
		t.Fatalf("VerifyRequestSignature: %v", err)
	}

	// Tampered body must fail digest verification
	if err := VerifyRequestSignature(req, []byte(`{"tampered":true}`), parsed, pub, now); err == nil {
		t.Fatal("expected tampered body to fail verification")
	}

	// A signature that does not cover (request-target) and host must be rejected
	weak := *parsed
	weak.Headers = []string{"date", "digest"}
	if err := VerifyRequestSignature(req, body, &weak, pub, now); err == nil {
		t.Fatal("expected signature without (request-target)/host coverage to fail")
	}

	// Skew within 15m window succeeds; replay outside 15m window must fail
	if err := VerifyRequestSignature(req, body, parsed, pub, now.Add(10*time.Minute)); err != nil {
		t.Fatalf("expected 10m skew within 15m window to succeed, got: %v", err)
	}
	if err := VerifyRequestSignature(req, body, parsed, pub, now.Add(20*time.Minute)); err == nil {
		t.Fatal("expected expired signature (>15m) to fail verification")
	}
}

func TestHTTPSSignatureInteropQuirks(t *testing.T) {
	privPEM, pubPEM, err := GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ParseRSAPrivateKey(privPEM)
	pub, _ := ParseRSAPublicKey(pubPEM)
	now := time.Now().UTC()
	body := []byte(`{"type":"Create","id":"https://pleroma.example/act/1"}`)

	// 1. Authorization: Signature ... header extraction (and ignoring Bearer)
	reqAuth, _ := http.NewRequest(http.MethodPost, "https://remote.example/inbox", bytes.NewReader(body))
	reqAuth.Header.Set("Authorization", "Bearer some-jwt-token")
	if got := ExtractSignatureHeader(reqAuth); got != "" {
		t.Fatalf("expected Bearer auth to be ignored, got %q", got)
	}
	if err := SignRequest(reqAuth, body, "https://pleroma.example/users/a#main-key", priv, now); err != nil {
		t.Fatal(err)
	}
	rawSig := reqAuth.Header.Get("Signature")
	reqAuth.Header.Del("Signature")
	reqAuth.Header.Set("Authorization", "Signature "+rawSig)
	extracted := ExtractSignatureHeader(reqAuth)
	if extracted != rawSig {
		t.Fatalf("expected Authorization: Signature extraction, got %q", extracted)
	}
	parsed, err := ParseCavageSignature(extracted)
	if err != nil {
		t.Fatalf("ParseCavageSignature: %v", err)
	}
	if err := VerifyRequestSignature(reqAuth, body, parsed, pub, now); err != nil {
		t.Fatalf("VerifyRequestSignature via Authorization header: %v", err)
	}

	// 2. rsa-sha512 + SHA-512 Digest
	req512, _ := http.NewRequest(http.MethodPost, "https://remote.example/inbox", bytes.NewReader(body))
	req512.Header.Set("Date", now.Format(http.TimeFormat))
	req512.Header.Set("Host", "remote.example")
	sum512 := sha512.Sum512(body)
	req512.Header.Set("Digest", "SHA-512="+base64.StdEncoding.EncodeToString(sum512[:]))
	hdrs := []string{"(request-target)", "host", "date", "digest"}
	ss512 := buildCavageSigningString(req512, hdrs, false)
	h512 := sha512.Sum512([]byte(ss512))
	sig512, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA512, h512[:])
	if err != nil {
		t.Fatal(err)
	}
	req512.Header.Set("Signature", fmt.Sprintf(
		`keyId="https://pleroma.example/users/a#main-key",algorithm="rsa-sha512",headers="(request-target) host date digest",signature="%s"`,
		base64.StdEncoding.EncodeToString(sig512),
	))
	p512, err := ParseCavageSignature(ExtractSignatureHeader(req512))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRequestSignature(req512, body, p512, pub, now); err != nil {
		t.Fatalf("expected rsa-sha512 verification to pass, got: %v", err)
	}

	// 3. (request-target) query-string omission fallback
	reqQ, _ := http.NewRequest(http.MethodPost, "https://remote.example/inbox?source=fed", bytes.NewReader(body))
	reqQ.Header.Set("Date", now.Format(http.TimeFormat))
	reqQ.Header.Set("Host", "remote.example")
	sum256 := sha256.Sum256(body)
	reqQ.Header.Set("Digest", "SHA-256="+base64.StdEncoding.EncodeToString(sum256[:]))
	ssNoQuery := buildCavageSigningString(reqQ, hdrs, true)
	hNoQuery := sha256.Sum256([]byte(ssNoQuery))
	sigNoQuery, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hNoQuery[:])
	if err != nil {
		t.Fatal(err)
	}
	reqQ.Header.Set("Signature", fmt.Sprintf(
		`keyId="https://pleroma.example/users/a#main-key",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="%s"`,
		base64.StdEncoding.EncodeToString(sigNoQuery),
	))
	pQ, err := ParseCavageSignature(ExtractSignatureHeader(reqQ))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRequestSignature(reqQ, body, pQ, pub, now); err != nil {
		t.Fatalf("expected query-omitted (request-target) fallback to pass, got: %v", err)
	}
}

func TestWebhookHMAC(t *testing.T) {
	sig := SignWebhook("my-secret", "1700000000", []byte(`{"event":"note.received"}`))
	if !VerifyWebhook("my-secret", "1700000000", []byte(`{"event":"note.received"}`), sig) {
		t.Fatal("expected valid webhook signature")
	}
	if VerifyWebhook("my-secret", "1700000001", []byte(`{"event":"note.received"}`), sig) {
		t.Fatal("expected wrong timestamp to fail")
	}
}

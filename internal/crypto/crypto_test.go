package crypto

import (
	"bytes"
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
	if err := SignRequest(req, body, "https://social.eidolonlabs.ai/users/aria#main-key", priv, now); err != nil {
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

	// Replay outside 5m window must fail
	if err := VerifyRequestSignature(req, body, parsed, pub, now.Add(10*time.Minute)); err == nil {
		t.Fatal("expected expired signature to fail verification")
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

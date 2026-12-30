package crypto

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const MaxSignatureClockSkew = 15 * time.Minute

// SignRequest signs an outbound HTTP request with draft-cavage-http-signatures-12 (rsa-sha256),
// the widely supported ActivityPub signing scheme. RFC 9421 is intentionally not
// emitted: sending Signature-Input next to a Cavage Signature header makes RFC 9421-aware servers
// try to parse the Cavage header as an RFC 9421 dictionary and reject the request. Proper RFC 9421
// support needs "double-knock" (retry with the other scheme) and is tracked separately.
func SignRequest(req *http.Request, body []byte, keyID string, privKey *rsa.PrivateKey, now time.Time) error {
	if privKey == nil {
		return errors.New("nil private key")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	dateStr := now.Format(http.TimeFormat)
	req.Header.Set("Date", dateStr)
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	req.Header.Set("Host", host)

	signedHeaders := []string{"(request-target)", "host", "date"}
	if len(body) > 0 || req.Method == http.MethodPost || req.Method == http.MethodPut {
		sum := sha256.Sum256(body)
		digestB64 := base64.StdEncoding.EncodeToString(sum[:])
		req.Header.Set("Digest", "SHA-256="+digestB64)
		signedHeaders = append(signedHeaders, "digest")
	}

	signingString := buildCavageSigningString(req, signedHeaders, false)
	hashed := sha256.Sum256([]byte(signingString))
	sigBytes, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, hashed[:])
	if err != nil {
		return fmt.Errorf("rsa sign cavage: %w", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	req.Header.Set("Signature", fmt.Sprintf(
		`keyId="%s",algorithm="rsa-sha256",headers="%s",signature="%s"`,
		keyID,
		strings.Join(signedHeaders, " "),
		sigB64,
	))

	return nil
}

// ParsedSignature holds the parsed fields of an inbound Cavage HTTP Signature header.
type ParsedSignature struct {
	KeyID     string
	Algorithm string
	Headers   []string
	Signature []byte
}

// ExtractSignatureHeader returns the raw Cavage HTTP Signature parameters from either the
// Signature header or an Authorization: Signature ... header (used by Pleroma, Akkoma, and
// some httpsig clients). Non-Signature Authorization schemes (such as Bearer) are ignored.
func ExtractSignatureHeader(r *http.Request) string {
	if r == nil {
		return ""
	}
	if sig := strings.TrimSpace(r.Header.Get("Signature")); sig != "" {
		return sig
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) >= 10 && strings.EqualFold(auth[:10], "Signature ") {
		return strings.TrimSpace(auth[10:])
	}
	return ""
}

// ParseCavageSignature parses the HTTP Signature header (or Authorization: Signature value).
func ParseCavageSignature(header string) (*ParsedSignature, error) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) >= 10 && strings.EqualFold(trimmed[:10], "Signature ") {
		trimmed = strings.TrimSpace(trimmed[10:])
	}
	if trimmed == "" {
		return nil, errors.New("missing Signature header")
	}
	params := map[string]string{}
	// Split on commas outside quotes
	var parts []string
	var cur strings.Builder
	inQuotes := false
	for _, ch := range trimmed {
		switch ch {
		case '"':
			inQuotes = !inQuotes
			cur.WriteRune(ch)
		case ',':
			if !inQuotes {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteRune(ch)
		default:
			cur.WriteRune(ch)
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}

	for _, part := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"`)
		params[k] = v
	}

	if params["keyId"] == "" || params["signature"] == "" {
		return nil, errors.New("Signature header missing keyId or signature")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(params["signature"])
	if err != nil {
		return nil, fmt.Errorf("decode signature base64: %w", err)
	}
	headers := []string{"date"}
	if params["headers"] != "" {
		headers = strings.Fields(strings.ToLower(params["headers"]))
	}
	alg := strings.ToLower(params["algorithm"])
	if alg == "" {
		alg = "rsa-sha256"
	}
	return &ParsedSignature{
		KeyID:     params["keyId"],
		Algorithm: alg,
		Headers:   headers,
		Signature: sigBytes,
	}, nil
}

// VerifyRequestSignature verifies Date skew, Digest (for POST/PUT), and RSA-SHA256 Cavage signature.
func VerifyRequestSignature(req *http.Request, body []byte, parsed *ParsedSignature, pubKey *rsa.PublicKey, now time.Time) error {
	if pubKey == nil {
		return errors.New("nil public key")
	}
	if parsed == nil {
		return errors.New("nil parsed signature")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Verify Date header within replay window.
	dateHdr := strings.TrimSpace(req.Header.Get("Date"))
	if dateHdr == "" {
		return errors.New("missing Date header")
	}
	reqTime, err := http.ParseTime(dateHdr)
	if err != nil {
		return fmt.Errorf("invalid Date header: %w", err)
	}
	diff := now.Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxSignatureClockSkew {
		return fmt.Errorf("Date header outside replay window (%s skew)", diff)
	}

	// Verify Digest header on requests with body.
	if req.Method == http.MethodPost || req.Method == http.MethodPut {
		digestHdr := strings.TrimSpace(req.Header.Get("Digest"))
		if digestHdr == "" {
			return errors.New("missing Digest header on POST/PUT")
		}
		if err := VerifyDigest(digestHdr, body); err != nil {
			return err
		}
		hasDigest := false
		for _, h := range parsed.Headers {
			if h == "digest" {
				hasDigest = true
				break
			}
		}
		if !hasDigest {
			return errors.New("Signature headers must cover digest on POST/PUT")
		}
	}

	var hashAlg crypto.Hash
	switch parsed.Algorithm {
	case "rsa-sha256", "hs2019":
		hashAlg = crypto.SHA256
	case "rsa-sha512":
		hashAlg = crypto.SHA512
	default:
		return fmt.Errorf("unsupported signature algorithm %q", parsed.Algorithm)
	}

	// The signature must bind the method/path and host, or a captured signed body could be
	// replayed to a different inbox within the Date window.
	covered := map[string]bool{}
	for _, h := range parsed.Headers {
		covered[h] = true
	}
	for _, required := range []string{"(request-target)", "host", "date"} {
		if !covered[required] {
			return fmt.Errorf("Signature headers must cover %s", required)
		}
	}

	verifyWith := func(omitQuery bool) error {
		signingString := buildCavageSigningString(req, parsed.Headers, omitQuery)
		var digest []byte
		if hashAlg == crypto.SHA512 {
			sum := sha512.Sum512([]byte(signingString))
			digest = sum[:]
		} else {
			sum := sha256.Sum256([]byte(signingString))
			digest = sum[:]
		}
		return rsa.VerifyPKCS1v15(pubKey, hashAlg, digest, parsed.Signature)
	}

	if err := verifyWith(false); err != nil {
		// Some Fediverse implementations omit query strings from (request-target).
		if req.URL != nil && req.URL.RawQuery != "" {
			if retryErr := verifyWith(true); retryErr == nil {
				return nil
			}
		}
		return fmt.Errorf("signature verification failed: %w", err)
	}
	return nil
}

// VerifyDigest verifies a SHA-256 or SHA-512 Digest header ("SHA-256=<b64>", "SHA-512=<b64>").
func VerifyDigest(digestHeader string, body []byte) error {
	sum256 := sha256.Sum256(body)
	expected256 := base64.StdEncoding.EncodeToString(sum256[:])
	sum512 := sha512.Sum512(body)
	expected512 := base64.StdEncoding.EncodeToString(sum512[:])

	verifiedAny := false
	for _, part := range strings.Split(digestHeader, ",") {
		part = strings.TrimSpace(part)
		alg, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		alg = strings.ToLower(strings.TrimSpace(alg))
		val = strings.TrimSpace(val)
		switch alg {
		case "sha-256":
			if val != expected256 {
				return errors.New("SHA-256 Digest mismatch")
			}
			verifiedAny = true
		case "sha-512":
			if val != expected512 {
				return errors.New("SHA-512 Digest mismatch")
			}
			verifiedAny = true
		}
	}
	if !verifiedAny {
		return errors.New("Digest header missing supported SHA-256 or SHA-512 algorithm")
	}
	return nil
}

func buildCavageSigningString(req *http.Request, headers []string, omitQuery bool) string {
	lines := make([]string, 0, len(headers))
	for _, h := range headers {
		h = strings.ToLower(strings.TrimSpace(h))
		switch h {
		case "(request-target)":
			var target string
			if omitQuery && req.URL != nil {
				target = req.URL.EscapedPath()
				if target == "" {
					target = "/"
				}
			} else {
				target = req.URL.RequestURI()
			}
			lines = append(lines, fmt.Sprintf("(request-target): %s %s", strings.ToLower(req.Method), target))
		case "host":
			host := req.Host
			if host == "" && req.URL != nil {
				host = req.URL.Host
			}
			lines = append(lines, "host: "+host)
		default:
			vals := req.Header.Values(h)
			lines = append(lines, fmt.Sprintf("%s: %s", h, strings.Join(vals, ", ")))
		}
	}
	return strings.Join(lines, "\n")
}

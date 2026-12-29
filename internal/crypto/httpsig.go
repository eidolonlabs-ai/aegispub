package crypto

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const MaxSignatureClockSkew = 5 * time.Minute

// SignRequest signs an outbound HTTP request with both draft-cavage-http-signatures-12
// (required by Mastodon/GoToSocial/Pleroma) and RFC 9421 Signature-Input/Signature headers.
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
		req.Header.Set("Content-Digest", fmt.Sprintf("sha-256=:%s:", digestB64))
		signedHeaders = append(signedHeaders, "digest")
	}

	signingString := buildCavageSigningString(req, signedHeaders)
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

	// Also emit RFC 9421 Signature-Input / Signature for modern ActivityPub servers.
	created := now.Unix()
	components := `("@method" "@target-uri" "@authority" "date"`
	if req.Header.Get("Content-Digest") != "" {
		components += ` "content-digest"`
	}
	components += `)`
	sigParams := fmt.Sprintf(`%s;created=%d;keyid="%s";alg="rsa-v1_5-sha256"`, components, created, keyID)
	rfcBase := buildRFC9421SigningBase(req, req.Header.Get("Content-Digest") != "", sigParams)
	rfcHash := sha256.Sum256([]byte(rfcBase))
	rfcSig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, rfcHash[:])
	if err == nil {
		req.Header.Set("Signature-Input", "sig1="+sigParams)
		req.Header.Set("Signature-RFC9421", fmt.Sprintf("sig1=:%s:", base64.StdEncoding.EncodeToString(rfcSig)))
	}

	return nil
}

// ParsedSignature holds the parsed fields of an inbound Cavage HTTP Signature header.
type ParsedSignature struct {
	KeyID     string
	Algorithm string
	Headers   []string
	Signature []byte
}

// ParseCavageSignature parses the HTTP Signature header.
func ParseCavageSignature(header string) (*ParsedSignature, error) {
	if strings.TrimSpace(header) == "" {
		return nil, errors.New("missing Signature header")
	}
	params := map[string]string{}
	// Split on commas outside quotes
	var parts []string
	var cur strings.Builder
	inQuotes := false
	for _, ch := range header {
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

	if parsed.Algorithm != "rsa-sha256" && parsed.Algorithm != "hs2019" {
		return fmt.Errorf("unsupported signature algorithm %q", parsed.Algorithm)
	}

	signingString := buildCavageSigningString(req, parsed.Headers)
	hashed := sha256.Sum256([]byte(signingString))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hashed[:], parsed.Signature); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}
	return nil
}

// VerifyDigest verifies a SHA-256 Digest header ("SHA-256=<b64>").
func VerifyDigest(digestHeader string, body []byte) error {
	sum := sha256.Sum256(body)
	expected := base64.StdEncoding.EncodeToString(sum[:])
	for _, part := range strings.Split(digestHeader, ",") {
		part = strings.TrimSpace(part)
		alg, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(alg), "sha-256") {
			if strings.TrimSpace(val) == expected {
				return nil
			}
			return errors.New("SHA-256 Digest mismatch")
		}
	}
	return errors.New("Digest header missing SHA-256 algorithm")
}

func buildCavageSigningString(req *http.Request, headers []string) string {
	lines := make([]string, 0, len(headers))
	for _, h := range headers {
		h = strings.ToLower(strings.TrimSpace(h))
		switch h {
		case "(request-target)":
			target := req.URL.RequestURI()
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

func buildRFC9421SigningBase(req *http.Request, hasContentDigest bool, sigParams string) string {
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	lines := []string{
		fmt.Sprintf(`"@method": %s`, req.Method),
		fmt.Sprintf(`"@target-uri": %s`, req.URL.String()),
		fmt.Sprintf(`"@authority": %s`, host),
		fmt.Sprintf(`"date": %s`, req.Header.Get("Date")),
	}
	if hasContentDigest {
		lines = append(lines, fmt.Sprintf(`"content-digest": %s`, req.Header.Get("Content-Digest")))
	}
	lines = append(lines, fmt.Sprintf(`"@signature-params": %s`, sigParams))
	return strings.Join(lines, "\n")
}

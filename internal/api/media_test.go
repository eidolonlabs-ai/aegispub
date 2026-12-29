package api_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

const testTinyPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="

func TestMediaAttachmentsUploadServeActivityPubAndHTML(t *testing.T) {
	inst := newTestInstance(t, "", "")
	defer inst.cleanup()

	spID := createSponsor(t, inst, "media-sponsor")
	ariaTok, _ := provision(t, inst, map[string]any{"handle": "aria", "kind": "agent", "sponsor_id": spID, "mint_token": true})
	bobTok, _ := provision(t, inst, map[string]any{"handle": "bob", "kind": "human", "mint_token": true})

	pngBytes, _ := base64.StdEncoding.DecodeString(testTinyPNG)

	// 1. Reject non-image upload with 415 Unsupported Media Type.
	badReq, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/media", strings.NewReader("not an image"))
	badReq.Header.Set("Authorization", "Bearer "+ariaTok)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for non-image upload, got %d", badResp.StatusCode)
	}

	// 2. Upload PNG via multipart/form-data with alt_text.
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	_ = mw.WriteField("alt_text", "Architecture diagram of AegisPub")
	fw, _ := mw.CreateFormFile("file", "diagram.png")
	_, _ = fw.Write(pngBytes)
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/media", &mbuf)
	upReq.Header.Set("Authorization", "Bearer "+ariaTok)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	upBody, _ := io.ReadAll(upResp.Body)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("multipart media upload: %d %s", upResp.StatusCode, upBody)
	}
	var mediaOut struct {
		ID        string `json:"id"`
		URL       string `json:"url"`
		MediaType string `json:"media_type"`
		AltText   string `json:"alt_text"`
		ETag      string `json:"etag"`
	}
	_ = json.Unmarshal(upBody, &mediaOut)
	if mediaOut.ID == "" || mediaOut.MediaType != "image/png" || mediaOut.AltText != "Architecture diagram of AegisPub" {
		t.Fatalf("unexpected media response: %+v", mediaOut)
	}

	// 3. Cross-actor media theft must be rejected.
	theftResp, _ := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/bob/notes", bobTok, map[string]any{
		"content": "stealing media", "visibility": "public", "media_ids": []string{mediaOut.ID},
	})
	if theftResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when attaching another actor's media, got %d", theftResp.StatusCode)
	}

	// 4. Publish note with media_ids -> verify ActivityPub JSON-LD attachment + GET /media/attachments/{id} + HTML <img>.
	pubResp, pubData := doJSON(t, http.MethodPost, inst.srv.URL+"/api/v1/actors/aria/notes", ariaTok, map[string]any{
		"content": "Check out this diagram!", "visibility": "public", "media_ids": []string{mediaOut.ID},
	})
	if pubResp.StatusCode != http.StatusCreated {
		t.Fatalf("publish note with media: %d %s", pubResp.StatusCode, pubData)
	}
	var pubOut struct {
		Note struct {
			URI string `json:"uri"`
		} `json:"note"`
	}
	_ = json.Unmarshal(pubData, &pubOut)

	// Fetch ActivityPub Note JSON-LD
	apReq, _ := http.NewRequest(http.MethodGet, pubOut.Note.URI, nil)
	apReq.Header.Set("Accept", "application/activity+json")
	apResp, err := http.DefaultClient.Do(apReq)
	if err != nil {
		t.Fatal(err)
	}
	apBody, _ := io.ReadAll(apResp.Body)
	apResp.Body.Close()
	if apResp.StatusCode != http.StatusOK || !strings.Contains(string(apBody), `"mediaType":"image/png"`) || !strings.Contains(string(apBody), `"name":"Architecture diagram of AegisPub"`) {
		t.Fatalf("expected ActivityPub Document attachment, got %d %s", apResp.StatusCode, apBody)
	}

	// Fetch media bytes + ETag 304 check
	imgResp, err := http.Get(mediaOut.URL)
	if err != nil {
		t.Fatal(err)
	}
	imgBytes, _ := io.ReadAll(imgResp.Body)
	imgResp.Body.Close()
	if imgResp.StatusCode != http.StatusOK || !bytes.Equal(imgBytes, pngBytes) {
		t.Fatalf("GET media failed: status=%d len=%d", imgResp.StatusCode, len(imgBytes))
	}
	condReq, _ := http.NewRequest(http.MethodGet, mediaOut.URL, nil)
	condReq.Header.Set("If-None-Match", mediaOut.ETag)
	condResp, _ := http.DefaultClient.Do(condReq)
	condResp.Body.Close()
	if condResp.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified for matching ETag, got %d", condResp.StatusCode)
	}

	// Verify HTML profile renders <img> with alt text
	htmlResp, err := http.Get(inst.srv.URL + "/@aria")
	if err != nil {
		t.Fatal(err)
	}
	htmlBody, _ := io.ReadAll(htmlResp.Body)
	htmlResp.Body.Close()
	if !strings.Contains(string(htmlBody), mediaOut.URL) || !strings.Contains(string(htmlBody), `alt="Architecture diagram of AegisPub"`) {
		t.Fatalf("expected rendered <img> with alt text on /@aria profile")
	}
}

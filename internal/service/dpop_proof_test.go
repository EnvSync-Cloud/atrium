package service

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestDPoPRotationClaimsRoundTrip(t *testing.T) {
	svc := NewDPoPService()
	current, err := svc.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	next, err := svc.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	currentJKT, err := svc.GetPublicKeyThumbprint(&current.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	nextJKT, err := svc.GetPublicKeyThumbprint(&next.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	uri := "https://issuer.example/oauth/token"
	proof, err := svc.CreateDPoPProofWithClaims(current, http.MethodPost, uri, "", nextJKT, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.ValidateDPoPProof(t.Context(), proof, http.MethodPost, uri, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.JKT != currentJKT || got.DPoPJKT != nextJKT || got.PrevJKT != "" {
		t.Fatalf("current proof %+v", got)
	}
	bind, err := svc.CreateDPoPProofWithClaims(next, http.MethodPost, uri, "", "", currentJKT)
	if err != nil {
		t.Fatal(err)
	}
	got, err = svc.ValidateDPoPProof(t.Context(), bind, http.MethodPost, uri, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.JKT != nextJKT || got.PrevJKT != currentJKT || got.DPoPJKT != "" {
		t.Fatalf("bind proof %+v", got)
	}
}

func TestDPoPRejectsAMissingTypeAndAStaleProof(t *testing.T) {
	svc := NewDPoPService()
	svc.SetMaxAge(time.Minute)
	key, err := svc.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := svc.CreateDPoPProof(key, http.MethodPost, "https://issuer.example/oauth/token", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateDPoPProof(t.Context(), proof, http.MethodPost, "https://issuer.example/oauth/token", ""); err != nil {
		t.Fatal(err)
	}

	token, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(proof, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	claims := token.Claims.(jwt.MapClaims)
	claims["iat"] = time.Now().Add(-2 * time.Minute).Unix()
	stale := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	stale.Header["typ"] = "dpop+jwt"
	stale.Header["jwk"] = token.Header["jwk"]
	raw, err := stale.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateDPoPProof(t.Context(), raw, http.MethodPost, "https://issuer.example/oauth/token", ""); err == nil {
		t.Fatal("stale proof accepted")
	}

	untyped := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"htm": http.MethodPost,
		"htu": "https://issuer.example/oauth/token",
		"iat": time.Now().Unix(),
		"jti": "fresh",
	})
	untyped.Header["jwk"] = token.Header["jwk"]
	raw, err = untyped.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateDPoPProof(t.Context(), raw, http.MethodPost, "https://issuer.example/oauth/token", ""); err == nil {
		t.Fatal("proof without typ accepted")
	}
}

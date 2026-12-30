package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/telemetry"
)

type storedKey struct {
	Kid       string
	Alg       string
	Status    string
	RSA       *rsa.PrivateKey
	EC        *ecdsa.PrivateKey
	CreatedAt time.Time
	RetireAt  time.Time
}

func LoadKeySet(db database.SQL) (*KeySet, error) {
	defer telemetry.Step("oidc.LoadKeySet")()
	ks := &KeySet{db: db}
	if db == nil {
		return newMemoryKeySet()
	}
	rows, err := db.Query(`SELECT kid, alg, status, private_pem, COALESCE(created_at, ''), COALESCE(retire_at, '') FROM signing_keys`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var kid, alg, status, pemText, created, retire string
		if err := rows.Scan(&kid, &alg, &status, &pemText, &created, &retire); err != nil {
			return nil, err
		}
		key, err := parsePrivatePEM(alg, pemText)
		if err != nil {
			return nil, err
		}
		item := storedKey{Kid: kid, Alg: alg, Status: status, RSA: key.RSA, EC: key.EC}
		if created != "" {
			item.CreatedAt, _ = time.Parse(time.RFC3339, created)
		}
		if retire != "" {
			item.RetireAt, _ = time.Parse(time.RFC3339, retire)
		}
		ks.keys = append(ks.keys, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if ks.active("RS256") == nil {
		if err := ks.generate("RS256"); err != nil {
			return nil, err
		}
	}
	if ks.active("ES256") == nil {
		if err := ks.generate("ES256"); err != nil {
			return nil, err
		}
	}
	return ks, nil
}

func newMemoryKeySet() (*KeySet, error) {
	defer telemetry.Step("oidc.newMemoryKeySet")()
	ks := &KeySet{}
	if err := ks.generate("RS256"); err != nil {
		return nil, err
	}
	if err := ks.generate("ES256"); err != nil {
		return nil, err
	}
	return ks, nil
}

func (ks *KeySet) generate(alg string) error {
	defer telemetry.Step("oidc.KeySet.generate")()
	item := storedKey{Alg: alg, Status: "active", Kid: generateKid(), CreatedAt: time.Now().UTC()}
	var pemText string
	var err error
	switch alg {
	case "RS256":
		item.RSA, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		pemText = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(item.RSA)}))
	case "ES256":
		item.EC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		b, err := x509.MarshalECPrivateKey(item.EC)
		if err != nil {
			return err
		}
		pemText = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}))
	default:
		return fmt.Errorf("unknown alg %s", alg)
	}
	ks.mu.Lock()
	ks.keys = append(ks.keys, item)
	ks.epoch.Add(1)
	ks.mu.Unlock()
	if ks.db == nil {
		return nil
	}
	_, err = ks.db.Exec(`INSERT INTO signing_keys (kid, alg, status, private_pem, created_at) VALUES (?, ?, 'active', ?, ?)`,
		item.Kid, alg, pemText, item.CreatedAt.Format(time.RFC3339))
	return err
}

// Rotate retires the active key for each algorithm and creates a replacement.
func (ks *KeySet) Rotate(retain time.Duration) error {
	defer telemetry.Step("oidc.KeySet.Rotate")()
	if retain <= 0 {
		retain = 48 * time.Hour
	}
	for _, alg := range []string{"RS256", "ES256"} {
		current := ks.active(alg)
		if err := ks.generate(alg); err != nil {
			return err
		}
		if current == nil {
			continue
		}
		retire := time.Now().Add(retain).UTC()
		ks.mu.Lock()
		for i := range ks.keys {
			if ks.keys[i].Kid == current.Kid {
				ks.keys[i].Status = "retired"
				ks.keys[i].RetireAt = retire
			}
		}
		ks.epoch.Add(1)
		ks.mu.Unlock()
		if ks.db != nil {
			_, err := ks.db.Exec(`UPDATE signing_keys SET status = 'retired', retire_at = ? WHERE kid = ?`, retire.Format(time.RFC3339), current.Kid)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (ks *KeySet) active(alg string) *storedKey {
	defer telemetry.Step("oidc.KeySet.active")()
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	for i := range ks.keys {
		if ks.keys[i].Alg == alg && ks.keys[i].Status == "active" {
			return &ks.keys[i]
		}
	}
	return nil
}

func (ks *KeySet) GetRSAKey() (*rsa.PrivateKey, string) {
	defer telemetry.Step("oidc.KeySet.GetRSAKey")()
	key := ks.active("RS256")
	if key == nil {
		return nil, ""
	}
	return key.RSA, key.Kid
}

func (ks *KeySet) GetECKey() (*ecdsa.PrivateKey, string) {
	defer telemetry.Step("oidc.KeySet.GetECKey")()
	key := ks.active("ES256")
	if key == nil {
		return nil, ""
	}
	return key.EC, key.Kid
}

func (ks *KeySet) publicByKid(kid string) (any, bool) {
	defer telemetry.Step("oidc.KeySet.publicByKid")()
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	for _, key := range ks.keys {
		if key.Kid != kid {
			continue
		}
		if key.RSA != nil {
			return &key.RSA.PublicKey, true
		}
		if key.EC != nil {
			return &key.EC.PublicKey, true
		}
	}
	return nil, false
}

// Reload replaces the in-memory keys with the rows in signing_keys.
// Restore calls this after it commits, so /oidc/jwks matches the file
// without a process restart.
func (ks *KeySet) Reload() error {
	defer telemetry.Step("oidc.KeySet.Reload")()
	if ks == nil || ks.db == nil {
		return nil
	}
	rows, err := ks.db.Query(`SELECT kid, alg, status, private_pem, COALESCE(created_at, ''), COALESCE(retire_at, '') FROM signing_keys`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var next []storedKey
	for rows.Next() {
		var kid, alg, status, pemText, created, retire string
		if err := rows.Scan(&kid, &alg, &status, &pemText, &created, &retire); err != nil {
			return err
		}
		key, err := parsePrivatePEM(alg, pemText)
		if err != nil {
			return err
		}
		item := storedKey{Kid: kid, Alg: alg, Status: status, RSA: key.RSA, EC: key.EC}
		if created != "" {
			item.CreatedAt, _ = time.Parse(time.RFC3339, created)
		}
		if retire != "" {
			item.RetireAt, _ = time.Parse(time.RFC3339, retire)
		}
		next = append(next, item)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	ks.mu.Lock()
	ks.keys = next
	ks.epoch.Add(1)
	ks.mu.Unlock()
	return nil
}

// SigningKeyInfo is the public description of one tenant signing key.
type SigningKeyInfo struct {
	Kid       string `json:"kid"`
	Alg       string `json:"alg"`
	Kty       string `json:"kty"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at,omitempty"`
	RetireAt  string `json:"retire_at,omitempty"`
}

// SigningKeys lists the issuer RSA and EC keys. Private key material is not included.
// status is active, retiring, or expired.
func (ks *KeySet) SigningKeys() []SigningKeyInfo {
	defer telemetry.Step("oidc.KeySet.SigningKeys")()
	if ks == nil {
		return nil
	}
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	now := time.Now()
	out := make([]SigningKeyInfo, 0)
	for _, key := range ks.keys {
		if key.RSA == nil && key.EC == nil {
			continue
		}
		info := SigningKeyInfo{Kid: key.Kid, Alg: key.Alg, Kty: "EC", Status: "expired"}
		if key.RSA != nil {
			info.Kty = "RSA"
		}
		switch {
		case key.Status == "active":
			info.Status = "active"
		case key.RetireAt.After(now):
			info.Status = "retiring"
		}
		if !key.CreatedAt.IsZero() {
			info.CreatedAt = key.CreatedAt.UTC().Format(time.RFC3339)
		}
		if !key.RetireAt.IsZero() {
			info.RetireAt = key.RetireAt.UTC().Format(time.RFC3339)
		}
		out = append(out, info)
	}
	return out
}

func (ks *KeySet) ToJWKS() JWKS {
	defer telemetry.Step("oidc.KeySet.ToJWKS")()
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	now := time.Now()
	out := JWKS{}
	for _, key := range ks.keys {
		if key.Status != "active" && (key.RetireAt.IsZero() || !key.RetireAt.After(now)) {
			continue
		}
		if key.RSA == nil && key.EC == nil {
			continue
		}
		out.Keys = append(out.Keys, publicJWK(key))
	}
	return out
}

func publicJWK(key storedKey) JWK {
	defer telemetry.Step("oidc.publicJWK")()
	if key.RSA != nil {
		return JWK{
			Kty: "RSA", Kid: key.Kid, Use: "sig", Alg: "RS256",
			N: base64.RawURLEncoding.EncodeToString(key.RSA.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(bigIntBytes(key.RSA.E)),
		}
	}
	ecdhKey, _ := key.EC.PublicKey.ECDH()
	raw := ecdhKey.Bytes()
	return JWK{
		Kty: "EC", Kid: key.Kid, Use: "sig", Alg: "ES256", Crv: "P-256",
		X: base64.RawURLEncoding.EncodeToString(raw[1:33]),
		Y: base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}

func bigIntBytes(e int) []byte {
	defer telemetry.Step("oidc.bigIntBytes")()
	if e == 0 {
		return []byte{0}
	}
	var out []byte
	for v := e; v > 0; v >>= 8 {
		out = append([]byte{byte(v)}, out...)
	}
	return out
}

func parsePrivatePEM(alg, text string) (storedKey, error) {
	defer telemetry.Step("oidc.parsePrivatePEM")()
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return storedKey{}, fmt.Errorf("invalid private key pem")
	}
	switch alg {
	case "RS256":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return storedKey{}, err
		}
		return storedKey{RSA: key}, nil
	case "ES256":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return storedKey{}, err
		}
		return storedKey{EC: key}, nil
	case "Ed25519":
		if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
			return storedKey{}, err
		}
		return storedKey{}, nil
	default:
		return storedKey{}, fmt.Errorf("unknown alg %s", alg)
	}
}

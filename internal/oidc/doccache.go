package oidc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/telemetry"
)

var jsonBufPool = sync.Pool{New: func() any {
	return bytes.NewBuffer(make([]byte, 0, 512))
}}

func writeJSONValue(w http.ResponseWriter, data any) {
	defer telemetry.Step("oidc.writeJSONValue")()
	body := marshalJSON(data)
	if body == nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func marshalJSON(data any) []byte {
	buf := jsonBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	err := json.NewEncoder(buf).Encode(data)
	if err != nil {
		if buf.Cap() <= 64*1024 {
			jsonBufPool.Put(buf)
		}
		return nil
	}
	body := append([]byte(nil), buf.Bytes()...)
	if buf.Cap() <= 64*1024 {
		jsonBufPool.Put(buf)
	}
	return body
}

func (h *Handler) jwksJSON() ([]byte, error) {
	defer telemetry.Step("oidc.Handler.jwksJSON")()
	key := h.jwksCacheKey()
	if body, ok := h.cachedDoc(&h.jwksBody, key); ok {
		return body, nil
	}
	v, err, _ := h.jwksFlight.Do(key, func() (any, error) {
		if body, ok := h.cachedDoc(&h.jwksBody, key); ok {
			return body, nil
		}
		body, err := h.buildJWKS()
		if err != nil {
			return nil, err
		}
		h.storeDoc(&h.jwksBody, key, body)
		return body, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]byte), nil
}

func (h *Handler) jwksCacheKey() string {
	var epoch, pub uint64
	if h != nil && h.keySet != nil {
		epoch = h.keySet.epoch.Load()
	}
	if h != nil && h.clients != nil {
		pub = h.clients.PublicationEpoch()
	}
	// Retiring keys leave the document when their retain window passes.
	// The bucket rebuilds that case without caching a revoked session or token.
	return fmt.Sprintf("%d:%d:%d", epoch, pub, time.Now().Unix()/15)
}

func (h *Handler) buildJWKS() ([]byte, error) {
	jwks := h.keySet.ToJWKS()
	if h != nil && h.clients != nil {
		extra, err := h.clients.PublishedClientSigningKeys(time.Now())
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, key := range jwks.Keys {
			seen[key.Kid] = true
		}
		for _, row := range extra {
			var jwk JWK
			if json.Unmarshal([]byte(row.PublicJWK), &jwk) != nil || jwk.Kid == "" || seen[jwk.Kid] {
				continue
			}
			seen[jwk.Kid] = true
			jwks.Keys = append(jwks.Keys, jwk)
		}
	}
	body := marshalJSON(jwks)
	if body == nil {
		return nil, fmt.Errorf("jwks")
	}
	return body, nil
}

func (h *Handler) discoveryJSON() []byte {
	defer telemetry.Step("oidc.Handler.discoveryJSON")()
	key := h.discoveryKey()
	if body, ok := h.cachedDoc(&h.discoveryBody, key); ok {
		return body
	}
	v, _, _ := h.discoveryFlight.Do(key, func() (any, error) {
		if body, ok := h.cachedDoc(&h.discoveryBody, key); ok {
			return body, nil
		}
		body := marshalJSON(h.discoveryDocument())
		if body == nil {
			body = []byte("{}\n")
		}
		h.storeDoc(&h.discoveryBody, key, body)
		return body, nil
	})
	return v.([]byte)
}

func (h *Handler) discoveryKey() string {
	c := h.cfg
	return strings.Join([]string{
		c.Security.Issuer,
		strconv.Itoa(c.Server.Port),
		strconv.FormatBool(c.Registration.DCREnabled),
		strconv.FormatBool(c.Registration.CIMDEnabled),
		strconv.FormatBool(c.XAA.Enabled),
		strconv.FormatBool(c.Security.MTLS.Enabled),
		strconv.FormatBool(c.Security.MTLS.CertBinding),
		strconv.FormatBool(c.Server.TLS.Enabled),
		strings.Join(c.OIDC.SupportedScopes, "\x00"),
		strings.Join(c.OIDC.SupportedGrantTypes, "\x00"),
		strings.Join(c.OIDC.SupportedAuthMethods, "\x00"),
		strings.Join(c.OIDC.SupportedClaims, "\x00"),
		c.DeviceVerificationURI(),
	}, "\x1f")
}

func (h *Handler) discoveryDocument() map[string]any {
	defer telemetry.Step("oidc.Handler.discoveryDocument")()
	issuer := h.cfg.Security.Issuer
	if issuer == "" {
		issuer = fmt.Sprintf("http://localhost:%d", h.cfg.Server.Port)
	}
	discovery := map[string]any{
		"issuer":                                           issuer,
		"authorization_endpoint":                           issuer + "/oauth/authorize",
		"token_endpoint":                                   issuer + "/oauth/token",
		"password_code_endpoint":                           issuer + "/oauth/password-code",
		"userinfo_endpoint":                                issuer + "/oidc/userinfo",
		"jwks_uri":                                         issuer + "/oidc/jwks",
		"revocation_endpoint":                              issuer + "/oauth/revoke",
		"introspection_endpoint":                           issuer + "/oauth/introspect",
		"device_authorization_endpoint":                    issuer + "/oauth/device",
		"device_verification_uri":                          h.cfg.DeviceVerificationURI(),
		"pushed_authorization_request_endpoint":            issuer + "/oauth/par",
		"backchannel_authentication_endpoint":              issuer + "/oauth/bc-authorize",
		"scopes_supported":                                 h.cfg.OIDC.SupportedScopes,
		"response_types_supported":                         []string{"code", "token", "id_token", "code id_token", "code token", "code id_token token", "none"},
		"response_modes_supported":                         []string{"query", "fragment", "form_post"},
		"grant_types_supported":                            discoveryGrants(h.cfg),
		"token_endpoint_auth_methods_supported":            h.cfg.OIDC.SupportedAuthMethods,
		"token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "ES256"},
		"subject_types_supported":                          []string{"public", "pairwise"},
		"id_token_signing_alg_values_supported":            []string{"RS256", "ES256"},
		"id_token_encryption_alg_values_supported":         []string{encAlgRSAOAEP256},
		"id_token_encryption_enc_values_supported":         []string{encA256GCM},
		"userinfo_encryption_alg_values_supported":         []string{encAlgRSAOAEP256},
		"userinfo_encryption_enc_values_supported":         []string{encA256GCM},
		"code_challenge_methods_supported":                 []string{"S256", "plain"},
		"claims_supported":                                 h.cfg.OIDC.SupportedClaims,
		"claims_parameter_supported":                       true,
		"request_parameter_supported":                      true,
		"request_uri_parameter_supported":                  true,
		"request_object_signing_alg_values_supported":      []string{"RS256", "ES256"},
		"require_pushed_authorization_requests":            false,
		"backchannel_token_delivery_modes_supported":       []string{"poll"},
		"backchannel_user_code_parameter_supported":        false,
		"tls_client_certificate_bound_access_tokens":       h.cfg.Security.MTLS.CertBinding,
		"dpop_signing_alg_values_supported":                []string{"ES256", "RS256"},
		"authorization_response_iss_parameter_supported":   true,
		"end_session_endpoint":                             issuer + "/oauth/logout",
		"backchannel_logout_supported":                     true,
		"backchannel_logout_session_supported":             true,
	}
	if h.cfg.Registration.DCREnabled {
		discovery["registration_endpoint"] = issuer + "/oauth/register"
	}
	if h.cfg.Registration.CIMDEnabled {
		discovery["client_id_metadata_document_supported"] = true
	}
	if h.cfg.XAA.Enabled {
		discovery["authorization_grant_profiles_supported"] = []string{config.XAAIDJAGProfile}
	}
	if h.cfg.Security.MTLS.Enabled && h.cfg.Server.TLS.Enabled {
		mtlsIssuer := fmt.Sprintf("https://localhost:%d", h.cfg.Server.Port)
		discovery["mtls_endpoint_aliases"] = map[string]string{
			"token_endpoint":         mtlsIssuer + "/oauth/token",
			"revocation_endpoint":    mtlsIssuer + "/oauth/revoke",
			"introspection_endpoint": mtlsIssuer + "/oauth/introspect",
		}
	}
	return discovery
}

func (h *Handler) cachedDoc(slot *cachedDoc, key string) ([]byte, bool) {
	h.docMu.Lock()
	defer h.docMu.Unlock()
	if slot.key == key && len(slot.body) > 0 {
		return slot.body, true
	}
	return nil, false
}

func (h *Handler) storeDoc(slot *cachedDoc, key string, body []byte) {
	h.docMu.Lock()
	slot.key = key
	slot.body = body
	h.docMu.Unlock()
}

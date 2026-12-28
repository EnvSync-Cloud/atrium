package oauth

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/dcrpolicy"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

func registrationLimiter(cfg *config.Config) *dcrpolicy.Limiter {
	defer telemetry.Step("oauth.registrationLimiter")()
	max := dcrpolicy.RateLimitMaxDefault
	windowMS := dcrpolicy.RateLimitWindowMSDefault
	if cfg != nil {
		if cfg.Registration.DCRRateLimitMax > 0 {
			max = cfg.Registration.DCRRateLimitMax
		}
		if cfg.Registration.DCRRateLimitWindowMS > 0 {
			windowMS = cfg.Registration.DCRRateLimitWindowMS
		}
	}
	return dcrpolicy.NewLimiter(max, time.Duration(windowMS)*time.Millisecond)
}

func (h *Handler) registrationAddress(r *http.Request) string {
	defer telemetry.Step("oauth.Handler.registrationAddress")()
	var trusted []string
	if h != nil && h.cfg != nil {
		trusted = h.cfg.Security.TrustedProxies
	}
	return service.ClientIP(r, trusted)
}

func (h *Handler) dcrAllowlist() []string {
	defer telemetry.Step("oauth.Handler.dcrAllowlist")()
	if h == nil || h.cfg == nil {
		return nil
	}
	return h.cfg.Registration.DCRRedirectAllowlist
}

func dcrRegistered(client *models.Client) bool {
	defer telemetry.Step("oauth.dcrRegistered")()
	return client != nil && client.RegistrationSource == "dcr"
}

// dcrPKCEProblem reports a PKCE failure for a dynamically registered client.
// An empty result means this request is not subject to that rule.
// Call it before an empty code_challenge_method is defaulted to S256.
func dcrPKCEProblem(client *models.Client, needsCode bool, challenge, method string) string {
	defer telemetry.Step("oauth.dcrPKCEProblem")()
	if !needsCode || (!dcrRegistered(client) && !cimdRegistered(client)) {
		return ""
	}
	if challenge == "" || method == "" {
		return "code_challenge and S256 code_challenge_method are required."
	}
	if method == "plain" {
		return "code_challenge_method must be S256. The plain method is not accepted."
	}
	if method != "S256" {
		return "code_challenge_method must be S256."
	}
	return ""
}

func decodeRegistration(r *http.Request) (map[string]any, *dcrpolicy.Rejection, bool) {
	defer telemetry.Step("oauth.decodeRegistration")()
	if r == nil || r.Body == nil {
		return nil, nil, false
	}
	var raw any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		return nil, nil, false
	}
	record, ok := raw.(map[string]any)
	if !ok {
		return nil, &dcrpolicy.Rejection{
			Status:      http.StatusBadRequest,
			Error:       "invalid_client_metadata",
			Description: dcrpolicy.RegistrationObjectDescription,
		}, true
	}
	return record, nil, true
}

func writeRegistrationRejection(w http.ResponseWriter, rejection *dcrpolicy.Rejection) {
	defer telemetry.Step("oauth.writeRegistrationRejection")()
	if rejection == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "Invalid request body"})
		return
	}
	status := rejection.Status
	if status == 0 {
		status = http.StatusBadRequest
	}
	if rejection.RetryAfterSeconds > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(rejection.RetryAfterSeconds))
	}
	writeJSON(w, status, map[string]string{
		"error":             rejection.Error,
		"error_description": rejection.Description,
	})
}

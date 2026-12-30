package repository

import (
	"fmt"
	"time"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

// staticClientCacheTTL is the backstop for a second process that did not
// see this process invalidate. Writes in this process drop the entry first.
// Dynamic and CIMD clients are not stored: a row flag must be visible on
// the next authorize. Sessions and tokens are never stored here.
const staticClientCacheTTL = 5 * time.Second

type clientCacheEntry struct {
	client  *models.Client
	expires time.Time
}

// PublicationEpoch changes when a public signing key or client JWKS document changes.
// The OIDC JWKS handler includes it in the cache key.
func (r *ClientRepository) PublicationEpoch() uint64 {
	if r == nil {
		return 0
	}
	return r.pub.Load()
}

func (r *ClientRepository) bumpPublication() {
	if r == nil {
		return
	}
	r.pub.Add(1)
}

// ForgetAll drops every cached client. Backup restore writes rows directly.
func (r *ClientRepository) ForgetAll() {
	defer telemetry.Step("repository.ClientRepository.ForgetAll")()
	if r == nil {
		return
	}
	r.mu.Lock()
	r.gen++
	r.cache = nil
	r.mu.Unlock()
}

func (r *ClientRepository) forgetClient(id string) {
	if r == nil || id == "" {
		return
	}
	r.mu.Lock()
	prev := r.gen
	r.gen++
	if r.cache != nil {
		delete(r.cache, id)
	}
	r.mu.Unlock()
	r.flight.Forget(fmt.Sprintf("%d:%s", prev, id))
}

func (r *ClientRepository) getCachedClient(id string) (*models.Client, error) {
	if r == nil {
		return nil, nil
	}
	if id == "" {
		return r.loadClient(id)
	}
	if client, ok := r.cachedClient(id); ok {
		return cloneClient(client), nil
	}
	// Key the flight by the generation captured when this lookup starts.
	// A lookup that starts after ForgetAll must not join a load that started
	// before it. rememberClient still drops the result when gen moved on.
	gen := r.generation()
	v, err, _ := r.flight.Do(fmt.Sprintf("%d:%s", gen, id), func() (any, error) {
		if client, ok := r.cachedClient(id); ok {
			return client, nil
		}
		observed := r.generation()
		client, err := r.loadClient(id)
		if err != nil {
			return nil, err
		}
		r.rememberClient(client, observed)
		return client, nil
	})
	if err != nil {
		return nil, err
	}
	return cloneClient(v.(*models.Client)), nil
}

func (r *ClientRepository) generation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.gen
}

func (r *ClientRepository) cachedClient(id string) (*models.Client, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.cache[id]
	if !ok || !time.Now().Before(entry.expires) {
		return nil, false
	}
	return entry.client, true
}

func (r *ClientRepository) rememberClient(client *models.Client, observed uint64) {
	if !cacheableClient(client) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gen != observed {
		return
	}
	if r.cache == nil {
		r.cache = map[string]clientCacheEntry{}
	}
	r.cache[client.ID] = clientCacheEntry{
		client:  cloneClient(client),
		expires: time.Now().Add(staticClientCacheTTL),
	}
}

func cacheableClient(client *models.Client) bool {
	if client == nil || client.ID == "" || client.CIMDEnabled || client.DCREnabled {
		return false
	}
	switch client.RegistrationSource {
	case "dcr", "cimd":
		return false
	default:
		return true
	}
}

func cloneClient(in *models.Client) *models.Client {
	if in == nil {
		return nil
	}
	out := *in
	out.RedirectURIs = cloneStringSlice(in.RedirectURIs)
	out.GrantTypes = cloneStringSlice(in.GrantTypes)
	out.Scopes = cloneStringSlice(in.Scopes)
	out.OptionalScopes = cloneStringSlice(in.OptionalScopes)
	out.PostLogoutRedirectURIs = cloneStringSlice(in.PostLogoutRedirectURIs)
	return &out
}

// cloneStringSlice keeps a nil slice nil and an empty slice empty.
// append onto a nil destination collapses both to nil, which HandleGetClient encodes as null.
func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

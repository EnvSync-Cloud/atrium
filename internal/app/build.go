// Package app wires the process into the one HTTP router.
package app

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"

	root "github.com/bravo68web/atrium"
	"github.com/bravo68web/atrium/internal/aauth"
	"github.com/bravo68web/atrium/internal/auth"
	"github.com/bravo68web/atrium/internal/cache"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/controller"
	"github.com/bravo68web/atrium/internal/dashboard"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/hashalgo"
	"github.com/bravo68web/atrium/internal/log"
	"github.com/bravo68web/atrium/internal/mailer"
	"github.com/bravo68web/atrium/internal/notify"
	"github.com/bravo68web/atrium/internal/oidc"
	"github.com/bravo68web/atrium/internal/push"
	"github.com/bravo68web/atrium/internal/queue"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/route"
	"github.com/bravo68web/atrium/internal/service"
)

// Built is the running HTTP application. Close releases the cache client Build opened.
type Built struct {
	Mux   *chi.Mux
	close func()
}

// Close releases resources Build opened. The database and queue stay with the caller.
func (b *Built) Close() {
	if b != nil && b.close != nil {
		b.close()
	}
}

// Build wires repositories, services, handlers, and route.NewRouter.
// cfg is normalized here. q is the approval queue the caller opened.
func Build(cfg *config.Config, db *database.DB, q queue.Queue, shared *redis.Client) (*Built, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	if db == nil {
		return nil, fmt.Errorf("database is required")
	}
	if q == nil {
		return nil, fmt.Errorf("queue is required")
	}

	wd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	cfg.Normalize()
	if err := config.ValidateBranding(cfg); err != nil {
		return nil, err
	}
	if err := config.ValidateSocial(cfg); err != nil {
		return nil, err
	}
	if err := config.ValidatePlatform(cfg); err != nil {
		return nil, err
	}
	if err := config.ValidatePush(cfg); err != nil {
		return nil, err
	}
	if err := config.ValidateAAuth(cfg); err != nil {
		return nil, err
	}
	if err := config.ValidateXAA(cfg); err != nil {
		return nil, err
	}
	if err := config.ValidateWebAuthn(cfg); err != nil {
		return nil, err
	}
	if err := service.ValidateTrustedProxies(cfg.Security.TrustedProxies); err != nil {
		return nil, err
	}
	hasher, err := hashalgo.Prepare(wd, os.Getenv("HASH_ALGO"), cfg.Security.HashAlgo)
	if err != nil {
		return nil, err
	}
	log.Info("password hasher", "id", hasher.ID(), "file", hashalgo.CanonicalRel)

	conn := db
	dataKey, err := config.DecodeDataKey(cfg.Security.DataKey)
	if err != nil {
		return nil, err
	}
	clientRepo := repository.NewClientRepository(conn)
	clientRepo.SetKey(dataKey)
	if err := repository.SealPlaintextSecrets(conn, dataKey); err != nil {
		return nil, err
	}
	userRepo := repository.NewUserRepository(conn)
	tokenRepo := repository.NewTokenRepository(conn)
	authCodeRepo := repository.NewAuthCodeRepository(conn)
	deviceRepo := repository.NewDeviceCodeRepository(conn)
	cibaRepo := repository.NewCIBARepository(conn)
	parRepo := repository.NewPARRepository(conn)
	consentRepo := repository.NewConsentRepository(conn)
	scopeRepo := repository.NewScopeRepository(conn)
	resourceRepo := repository.NewResourceRepository(conn)

	if err := service.SeedManagementClient(clientRepo, cfg); err != nil {
		return nil, fmt.Errorf("management client: %w", err)
	}
	if strings.TrimSpace(cfg.OIDC.PairwiseSalt) == "" {
		n, err := clientRepo.CountPairwise()
		if err != nil {
			return nil, fmt.Errorf("pairwise clients: %w", err)
		}
		if n > 0 {
			return nil, fmt.Errorf("oidc.pairwise_salt is required when a client uses subject_type pairwise")
		}
	}

	oidcHandler, err := oidc.NewHandler(db, cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create OIDC handler: %w", err)
	}
	oidcHandler.SetClients(clientRepo)
	oidcHandler.SetDataKey(dataKey)
	oidcHandler.UseTokenVerifier()
	tokenRepo.SetAccessVerifier(oidcHandler.AccessTokenJTI)

	store, redisClient, err := openCache(cfg, shared)
	if err != nil {
		return nil, err
	}
	oidcHandler.SetSectorCache(store)
	oidcHandler.SetSectorFetch(func(ctx context.Context, rawURL string) ([]byte, error) {
		body, status, err := service.FetchSafe(ctx, cfg, http.MethodGet, rawURL, nil, nil)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("sector document returned %d", status)
		}
		return body, nil
	})

	mail, err := mailer.New(cfg.SMTP)
	if err != nil {
		closeRedis(redisClient)
		return nil, err
	}
	mailTemplates, err := mailer.Load(cfg.Email.TemplatesDir)
	if err != nil {
		closeRedis(redisClient)
		return nil, err
	}

	dpopSvc := service.NewDPoPServiceWithCache(store)
	if cfg.Security.DPoP.ProofLifetime > 0 {
		dpopSvc.SetMaxAge(time.Duration(cfg.Security.DPoP.ProofLifetime) * time.Second)
	}
	mtlsSvc := service.NewMTLSService()
	if cfg.Server.TLS.CRLFile != "" {
		if err := mtlsSvc.SetCRLPath(cfg.Server.TLS.CRLFile); err != nil {
			log.Warn("failed to load CRL", "err", err)
		} else {
			log.Info("CRL loaded", "path", cfg.Server.TLS.CRLFile)
		}
	}
	jarSvc := service.NewJARService(cfg.Security.Issuer)
	totpSvc := service.NewTOTPService(userRepo, &cfg.Security.MFA)
	userSvc := service.NewUserService(userRepo, totpSvc, &cfg.Security, hasher)
	webauthnSvc, err := service.NewWebAuthnService(repository.NewWebAuthnRepository(conn), userSvc, cfg)
	if err != nil {
		closeRedis(redisClient)
		return nil, err
	}
	sessionSvc := service.NewSessionService(repository.NewSessionRepository(conn), cfg.Security.SessionLifetime)
	logoutSvc := service.NewLogoutService(sessionSvc, clientRepo, oidcHandler)
	accountSvc := service.NewAccountService(userSvc, userRepo, repository.NewEmailTokenRepository(conn), repository.NewLoginEventRepository(conn), sessionSvc, tokenRepo, mail, logoutSvc, cfg)
	accountSvc.SetTemplates(mailTemplates)
	hooks := service.NewWebhookDispatcher(repository.NewWebhookRepository(conn))
	hooks.SetFetchConfig(cfg)
	logoutSvc.SetFetchConfig(cfg)
	accountSvc.SetWebhooks(hooks)
	logoutSvc.SetWebhooks(hooks)
	oidcHandler.SetDPoPCheck(func(ctx context.Context, header, method, uri, accessToken string) (string, error) {
		proof, err := dpopSvc.ValidateDPoPProof(ctx, header, method, uri, accessToken)
		if err != nil || proof == nil {
			if err == nil {
				err = fmt.Errorf("DPoP proof required")
			}
			return "", err
		}
		return proof.JKT, nil
	})
	oidc.StartRotation(oidcHandler.GetKeySet(), cfg.OIDC.KeyRotationInterval, cfg.OIDC.KeyRetain)

	oauthHandler := oauth.NewHandler(clientRepo, userRepo, tokenRepo, authCodeRepo, deviceRepo, cibaRepo, parRepo, consentRepo, dpopSvc, mtlsSvc, jarSvc, cfg, q, oidcHandler, userSvc, sessionSvc, logoutSvc, accountSvc)
	oauthHandler.SetCache(store)
	oauthHandler.SetHostedMFA(func(userID string) (bool, error) {
		enabled, err := totpSvc.IsMFAEnabled(userID)
		if err != nil {
			return false, err
		}
		if enabled {
			return true, nil
		}
		// Required MFA that is not enrolled cannot be skipped from the hosted page.
		if cfg.Security.MFA.Required {
			return false, fmt.Errorf("mfa enrollment required")
		}
		return false, nil
	}, func(userID, code string) (bool, error) {
		enabled, err := totpSvc.IsMFAEnabled(userID)
		if err != nil || !enabled {
			return false, err
		}
		return totpSvc.VerifyLogin(userID, code)
	})
	oauthHandler.SetWebhooks(hooks)
	orgs := service.NewOrgService(repository.NewOrgRepository(conn), cfg)
	oauthHandler.SetOrgs(orgs)
	access := service.NewAccessService(repository.NewRoleRepository(conn), resourceRepo, userRepo, repository.NewOrgRepository(conn))
	oauthHandler.SetAccess(access)
	oauthHandler.SetScopeRepo(scopeRepo)

	clientSvc := service.NewClientService(clientRepo)
	tokenSvc := service.NewTokenService(tokenRepo)
	auditLog := service.NewAuditLog(repository.NewAuditRepository(conn))
	mgmtCtrl := controller.NewManagementController(clientSvc, userSvc, tokenSvc, totpSvc, scopeRepo, resourceRepo, consentRepo, accountSvc, sessionSvc, tokenRepo)
	mgmtCtrl.SetManagementClientID(cfg.Management.ClientID)
	mgmtCtrl.SetClientKeys(service.NewClientKeyService(clientRepo, cfg.Security.Issuer, cfg.OIDC.KeyRetain))
	mgmtCtrl.SetOrgs(orgs)
	mgmtCtrl.SetAccess(access)
	mgmtCtrl.SetWebhooks(hooks)
	mgmtCtrl.SetAudit(auditLog)
	mgmtCtrl.SetKeys(oidcHandler.GetKeySet(), cfg.OIDC.KeyRetain)
	mgmtCtrl.SetBackup(service.NewBackup(conn, userRepo, clientRepo, repository.NewOrgRepository(conn), scopeRepo, resourceRepo, repository.NewWebhookRepository(conn), cfg.Management.ClientID, oidcHandler.GetKeySet()))
	oauthHandler.SetAudit(auditLog)

	webCtrl, err := controller.NewWebController(userSvc, totpSvc, accountSvc, cfg, root.TemplateFS, oauthHandler)
	if err != nil {
		closeRedis(redisClient)
		return nil, err
	}
	webCtrl.SetAudit(auditLog)
	webCtrl.SetWebAuthn(webauthnSvc)
	webCtrl.SetSocial(service.NewSocialService(cfg, userSvc, userRepo, repository.NewSocialRepository(conn), accountSvc, nil))
	oauthHandler.SetTemplates(webCtrl.Templates())
	grants := service.NewGrantService(consentRepo, tokenRepo, clientRepo)
	mgmtCtrl.SetGrants(grants)
	accountCtrl := controller.NewAccountController(accountSvc, userSvc, sessionSvc, tokenRepo, totpSvc, oauthHandler, webCtrl.Templates(), cfg)
	accountCtrl.SetAudit(auditLog)
	accountCtrl.SetGrants(grants)
	accountCtrl.SetWebAuthn(webauthnSvc)
	mgmtCtrl.SetWebAuthn(webauthnSvc)
	authn := auth.NewMiddleware(tokenRepo, clientRepo, userRepo, dpopSvc)

	var pushHandler *push.Handler
	if cfg.Push.Enabled {
		pushSvc := push.NewService(cfg, conn, dpopSvc)
		pushHandler = push.NewHandler(pushSvc, clientRepo, func(claims jwt.MapClaims) (string, error) {
			key, kid := oidcHandler.GetKeySet().GetRSAKey()
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["typ"] = "push-reg+jwt"
			token.Header["kid"] = kid
			return token.SignedString(key)
		}, func(token *jwt.Token) (any, error) {
			if token.Method == nil || token.Method.Alg() != jwt.SigningMethodRS256.Alg() {
				return nil, fmt.Errorf("unexpected registration token alg")
			}
			key, _ := oidcHandler.GetKeySet().GetRSAKey()
			if key == nil {
				return nil, fmt.Errorf("signing key unavailable")
			}
			return &key.PublicKey, nil
		}, func(r *http.Request) (string, bool) {
			session := oauthHandler.GetSession(r)
			if session == nil || !session.Authenticated {
				return "", false
			}
			return session.UserID, true
		})
		webCtrl.SetPush(pushHandler)
		mgmtCtrl.SetPush(pushHandler)
		oauthHandler.SetDeviceLogin(pushSvc)
		pushHandler.SetComplete(func(authReqID, userID string, approve bool) error {
			return oauthHandler.CompleteCIBA(authReqID, userID, approve)
		})
	}

	var aauthHandler *aauth.Handler
	if cfg.AAuth.Enabled {
		aauthHandler, err = aauth.New(cfg, conn)
		if err != nil {
			closeRedis(redisClient)
			return nil, fmt.Errorf("aauth: %w", err)
		}
	}

	rt := route.NewRouter(mgmtCtrl, webCtrl, oauthHandler, oidcHandler, pushHandler, aauthHandler, accountCtrl, authn, root.OpenAPISpec, root.TemplateFS)
	rt.SetContentSecurityPolicy(service.ContentSecurityPolicy(cfg.Security.BotProtection.Provider))
	if cfg.Dashboard.Enabled {
		dash := dashboard.New(dashboard.Options{
			Config:  cfg,
			Clients: clientSvc,
			Issue: func(id, secret string) (string, int, string) {
				return dashboard.IssueClientCredentials(oauthHandler.HandleToken, id, secret)
			},
			API:       rt.GetMux(),
			Orgs:      orgs.ListForUser,
			Resources: mgmtCtrl,
			Pages:     webCtrl,
			Secure:    cfg.Server.TLS.Enabled,
			InDocker:  dashboard.InDocker(),
		})
		dash.Mount(rt.GetMux())
	}
	jobs, notifyRedis, err := openNotify(cfg, shared, redisClient)
	if err != nil {
		closeRedis(redisClient)
		return nil, err
	}
	hooks.SetOutbox(jobs)
	accountSvc.SetOutbox(jobs)
	jobCtx, stopJobs := context.WithCancel(context.Background())
	go func() {
		if err := jobs.Consume(jobCtx, service.DispatchNotify(hooks, mail), notify.DefaultDelays); err != nil {
			log.Error("notify", "err", err)
		}
	}()
	return &Built{
		Mux: rt.GetMux(),
		close: func() {
			stopJobs()
			_ = jobs.Close()
			closeRedis(redisClient)
			closeRedis(notifyRedis)
		},
	}, nil
}

// openNotify starts the webhook and mail retry queue. The returned client
// is set only when this function opened Redis and Build must close it.
func openNotify(cfg *config.Config, shared, cacheClient *redis.Client) (notify.Queue, *redis.Client, error) {
	switch cfg.Notify.Type {
	case "", "memory":
		return notify.NewMemory(), nil, nil
	case "redis":
		rdb := shared
		if rdb == nil {
			rdb = cacheClient
		}
		var owned *redis.Client
		if rdb == nil {
			client, err := cache.NewClient(cfg.Redis)
			if err != nil {
				return nil, nil, err
			}
			rdb = client
			owned = client
		}
		return notify.NewRedis(rdb, cfg.Redis.Prefix), owned, nil
	case "rabbitmq":
		q, err := notify.NewRabbit(cfg.Notify.RabbitMQ.URL, cfg.Notify.RabbitMQ.Exchange, cfg.Notify.RabbitMQ.Queue)
		if err != nil {
			return nil, nil, err
		}
		return q, nil, nil
	default:
		return nil, nil, fmt.Errorf("notify.type must be memory, redis, or rabbitmq")
	}
}

// openCache returns the process cache. shared is the Redis client the
// caller already opened for the queue or the cache. The returned client
// is non-nil only when this function opened it and Build must close it.
func openCache(cfg *config.Config, shared *redis.Client) (cache.Cache, *redis.Client, error) {
	if cfg.Cache.Provider != "redis" {
		return cache.NewMemory(), nil, nil
	}
	if shared != nil {
		return cache.NewRedis(shared, cfg.Redis.Prefix), nil, nil
	}
	rdb, err := cache.NewClient(cfg.Redis)
	if err != nil {
		return nil, nil, err
	}
	return cache.NewRedis(rdb, cfg.Redis.Prefix), rdb, nil
}

func closeRedis(rdb *redis.Client) {
	if rdb != nil {
		_ = rdb.Close()
	}
}

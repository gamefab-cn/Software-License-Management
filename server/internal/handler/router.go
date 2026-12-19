package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/licenguard/server/internal/config"
	"github.com/licenguard/server/internal/service"
	"github.com/licenguard/server/internal/store"
)

func NewRouter(
	cfg config.Config,
	cache store.CacheLocker,
	authSvc *service.AuthService,
	prodSvc *service.ProductService,
	licSvc *service.LicenseService,
	clientSvc *service.ClientService,
) *gin.Engine {
	r := gin.New()
	_ = r.SetTrustedProxies([]string{"127.0.0.1", "::1"})
	r.Use(gin.Recovery(), CORSMiddleware(), TraceMiddleware())

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "licenguard-server"})
	})

	clientGroup := r.Group("/api/v1/client")
	clientGroup.Use(ClientRateLimitMiddleware(cache, cfg.ClientRateLimitPerMin))
	NewClientHandler(clientSvc).Register(clientGroup)

	adminH := NewAdminHandler(authSvc, prodSvc, licSvc)
	adminPublic := r.Group("/api/v1/admin")
	adminH.RegisterPublic(adminPublic)

	adminProtected := r.Group("/api/v1/admin")
	adminProtected.Use(AdminAuthMiddleware(authSvc))
	adminH.RegisterProtected(adminProtected)

	return r
}

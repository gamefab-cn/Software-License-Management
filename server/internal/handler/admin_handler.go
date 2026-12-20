package handler

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/service"
)

type AdminHandler struct {
	auth    *service.AuthService
	product *service.ProductService
	license *service.LicenseService
}

func NewAdminHandler(auth *service.AuthService, product *service.ProductService, license *service.LicenseService) *AdminHandler {
	return &AdminHandler{auth: auth, product: product, license: license}
}

func (h *AdminHandler) RegisterPublic(rg *gin.RouterGroup) {
	rg.POST("/auth/login", h.Login)
}

func (h *AdminHandler) RegisterProtected(rg *gin.RouterGroup) {
	rg.GET("/auth/me", h.Me)
	rg.GET("/dashboard/metrics", h.DashboardMetrics)

	// Products & Keys & Features
	rg.GET("/products", h.ListProducts)
	rg.POST("/products", h.CreateProduct)
	rg.GET("/products/:id/keys", h.ListProductKeys)
	rg.POST("/products/:id/keys/rotate", h.RotateProductKey)
	rg.GET("/products/:id/features", h.ListFeatures)
	rg.POST("/products/:id/features", h.UpsertFeature)

	// Policies & Customers
	rg.GET("/policies", h.ListPolicies)
	rg.POST("/policies", h.CreatePolicy)
	rg.GET("/customers", h.ListCustomers)
	rg.POST("/customers", h.CreateCustomer)

	// Licenses & Offline Issuance & Activations
	rg.GET("/licenses", h.ListLicenses)
	rg.POST("/licenses", h.CreateLicense)
	rg.GET("/licenses/:id", h.GetLicense)
	rg.POST("/licenses/:id/renew", h.RenewLicense)
	rg.POST("/licenses/:id/entitlements", h.UpdateEntitlements)
	rg.POST("/licenses/:id/suspend", h.SuspendLicense)
	rg.POST("/licenses/:id/resume", h.ResumeLicense)
	rg.POST("/licenses/:id/revoke", h.RevokeLicense)
	rg.POST("/licenses/:id/reset-key", h.ResetLicenseKey)
	rg.POST("/licenses/offline-issue", h.OfflineIssue)
	rg.POST("/licenses/:id/rehost-verify", h.VerifyRehostReceipt)
	rg.GET("/licenses/:id/activations", h.ListActivations)
	rg.GET("/licenses/:id/artifacts", h.ListArtifacts)

	rg.POST("/activations/:actId/force-revoke", h.ForceRevokeActivation)
	rg.GET("/audit-logs", h.ListAuditLogs)
}

type loginInput struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

func (h *AdminHandler) Login(c *gin.Context) {
	var in loginInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	res, err := h.auth.Login(c.Request.Context(), in.Username, in.Password)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

func (h *AdminHandler) Me(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"user_id":  c.GetString(ctxUserID),
		"username": c.GetString(ctxUsername),
		"role":     c.GetString(ctxRoleCode),
	})
}

func (h *AdminHandler) DashboardMetrics(c *gin.Context) {
	m, err := h.license.GetDashboardMetrics(c.Request.Context())
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, m)
}

func (h *AdminHandler) ListProducts(c *gin.Context) {
	items, err := h.product.ListProducts(c.Request.Context())
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) CreateProduct(c *gin.Context) {
	var in service.CreateProductInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	prod, key, err := h.product.CreateProduct(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"product": prod, "initial_key": key})
}

func (h *AdminHandler) ListProductKeys(c *gin.Context) {
	items, err := h.product.ListProductKeys(c.Request.Context(), c.Param("id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) RotateProductKey(c *gin.Context) {
	k, err := h.product.RotateProductKey(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"new_key": k})
}

func (h *AdminHandler) ListFeatures(c *gin.Context) {
	items, err := h.product.ListFeatures(c.Request.Context(), c.Param("id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) UpsertFeature(c *gin.Context) {
	var in service.UpsertFeatureInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	f, err := h.product.UpsertFeature(c.Request.Context(), c.Param("id"), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, f)
}

func (h *AdminHandler) ListPolicies(c *gin.Context) {
	items, err := h.license.ListPolicies(c.Request.Context(), c.Query("product_id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) CreatePolicy(c *gin.Context) {
	var in service.CreatePolicyInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	p, err := h.license.CreatePolicy(c.Request.Context(), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, p)
}

func (h *AdminHandler) ListCustomers(c *gin.Context) {
	items, err := h.license.ListCustomers(c.Request.Context())
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) CreateCustomer(c *gin.Context) {
	var in service.CreateCustomerInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	cust, err := h.license.CreateCustomer(c.Request.Context(), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, cust)
}

func (h *AdminHandler) ListLicenses(c *gin.Context) {
	items, err := h.license.ListLicenses(c.Request.Context(), c.Query("status"), c.Query("product_id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) CreateLicense(c *gin.Context) {
	var in service.CreateLicenseInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	res, err := h.license.CreateLicense(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, res)
}

func (h *AdminHandler) GetLicense(c *gin.Context) {
	lic, err := h.license.GetLicenseDetail(c.Request.Context(), c.Param("id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

func (h *AdminHandler) ResetLicenseKey(c *gin.Context) {
	res, err := h.license.ResetLicenseKey(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

func (h *AdminHandler) RenewLicense(c *gin.Context) {
	var in service.RenewLicenseInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	lic, err := h.license.RenewLicense(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

func (h *AdminHandler) UpdateEntitlements(c *gin.Context) {
	var in service.UpdateEntitlementsInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	lic, err := h.license.UpdateEntitlements(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

type reasonInput struct {
	Reason string `json:"reason"`
}

func (h *AdminHandler) SuspendLicense(c *gin.Context) {
	var in reasonInput
	_ = c.ShouldBindJSON(&in)
	lic, err := h.license.ChangeStatus(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"), domain.LicStatusSuspended, in.Reason)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

func (h *AdminHandler) ResumeLicense(c *gin.Context) {
	var in reasonInput
	_ = c.ShouldBindJSON(&in)
	lic, err := h.license.ChangeStatus(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"), domain.LicStatusActive, in.Reason)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

func (h *AdminHandler) RevokeLicense(c *gin.Context) {
	var in reasonInput
	_ = c.ShouldBindJSON(&in)
	if in.Reason == "" {
		in.Reason = "revoked by administrator"
	}
	lic, err := h.license.ChangeStatus(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"), domain.LicStatusRevoked, in.Reason)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

func (h *AdminHandler) OfflineIssue(c *gin.Context) {
	var in service.OfflineIssueInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	res, err := h.license.IssueOfflineCertificate(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), in)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

type rehostInput struct {
	Receipt string `json:"receipt" binding:"required"`
}

func (h *AdminHandler) VerifyRehostReceipt(c *gin.Context) {
	var in rehostInput
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, domain.ErrBadRequest(err.Error()))
		return
	}
	lic, err := h.license.VerifyOfflineRehostReceipt(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("id"), in.Receipt)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

func (h *AdminHandler) ListActivations(c *gin.Context) {
	items, err := h.license.ListActivations(c.Request.Context(), c.Param("id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) ListArtifacts(c *gin.Context) {
	items, err := h.license.ListArtifacts(c.Request.Context(), c.Param("id"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *AdminHandler) ForceRevokeActivation(c *gin.Context) {
	lic, err := h.license.ForceRevokeActivation(c.Request.Context(), c.GetString(ctxUserID), c.ClientIP(), c.GetString(ctxTraceID), c.Param("actId"))
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, lic)
}

func (h *AdminHandler) ListAuditLogs(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	items, err := h.license.ListAuditLogs(c.Request.Context(), c.Query("resource_id"), limit)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

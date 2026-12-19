package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/service"
)

type ClientHandler struct {
	svc *service.ClientService
}

func NewClientHandler(svc *service.ClientService) *ClientHandler {
	return &ClientHandler{svc: svc}
}

func (h *ClientHandler) Register(rg *gin.RouterGroup) {
	rg.POST("/activate", h.Activate)
	rg.POST("/heartbeat", h.Heartbeat)
	rg.POST("/deactivate", h.Deactivate)
	rg.POST("/validate", h.Validate)
}

func (h *ClientHandler) Activate(c *gin.Context) {
	var req domain.ActivateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": domain.ErrCodeBadRequest, "message": err.Error()})
		return
	}
	env, status := h.svc.Activate(c.Request.Context(), c.ClientIP(), c.GetString(ctxTraceID), req)
	c.JSON(status, env)
}

func (h *ClientHandler) Heartbeat(c *gin.Context) {
	var req domain.HeartbeatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": domain.ErrCodeBadRequest, "message": err.Error()})
		return
	}
	env, status := h.svc.Heartbeat(c.Request.Context(), c.ClientIP(), req)
	c.JSON(status, env)
}

func (h *ClientHandler) Deactivate(c *gin.Context) {
	var req domain.DeactivateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": domain.ErrCodeBadRequest, "message": err.Error()})
		return
	}
	env, status := h.svc.Deactivate(c.Request.Context(), c.ClientIP(), c.GetString(ctxTraceID), req)
	c.JSON(status, env)
}

func (h *ClientHandler) Validate(c *gin.Context) {
	var req domain.ValidateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": domain.ErrCodeBadRequest, "message": err.Error()})
		return
	}
	env, status := h.svc.Validate(c.Request.Context(), req)
	c.JSON(status, env)
}

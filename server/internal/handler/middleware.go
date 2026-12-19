package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/service"
	"github.com/licenguard/server/internal/store"
)

const (
	ctxTraceID  = "trace_id"
	ctxUserID   = "user_id"
	ctxUsername = "username"
	ctxRoleCode = "role_code"
)

func CORSMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Trace-ID")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func TraceMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tid := c.GetHeader("X-Trace-ID")
		if tid == "" {
			tid = uuid.NewString()
		}
		c.Set(ctxTraceID, tid)
		c.Header("X-Trace-ID", tid)
		c.Next()
	}
}

func ClientRateLimitMiddleware(cache store.CacheLocker, limitPerMin int) gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()
		allowed, err := cache.AllowRate(c.Request.Context(), "ip:"+ip, limitPerMin, time.Minute)
		if err == nil && !allowed {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"code":    domain.ErrCodeRateLimited,
				"message": "rate limit exceeded",
			})
			return
		}
		c.Next()
	}
}

func AdminAuthMiddleware(auth *service.AuthService) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"code":    domain.ErrCodeUnauthorized,
				"message": "missing bearer token",
			})
			return
		}
		tokenStr := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		claims, err := auth.VerifyToken(tokenStr)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"code":    domain.ErrCodeUnauthorized,
				"message": err.Error(),
			})
			return
		}
		c.Set(ctxUserID, claims.UserID)
		c.Set(ctxUsername, claims.Username)
		c.Set(ctxRoleCode, claims.RoleCode)
		c.Next()
	}
}

func respondError(c *gin.Context, err error) {
	if appErr, ok := err.(*domain.AppError); ok {
		c.JSON(appErr.HTTPStatus, gin.H{
			"code":    appErr.Code,
			"message": appErr.Message,
		})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{
		"code":    domain.ErrCodeInternal,
		"message": err.Error(),
	})
}

package service

import (
	"context"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/licenguard/server/internal/domain"
	"github.com/licenguard/server/internal/store"
	"golang.org/x/crypto/bcrypt"
)

type AuthClaims struct {
	UserID   string `json:"uid"`
	Username string `json:"username"`
	RoleCode string `json:"role"`
	jwt.RegisteredClaims
}

type AuthService struct {
	store     store.Store
	jwtSecret []byte
}

func NewAuthService(s store.Store, jwtSecret string) *AuthService {
	return &AuthService{store: s, jwtSecret: []byte(jwtSecret)}
}

func (s *AuthService) EnsureDefaultAdmin(ctx context.Context, username, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.store.EnsureDefaultAdmin(ctx, username, username+"@licenguard.local", string(hash))
}

type LoginResponse struct {
	Token     string         `json:"token"`
	ExpiresAt time.Time      `json:"expires_at"`
	User      domain.SysUser `json:"user"`
}

func (s *AuthService) Login(ctx context.Context, username, password string) (*LoginResponse, error) {
	u, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		return nil, domain.ErrUnauthorized("invalid username or password")
	}
	if u.Status != "ACTIVE" {
		return nil, domain.ErrUnauthorized("user is disabled")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, domain.ErrUnauthorized("invalid username or password")
	}
	now := time.Now().UTC()
	exp := now.Add(24 * time.Hour)
	claims := AuthClaims{
		UserID:   u.ID,
		Username: u.Username,
		RoleCode: u.RoleCode,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(s.jwtSecret)
	if err != nil {
		return nil, err
	}
	_ = s.store.UpdateUserLoginTime(ctx, u.ID, now)
	return &LoginResponse{
		Token:     signed,
		ExpiresAt: exp,
		User:      *u,
	}, nil
}

func (s *AuthService) VerifyToken(tokenStr string) (*AuthClaims, error) {
	parsed, err := jwt.ParseWithClaims(tokenStr, &AuthClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, domain.ErrUnauthorized("unexpected signing method")
		}
		return s.jwtSecret, nil
	})
	if err != nil {
		return nil, domain.ErrUnauthorized("invalid or expired token")
	}
	claims, ok := parsed.Claims.(*AuthClaims)
	if !ok || !parsed.Valid {
		return nil, domain.ErrUnauthorized("invalid token claims")
	}
	return claims, nil
}

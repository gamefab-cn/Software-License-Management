package config

import (
	"os"
	"strconv"
	"time"
)

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	Host                   string
	Port                   string
	StorageDriver          string // "memory" or "postgres"
	DataFile               string // Optional JSON snapshot path when using memory store
	DatabaseURL            string
	RedisAddr              string
	RedisPassword          string
	RedisDB                int
	MasterKeyHexOrString   string
	JWTSecret              string
	AdminUsername          string
	AdminPassword          string
	Issuer                 string
	DefaultLeaseDuration   time.Duration
	HeartbeatIntervalSec   int
	HeartbeatFlushInterval time.Duration
	ClientRateLimitPerMin  int
}

func Load() Config {
	return Config{
		Host:                   getEnv("HOST", ""),
		Port:                   getEnv("PORT", "8080"),
		StorageDriver:          getEnv("STORAGE_DRIVER", "memory"),
		DataFile:               getEnv("DATA_FILE", ""),
		DatabaseURL:            getEnv("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/licenguard?sslmode=disable"),
		RedisAddr:              getEnv("REDIS_ADDR", ""),
		RedisPassword:          getEnv("REDIS_PASSWORD", ""),
		RedisDB:                getEnvInt("REDIS_DB", 0),
		MasterKeyHexOrString:   getEnv("LICENGUARD_MASTER_KEY", "licenguard-dev-master-key-change-in-prod-32b"),
		JWTSecret:              getEnv("JWT_SECRET", "licenguard-dev-jwt-secret-change-in-prod"),
		AdminUsername:          getEnv("ADMIN_USERNAME", "admin"),
		AdminPassword:          getEnv("ADMIN_PASSWORD", "Admin@123456"),
		Issuer:                 getEnv("LICENGUARD_ISSUER", "licenguard.local"),
		DefaultLeaseDuration:   time.Duration(getEnvInt("DEFAULT_LEASE_HOURS", 24)) * time.Hour,
		HeartbeatIntervalSec:   getEnvInt("HEARTBEAT_INTERVAL_SEC", 3600),
		HeartbeatFlushInterval: time.Duration(getEnvInt("HEARTBEAT_FLUSH_INTERVAL_SEC", 30)) * time.Second,
		ClientRateLimitPerMin:  getEnvInt("CLIENT_RATE_LIMIT_PER_MIN", 120),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			return parsed
		}
	}
	return fallback
}

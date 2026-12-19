package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/licenguard/server/internal/config"
	"github.com/licenguard/server/internal/crypto"
	"github.com/licenguard/server/internal/handler"
	"github.com/licenguard/server/internal/service"
	"github.com/licenguard/server/internal/store"
	"github.com/redis/go-redis/v9"
)

func main() {
	cfg := config.Load()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var dataStore store.Store
	switch cfg.StorageDriver {
	case "postgres":
		pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf("connect postgres: %v", err)
		}
		defer pool.Close()
		if err := pool.Ping(ctx); err != nil {
			log.Fatalf("ping postgres: %v", err)
		}
		dataStore = store.NewPostgresStore(pool)
		log.Println("[server] storage driver: postgres")
	default:
		mem, err := store.NewMemoryStore(cfg.DataFile)
		if err != nil {
			log.Fatalf("init memory store: %v", err)
		}
		dataStore = mem
		log.Printf("[server] storage driver: memory (data_file=%q)", cfg.DataFile)
	}

	var cacheLocker store.CacheLocker
	if cfg.RedisAddr != "" {
		rdb := redis.NewClient(&redis.Options{
			Addr:     cfg.RedisAddr,
			Password: cfg.RedisPassword,
			DB:       cfg.RedisDB,
		})
		if err := rdb.Ping(ctx).Err(); err != nil {
			log.Fatalf("ping redis: %v", err)
		}
		defer rdb.Close()
		cacheLocker = store.NewRedisCacheLocker(rdb)
		log.Printf("[server] cache driver: redis (%s)", cfg.RedisAddr)
	} else {
		cacheLocker = store.NewMemoryCacheLocker()
		log.Println("[server] cache driver: memory")
	}

	envelopeCipher := crypto.NewEnvelopeCipher(cfg.MasterKeyHexOrString)
	cryptoProvider := crypto.NewEd25519Provider(envelopeCipher)

	authSvc := service.NewAuthService(dataStore, cfg.JWTSecret)
	if err := authSvc.EnsureDefaultAdmin(ctx, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		log.Fatalf("ensure default admin: %v", err)
	}

	prodSvc := service.NewProductService(dataStore, cryptoProvider)
	licSvc := service.NewLicenseService(cfg, dataStore, cacheLocker, cryptoProvider)
	clientSvc := service.NewClientService(cfg, dataStore, cacheLocker, cryptoProvider)

	hbWorker := service.NewHeartbeatWorker(dataStore, cacheLocker, cfg.HeartbeatFlushInterval)
	go hbWorker.Run(ctx)

	gin.SetMode(gin.ReleaseMode)
	router := handler.NewRouter(cfg, cacheLocker, authSvc, prodSvc, licSvc, clientSvc)

	srv := &http.Server{
		Addr:              cfg.Host + ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("[server] LicenGuard listening on %s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[server] shutting down gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server shutdown error: %v", err)
	}
}

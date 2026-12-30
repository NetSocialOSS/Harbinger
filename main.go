package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"netsocial/config"
	"netsocial/middlewares"
	"netsocial/routes"
	"netsocial/types"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"netsocial/database"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

func main() {
	if err := config.Load(); err != nil {
		log.Fatalf("[Harbinger] Invalid configuration (see .env.example):\n%v", err)
	}
	configuration := config.Get()
	ensureOpenAPI(configuration)

	port := configuration.Port

	log.Printf("[Harbinger] Running in %s environment with port: %s", configuration.Environment, strconv.Itoa(port))

	PsqlURL := configuration.PsqlURL
	RedisURL := configuration.RedisURL

	// Connect to database and defer disconnect
	var db *database.Database
	var err error
	db, err = database.Connect(PsqlURL, RedisURL, "seed", "backups")
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer database.Disconnect(db)

	// Setup router and server
	r := setupRouter(db, configuration)

	srv := &http.Server{
		Addr:    ":" + strconv.Itoa(port),
		Handler: r,
		// Without these a slow client can hold connections open indefinitely.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if configuration.Environment == "production" && configuration.Algor.RunModel {
		middlewares.Algor()
	}

	// Graceful shutdown
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("ListenAndServe(): %v", err)
		}
	}()

	Gracey(srv)
}

func setupRouter(db *database.Database, configuration *types.Config) *chi.Mux {
	r := chi.NewRouter()

	// Session cookies are SameSite=None, so state-changing requests from any
	// origin that is not on the list have to be refused here (CSRF).
	csrf := http.NewCrossOriginProtection()
	for _, origin := range configuration.AllowedOrigins {
		if err := csrf.AddTrustedOrigin(origin); err != nil {
			log.Fatalf("[Harbinger] Invalid allowed origin %q: %v", origin, err)
		}
	}

	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   configuration.AllowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"*"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
	}))

	r.Use(middleware.Recoverer)
	if configuration.TrustedIPHeader != "" {
		r.Use(middleware.ClientIPFromHeader(configuration.TrustedIPHeader))
	}
	r.Use(csrf.Handler)
	r.Use(middleware.RequestSize(1 << 20))
	r.Use(middleware.SetHeader("X-Content-Type-Options", "nosniff"))
	r.Use(middleware.CleanPath)
	r.Use(middleware.Logger)
	r.Use(middleware.RequestID)

	// Attach database middleware
	r.Use(database.Middleware(db))
	r.Use(middlewares.DiscordErrorReport)

	// Set up worker pool
	r.Use(middleware.Throttle(configuration.Workers))

	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"message":     "Hello, World from Net Social!",
			"version":     configuration.ApiVersion,
			"enviornment": configuration.Environment,
			"Author":      "Harbingers of your destiny",
			"links": map[string]string{
				"status":  "https://netsocial.instatus.com",
				"website": "https://netsocial.app",
				"docs":    "https://docs.netsocial.app",
			},
			"license": map[string]string{
				"name":       "GNU Affero General Public License v3.0",
				"learn more": "https://opensource.org/license/gpl-3-0",
			},
			"support": map[string]string{
				"email":   "support@netsocial.app",
				"discord": "https://discord.com/invite/DcUX2pMta4",
			},
		})
	})

	// Post Routes
	routes.PostRoutes(r)

	// Admin
	routes.Admin(r)

	// Havok Chat
	routes.HavokRoutes(r)

	// Report
	routes.Report(r)

	// Users
	routes.User(r)

	//Notification
	routes.Notification(r)

	// Coterie
	routes.CoterieRoutes(r)

	// Authentication
	routes.Auth(r)

	// Misc routes
	routes.Stats(r)
	routes.Blogs(r)
	routes.Partner(r)

	r.NotFound(NotFoundHandler)

	r.Get("/openapi", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "./openapi.json")
	})

	r.Get("/docs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`
			<!doctype html>
			<html lang="en">
				<head>
				<meta charset="utf-8">
				<title>NetSocial Internal API Docs -Elements</title>
				<link rel="stylesheet" href="https://unpkg.com/@stoplight/elements@9.0.30/styles.min.css" integrity="sha384-iVQBHadsD+eV0M5+ubRCEVXrXEBj+BqcuwjUwPoVJc0Pb1fmrhYSAhL+BFProHdV" crossorigin="anonymous">
				</head>
				<body>
				<script src="https://unpkg.com/@stoplight/elements@9.0.30/web-components.min.js" integrity="sha384-cUNgzzIq03hUQLuTMVBz8PsfjA7cwqO8gk+69PetkMuIIgt3N/ecXzm+ee34bsgK" crossorigin="anonymous"></script>
				<elements-api
					apiDescriptionUrl="/openapi"
					layout="sidebar"
					logo="https://netsocial.app/assets/img/logo.png"
				>
				</elements-api>
				</body>
			</html>
			`))
	})

	return r
}

func respondJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(payload)
}

func NotFoundHandler(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusNotFound, map[string]string{
		"message": "Woah, Chief! Looks like you are in an uncharted territory!",
	})
}

func ensureOpenAPI(configuration *types.Config) {
	// Check for OpenAPI file and create if not exists
	if _, err := os.Stat("openapi.json"); os.IsNotExist(err) {
		log.Println("[Harbinger] openapi.json not found. Creating a new OpenAPI file...")
		openAPIContent := `{
			"openapi": "3.0.0",
			"info": {
				"title": "NetSocial API",
				"description": "API documentation for NetSocial",
				"version": "` + configuration.ApiVersion + `",
				"contact": {
					"name": "Support Team",
					"email": "support@netsocial.app"
				}
			},
			"servers": [
				{
					"url": "https://api.netsocial.app",
					"description": "Production Server"
				},
				{
					"url": "http://localhost:` + strconv.Itoa(configuration.Port) + `",
					"description": "Local Development Server"
				}
			]
		}`

		if err := os.WriteFile("openapi.json", []byte(openAPIContent), 0644); err != nil {
			log.Fatalf("[Harbinger] Failed to write openapi.json: %v", err)
		}
		log.Println("[Harbinger] openapi.json created successfully.")
	}
}

func Gracey(srv *http.Server) {
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	log.Println("[Gracey] Received shutdown signal, initiating gracey sequence...")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("[Gracey] Error during shutdown: %v", err)
		log.Println("[Gracey] Forcing Harbinger shutdown...")
		if err := srv.Close(); err != nil {
			log.Fatalf("[Gracey] Error during forced shutdown: %v", err)
		}
	}

	log.Println("[Gracey] Harbinger has been shut down successfully")
}

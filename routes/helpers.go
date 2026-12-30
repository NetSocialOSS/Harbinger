package routes

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/time/rate"
)

// serverError logs the detail and sends the client a generic message, so that
// database errors never reach users.
func serverError(w http.ResponseWriter, action string, err error) {
	log.Printf("[Harbinger] %s: %v", action, err)
	http.Error(w, `{"error": "Internal server error"}`, http.StatusInternalServerError)
}

// isWebURL reports whether s is an absolute http(s) URL that is safe to use in
// links, images and CSS url() values.
func isWebURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" &&
		!strings.ContainsAny(s, "\"'()\\<> \t\r\n")
}

func clientIP(r *http.Request) string {
	if ip := middleware.GetClientIP(r.Context()); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// RateLimit allows each client IP `limit` requests per `window` on a route.
func RateLimit(limit int, window time.Duration) func(http.Handler) http.Handler {
	type visitor struct {
		limiter  *rate.Limiter
		lastSeen time.Time
	}
	var (
		mu        sync.Mutex
		visitors  = map[string]*visitor{}
		lastSweep = time.Now()
	)
	allow := func(ip string) bool {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if now.Sub(lastSweep) > window {
			for key, v := range visitors {
				if now.Sub(v.lastSeen) > window {
					delete(visitors, key)
				}
			}
			lastSweep = now
		}
		v, ok := visitors[ip]
		if !ok {
			v = &visitor{limiter: rate.NewLimiter(rate.Every(window/time.Duration(limit)), limit)}
			visitors[ip] = v
		}
		v.lastSeen = now
		return v.limiter.Allow()
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !allow(clientIP(r)) {
				http.Error(w, "Woah! Slow down bucko! You're being rate limited!", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// canModerateCoterie reports whether the user owns, administers or moderates
// the coterie. An unknown coterie returns pgx.ErrNoRows.
func canModerateCoterie(ctx context.Context, db *pgxpool.Pool, name, userID string) (bool, error) {
	var owner string
	var rolesJSON []byte
	if err := db.QueryRow(ctx, `select owner, roles from coterie where name = $1`, name).Scan(&owner, &rolesJSON); err != nil {
		return false, err
	}
	if owner == userID {
		return true, nil
	}
	roles := map[string][]string{}
	if len(rolesJSON) > 0 {
		if err := json.Unmarshal(rolesJSON, &roles); err != nil {
			return false, err
		}
	}
	return slices.Contains(roles["owners"], userID) ||
		slices.Contains(roles["admins"], userID) ||
		slices.Contains(roles["moderators"], userID), nil
}

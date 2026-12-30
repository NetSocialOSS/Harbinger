package routes

import (
	"context"
	"errors"
	"net/http"
	"time"

	"netsocial/config"
	"netsocial/database"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const sessionLifetime = 30 * 24 * time.Hour

type contextKey string

const userIDKey contextKey = "user_id"

var errUnauthenticated = errors.New("not signed in")

func generateJWT(userID uuid.UUID, expires time.Time) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": userID.String(),
		"jti":     uuid.NewString(),
		"exp":     expires.Unix(),
	}).SignedString([]byte(config.Get().JwtSecret))
}

// sessionFromRequest checks the session cookie's signature and expiry, and that
// the session has not been revoked. It is the only source of caller identity.
func sessionFromRequest(r *http.Request) (userID string, banned bool, err error) {
	cookie, err := r.Cookie("token")
	if err != nil || cookie.Value == "" {
		return "", false, errUnauthenticated
	}

	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(cookie.Value, claims, func(*jwt.Token) (any, error) {
		return []byte(config.Get().JwtSecret), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	if err != nil {
		return "", false, errUnauthenticated
	}
	claimed, _ := claims["user_id"].(string)
	id, err := uuid.Parse(claimed)
	if err != nil {
		return "", false, errUnauthenticated
	}

	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		return "", false, errors.New("database connection not available")
	}
	err = db.QueryRow(r.Context(), `
		select u.isbanned from sessions s join users u on u.id = s.userid
		where s.userid = $1 and s.token = $2`, id.String(), cookie.Value).Scan(&banned)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, errUnauthenticated
	}
	return id.String(), banned, err
}

func requireSession(allowBanned bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID, banned, err := sessionFromRequest(r)
			if errors.Is(err, errUnauthenticated) {
				http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
				return
			}
			if err != nil {
				serverError(w, "session lookup", err)
				return
			}
			if banned && !allowBanned {
				http.Error(w, `{"error": "You are banned from using NetSocial's services."}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userIDKey, userID)))
		})
	}
}

var (
	// requireAuth admits any signed-in user, including banned ones, so that they
	// can still sign out or delete their account.
	requireAuth = requireSession(true)
	// requireActiveUser also rejects banned users.
	requireActiveUser = requireSession(false)
)

// authenticatedUserID returns the caller's ID as set by requireAuth or
// requireActiveUser. Never take the caller's identity from request input.
func authenticatedUserID(r *http.Request) (string, error) {
	id, ok := r.Context().Value(userIDKey).(string)
	if !ok || id == "" {
		return "", errUnauthenticated
	}
	return id, nil
}

// optionalUserID identifies the caller on public routes; "" means anonymous.
func optionalUserID(r *http.Request) string {
	id, _, err := sessionFromRequest(r)
	if err != nil {
		return ""
	}
	return id
}

func setAuthCookie(w http.ResponseWriter, name, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})
}

func clearAuthCookies(w http.ResponseWriter) {
	setAuthCookie(w, "token", "", time.Unix(1, 0))
	setAuthCookie(w, "session_id", "", time.Unix(1, 0))
}

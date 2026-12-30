package routes

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"netsocial/database"
	"netsocial/middlewares"
	"netsocial/types"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

const (
	minPasswordLength = 8
	maxPasswordLength = 72 // bcrypt ignores or rejects anything longer
	tempPasswordTTL   = 15 * time.Minute
)

// Usernames appear in URLs, so URL-significant and HTML-significant characters
// are refused.
var usernamePattern = regexp.MustCompile(`^[^\s/?#%\\<>"'&@:]{1,20}$`)

// dummyHash keeps the response time for unknown accounts the same as for a
// wrong password, so that login does not reveal which accounts exist.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not a real password"), bcrypt.DefaultCost)

func validPassword(p string) bool {
	return len(p) >= minPasswordLength && len(p) <= maxPasswordLength
}

func UserSignup(w http.ResponseWriter, r *http.Request) {
	pool := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)

	var signupData struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&signupData); err != nil {
		http.Error(w, `{"error": "Invalid request body"}`, http.StatusBadRequest)
		return
	}

	email := strings.TrimSpace(signupData.Email)
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email {
		http.Error(w, `{"error": "Enter a valid email address"}`, http.StatusBadRequest)
		return
	}
	if !usernamePattern.MatchString(signupData.Username) {
		http.Error(w, `{"error": "Usernames can be up to 20 characters, without spaces or URL symbols"}`, http.StatusBadRequest)
		return
	}
	if !validPassword(signupData.Password) {
		http.Error(w, `{"error": "Passwords must be 8 to 72 characters"}`, http.StatusBadRequest)
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(signupData.Password), bcrypt.DefaultCost)
	if err != nil {
		serverError(w, "hash password", err)
		return
	}

	// Check for existing user
	var exists bool
	err = pool.QueryRow(r.Context(), "select exists(select 1 from users where username = $1 or email = $2)", signupData.Username, email).Scan(&exists)
	if err != nil {
		serverError(w, "signup lookup", err)
		return
	}
	if exists {
		http.Error(w, `{"error": "Username or email already exists"}`, http.StatusBadRequest)
		return
	}

	_, err = pool.Exec(r.Context(), `
		insert into users (
			userid, username, displayname, email, password, profilepicture, createdat
		) values ((select coalesce(max(userid), 0) + 1 from users), $1, $1, $2, $3, $4, $5)`,
		signupData.Username, email, string(hashedPassword),
		"https://cdn.netsocial.app/logos/netsocial.png", time.Now().UTC(),
	)
	if err != nil {
		serverError(w, "create user", err)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"message": "User created successfully"})
}

func UserLogin(w http.ResponseWriter, r *http.Request) {
	db := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)

	var loginData struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&loginData); err != nil {
		http.Error(w, `{"message": "Invalid request body"}`, http.StatusBadRequest)
		return
	}

	var userID, password string
	var tempPassword *string
	var tempExpiry *time.Time
	err := db.QueryRow(r.Context(), `
		select id, password, temp_password, temp_password_expiry
		from users where username = $1 or email = $1`, loginData.Identifier,
	).Scan(&userID, &password, &tempPassword, &tempExpiry)
	if errors.Is(err, pgx.ErrNoRows) {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(loginData.Password))
		http.Error(w, `{"message": "Invalid credentials"}`, http.StatusUnauthorized)
		return
	} else if err != nil {
		serverError(w, "login lookup", err)
		return
	}

	matches := bcrypt.CompareHashAndPassword([]byte(password), []byte(loginData.Password)) == nil
	if !matches {
		matches = tempPasswordMatches(tempPassword, tempExpiry, loginData.Password)
	}
	if !matches {
		http.Error(w, `{"message": "Invalid credentials"}`, http.StatusUnauthorized)
		return
	}

	userUUID, err := uuid.Parse(userID)
	if err != nil {
		serverError(w, "parse user id", err)
		return
	}
	expires := time.Now().UTC().Add(sessionLifetime)
	token, err := generateJWT(userUUID, expires)
	if err != nil {
		serverError(w, "generate token", err)
		return
	}

	sessionID := uuid.New()
	_, err = db.Exec(r.Context(),
		`insert into sessions (sessionid, userid, device, expiresat, token, type) values ($1, $2, $3, $4, $5, $6)`,
		sessionID, userID, r.UserAgent(), expires, token, string(types.SessionTypeHarbinger))
	if err != nil {
		serverError(w, "create session", err)
		return
	}

	setAuthCookie(w, "token", token, expires)
	setAuthCookie(w, "session_id", sessionID.String(), expires)
	json.NewEncoder(w).Encode(map[string]string{"message": "Logged in successfully"})
}

func tempPasswordMatches(hash *string, expiry *time.Time, password string) bool {
	return hash != nil && expiry != nil && time.Now().Before(*expiry) &&
		bcrypt.CompareHashAndPassword([]byte(*hash), []byte(password)) == nil
}

// UserLogout ends the session the request was made with.
func UserLogout(w http.ResponseWriter, r *http.Request) {
	db := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)

	cookie, err := r.Cookie("token")
	if err != nil {
		http.Error(w, `{"message": "Authentication required"}`, http.StatusUnauthorized)
		return
	}
	if _, err := db.Exec(r.Context(), "delete from sessions where token = $1", cookie.Value); err != nil {
		serverError(w, "revoke session", err)
		return
	}

	clearAuthCookies(w)
	json.NewEncoder(w).Encode(map[string]string{"message": "Logged out successfully"})
}

func ChangePassword(w http.ResponseWriter, r *http.Request) {
	db := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)

	var passwordData struct {
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&passwordData); err != nil {
		http.Error(w, `{"message": "Invalid request body"}`, http.StatusBadRequest)
		return
	}
	if !validPassword(passwordData.NewPassword) {
		http.Error(w, `{"message": "Passwords must be 8 to 72 characters"}`, http.StatusBadRequest)
		return
	}

	userID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"message": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	var password string
	var tempPassword *string
	var tempExpiry *time.Time
	err = db.QueryRow(r.Context(),
		"select password, temp_password, temp_password_expiry from users where id = $1", userID,
	).Scan(&password, &tempPassword, &tempExpiry)
	if err != nil {
		serverError(w, "password lookup", err)
		return
	}

	// The emailed temporary password also counts as the old password.
	if bcrypt.CompareHashAndPassword([]byte(password), []byte(passwordData.OldPassword)) != nil &&
		!tempPasswordMatches(tempPassword, tempExpiry, passwordData.OldPassword) {
		http.Error(w, `{"message": "Incorrect old password"}`, http.StatusUnauthorized)
		return
	}

	hashedNewPassword, err := bcrypt.GenerateFromPassword([]byte(passwordData.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		serverError(w, "hash password", err)
		return
	}

	tx, err := db.Begin(r.Context())
	if err != nil {
		serverError(w, "begin password change", err)
		return
	}
	defer tx.Rollback(r.Context())
	if _, err = tx.Exec(r.Context(),
		"update users set password = $1, temp_password = null, temp_password_expiry = null where id = $2",
		string(hashedNewPassword), userID); err != nil {
		serverError(w, "update password", err)
		return
	}
	if _, err = tx.Exec(r.Context(), "delete from sessions where userid = $1", userID); err != nil {
		serverError(w, "clear sessions", err)
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		serverError(w, "commit password change", err)
		return
	}

	clearAuthCookies(w)
	json.NewEncoder(w).Encode(map[string]string{"message": "Password changed successfully"})
}

func CurrentUser(w http.ResponseWriter, r *http.Request) {
	db := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)

	userID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"message": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	var user types.User
	err = db.QueryRow(r.Context(), `
		select id, username, displayname, bio, coalesce(profilepicture, ''), isorganisation,
		       isprivatehearts, isprivate, links
		from users where id = $1
	`, userID).Scan(
		&user.ID, &user.Username, &user.DisplayName, &user.Bio,
		&user.ProfilePicture, &user.IsOrganisation,
		&user.IsPrivateHearts, &user.IsPrivate, &user.Links,
	)
	if err != nil {
		serverError(w, "current user lookup", err)
		return
	}

	rows, err := db.Query(r.Context(), `
		select sessionid, device, startedat, expiresat, type
		from sessions where userid = $1
	`, userID)
	if err != nil {
		serverError(w, "session list", err)
		return
	}
	defer rows.Close()

	currentSessionID := ""
	if currentSessionCookie, err := r.Cookie("session_id"); err == nil {
		currentSessionID = currentSessionCookie.Value
	}

	var sessions []map[string]interface{}
	for rows.Next() {
		var session types.Session
		if err := rows.Scan(&session.SessionID, &session.Device, &session.StartedAt, &session.ExpiresAt, &session.Type); err != nil {
			serverError(w, "scan session", err)
			return
		}

		sessions = append(sessions, map[string]interface{}{
			"session_id": session.SessionID,
			"device":     session.Device,
			"started_at": session.StartedAt,
			"expires_at": session.ExpiresAt,
			"current":    session.SessionID.String() == currentSessionID,
		})
	}
	if err = rows.Err(); err != nil {
		serverError(w, "iterate sessions", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"_id":             user.ID,
		"username":        user.Username,
		"displayname":     user.DisplayName,
		"bio":             user.Bio,
		"links":           user.Links,
		"isPrivateHearts": user.IsPrivateHearts,
		"isPrivate":       user.IsPrivate,
		"profilePicture":  user.ProfilePicture,
		"isOrganisation":  user.IsOrganisation,
		"sessions":        sessions,
	})
}

func LogOutSession(w http.ResponseWriter, r *http.Request) {
	db := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)

	var logoutData struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&logoutData); err != nil {
		http.Error(w, `{"message": "Invalid request body"}`, http.StatusBadRequest)
		return
	}
	userID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"message": "Authentication required"}`, http.StatusUnauthorized)
		return
	}
	sessionID, err := uuid.Parse(logoutData.SessionID)
	if err != nil {
		http.Error(w, `{"message": "Invalid session ID"}`, http.StatusBadRequest)
		return
	}

	var token string
	err = db.QueryRow(r.Context(),
		`delete from sessions where sessionid = $1 and userid = $2 returning token`, sessionID, userID).Scan(&token)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, `{"message": "Session not found"}`, http.StatusNotFound)
		return
	}
	if err != nil {
		serverError(w, "revoke session", err)
		return
	}

	// Only sign this browser out if it was this browser's session.
	if cookie, err := r.Cookie("token"); err == nil && cookie.Value == token {
		clearAuthCookies(w)
	}
	json.NewEncoder(w).Encode(map[string]string{"message": "Session revoked successfully"})
}

func generateTemporaryPassword() string {
	b := make([]byte, 15)
	rand.Read(b) // crypto/rand.Read never returns an error
	return base64.RawURLEncoding.EncodeToString(b)
}

// ResetPassword emails a short-lived temporary password. The existing password
// keeps working, so requesting a reset cannot lock someone else out.
func ResetPassword(w http.ResponseWriter, r *http.Request) {
	db := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)

	var resetData struct {
		Identifier string `json:"identifier"`
	}
	if err := json.NewDecoder(r.Body).Decode(&resetData); err != nil {
		http.Error(w, `{"message": "Invalid request body"}`, http.StatusBadRequest)
		return
	}

	tempPassword := generateTemporaryPassword()
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(tempPassword), bcrypt.DefaultCost)
	if err != nil {
		serverError(w, "hash temporary password", err)
		return
	}

	var email string
	err = db.QueryRow(r.Context(), `
		update users set temp_password = $1, temp_password_expiry = $2
		where username = $3 or email = $3
		returning email
	`, string(hashedPassword), time.Now().UTC().Add(tempPasswordTTL), resetData.Identifier).Scan(&email)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		serverError(w, "store temporary password", err)
		return
	}
	if err == nil {
		// Sent in the background so that timing does not reveal whether the account exists.
		go func() {
			if err := sendPasswordResetEmail(email, tempPassword); err != nil {
				log.Printf("[Harbinger] Failed to send password reset email: %v", err)
			}
		}()
	}

	json.NewEncoder(w).Encode(map[string]string{"message": "If the account exists, a password reset email has been sent"})
}

func sendPasswordResetEmail(email, tempPassword string) error {
	return middlewares.SendEmail(middlewares.EmailData{
		From:    "Netsocial <noreply@netsocial.app>",
		To:      email,
		Subject: "Password Reset for Your Netsocial Account",
		Text:    fmt.Sprintf("Your temporary password is: %s\n\nIt expires in 15 minutes. Log in and change your password immediately. If you did not ask for this, ignore this email; your current password still works.", tempPassword),
		Html:    fmt.Sprintf("<p>Your temporary password is: <strong>%s</strong></p><p>It expires in 15 minutes. Log in and change your password immediately. If you did not ask for this, ignore this email; your current password still works.</p>", tempPassword),
	})
}

func Auth(r chi.Router) {
	r.With(RateLimit(5, 5*time.Minute), requireAuth).Post("/auth/logout", UserLogout)
	r.With(RateLimit(5, 5*time.Minute), requireAuth).Post("/auth/change-password", ChangePassword)
	r.With(requireAuth).Delete("/auth/logout/session", LogOutSession)
	r.With(requireAuth).Get("/auth/@me", CurrentUser)
	r.With(RateLimit(5, 5*time.Minute)).Post("/auth/signup", UserSignup)
	r.With(RateLimit(5, 5*time.Minute)).Post("/auth/login", UserLogin)
	r.With(RateLimit(5, 5*time.Minute)).Post("/auth/reset-password", ResetPassword)
}

package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"netsocial/database"
	"netsocial/middlewares"
	"netsocial/types"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckCoterieChatAllowed checks if chat is allowed in the specified coterie.
func CheckCoterieChatAllowed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
		if !ok {
			http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
			return
		}

		coterieName := r.URL.Query().Get("coterieName")
		if coterieName == "" {
			http.Error(w, `{"error": "Missing required field: coterieName"}`, http.StatusBadRequest)
			return
		}

		var isChatAllowed bool
		err := db.QueryRow(context.Background(), "select ischatallowed from coterie where name = $1", coterieName).Scan(&isChatAllowed)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				http.Error(w, `{"error": "Coterie not found"}`, http.StatusNotFound)
			} else {
				serverError(w, r.Method+" "+r.URL.Path, err)
			}
			return
		}

		if !isChatAllowed {
			http.Error(w, `{"error": "Chatting is disabled for this coterie."}`, http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// PostMessage allows a user to post a message in a coterie.
func PostMessage(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	coterieName := r.URL.Query().Get("coterieName")
	content := r.URL.Query().Get("content")

	if coterieName == "" || content == "" {
		http.Error(w, `{"error": "Missing required fields: coterieName, userID, and content are required"}`, http.StatusBadRequest)
		return
	}

	userID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	var memberExists bool
	err = db.QueryRow(context.Background(), "select exists (select 1 from coterie where name = $1 and $2 = any(members))", coterieName, userID).Scan(&memberExists)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	if !memberExists {
		http.Error(w, `{"error": "You are not a member of this coterie"}`, http.StatusForbidden)
		return
	}

	encryptedContent, err := middlewares.EncryptAES(content)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	_, err = db.Exec(
		context.Background(),
		"insert into messages (id, coterie, userid, content, type, createdat) values ($1, $2, $3, $4, $5, $6)",
		uuid.New().String(), coterieName, userID, encryptedContent, string(types.MessageTypeMessage), time.Now().UTC(),
	)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"message": "Message posted successfully"}`))
}

// FetchMessages retrieves messages for a specific coterie.
func FetchMessages(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	coterieName := r.URL.Query().Get("coterieName")

	if coterieName == "" {
		http.Error(w, `{"error": "Missing required fields: coterieName and userID are required"}`, http.StatusBadRequest)
		return
	}

	userID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	var memberExists bool
	err = db.QueryRow(context.Background(), "select exists (select 1 from coterie where name = $1 and $2 = any(members))", coterieName, userID).Scan(&memberExists)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	if !memberExists {
		http.Error(w, `{"error": "You are not a member of this coterie"}`, http.StatusForbidden)
		return
	}

	rows, err := db.Query(context.Background(), "select content, createdat, userid from messages where coterie = $1 order by createdat desc", coterieName)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}
	defer rows.Close()

	var messages []map[string]interface{}
	for rows.Next() {
		var content, userID string
		var createdAt time.Time

		if err := rows.Scan(&content, &createdAt, &userID); err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}

		decryptedContent, err := middlewares.DecryptAES(content)
		if err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}

		var username, profilePicture string
		if err := db.QueryRow(context.Background(), "select username, coalesce(profilepicture, '') from users where id = $1", userID).Scan(&username, &profilePicture); err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}

		messages = append(messages, map[string]interface{}{
			"content":   decryptedContent,
			"createdAt": createdAt,
			"author": map[string]interface{}{
				"username":       username,
				"profilePicture": profilePicture,
			},
		})
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(messages); err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
	}
}

func HavokRoutes(r chi.Router) {
	r.With(requireActiveUser, CheckCoterieChatAllowed).Post("/new/message", PostMessage)
	r.With(requireActiveUser, CheckCoterieChatAllowed).Get("/messages/@all", FetchMessages)
}

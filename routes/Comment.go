package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"netsocial/database"
	"netsocial/types"
)

func AddComment(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}
	postID := r.Header.Get("X-id")
	content := r.Header.Get("X-content")

	if postID == "" || content == "" {
		http.Error(w, `{"error": "Missing required query parameters"}`, http.StatusBadRequest)
		return
	}

	authorID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	comment := types.NewComment{
		ID:        uuid.New().String(),
		Content:   content,
		Author:    authorID,
		CreatedAt: time.Now(),
	}

	var author types.User
	err = db.QueryRow(context.Background(), `select id, isbanned from users where id = $1`, authorID).Scan(&author.ID, &author.IsBanned)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error": "Author not found"}`, http.StatusBadRequest)
			return
		}
		http.Error(w, `{"error": "Failed to verify author"}`, http.StatusInternalServerError)
		return
	}

	if author.IsBanned {
		http.Error(w, `{"message": "Hey there, you are banned from using NetSocial's services."}`, http.StatusForbidden)
		return
	}

	// Serialize the comment to JSON
	commentJSON, err := json.Marshal(comment)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	// Appended in a single statement so that simultaneous comments are not lost.
	// Very old rows hold one bare object instead of an array.
	result, err := db.Exec(r.Context(), `
		update post set comments = case jsonb_typeof(comments)
			when 'array' then comments
			when 'object' then jsonb_build_array(comments)
			else '[]'::jsonb end || jsonb_build_array($1::jsonb)
		where id = $2`, string(commentJSON), postID)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}
	if result.RowsAffected() == 0 {
		http.Error(w, `{"error": "Post not found"}`, http.StatusNotFound)
		return
	}

	var commenterDisplayName, authorId string
	if err = db.QueryRow(r.Context(), "select displayname from users where id = $1", authorID).Scan(&commenterDisplayName); err != nil {
		http.Error(w, "Error fetching display name", http.StatusInternalServerError)
		return
	}
	if err = db.QueryRow(r.Context(), "select author from post where id = $1", postID).Scan(&authorId); err != nil {
		http.Error(w, "Error fetching post author", http.StatusInternalServerError)
		return
	}

	// Skip notification if the user is commenting on their own post
	if authorID != authorId {
		_, err = db.Exec(r.Context(),
			"insert into notifications (userid, type, content, link) values ($1, $2, $3, $4)",
			authorId, "comment", fmt.Sprintf("you've received a comment on your post by %s!", commenterDisplayName), fmt.Sprintf("/post/%s", postID))
		if err != nil {
			http.Error(w, "Error creating comment notification", http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(comment); err != nil {
		http.Error(w, `{"error": "Failed to encode response"}`, http.StatusInternalServerError)
	}
}

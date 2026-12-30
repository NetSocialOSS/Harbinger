package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"netsocial/database"
	"netsocial/types"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func ManageBadge(w http.ResponseWriter, r *http.Request) {
	// Get database connection
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	username := r.Header.Get("X-username")
	action := r.Header.Get("X-action")
	badge := r.Header.Get("X-badge")
	entity := r.Header.Get("X-entity")

	modID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	// Check if the mod is an owner or moderator
	var modUser types.User
	err = db.QueryRow(context.Background(), "select id, isowner, ismoderator, isdeveloper from users where id = $1", modID).Scan(&modUser.ID, &modUser.IsOwner, &modUser.IsModerator, &modUser.IsDeveloper)
	if err != nil {
		http.Error(w, `{"error": "Moderator not found"}`, http.StatusInternalServerError)
		return
	}

	if !modUser.IsOwner && !modUser.IsModerator && !modUser.IsDeveloper {
		http.Error(w, `{"error": "Permission denied. Only owners, moderators, or developers can manage badges."}`, http.StatusForbidden)
		return
	}

	if action != "add" && action != "remove" {
		http.Error(w, `{"error": "Invalid action"}`, http.StatusBadRequest)
		return
	}

	// These badges carry permissions, so only owners may hand them out.
	if entity == "user" && !modUser.IsOwner && (badge == "owner" || badge == "moderator" || badge == "dev") {
		http.Error(w, `{"error": "Permission denied. Only owners can change staff badges."}`, http.StatusForbidden)
		return
	}

	switch entity {
	case "user":
		var user types.User
		err := db.QueryRow(context.Background(), "select id from users where username = $1", username).Scan(&user.ID)
		if err != nil {
			http.Error(w, `{"error": "User not found"}`, http.StatusNotFound)
			return
		}

		update := handleBadgeUpdateForUser(badge, action)
		if update == "" {
			http.Error(w, `{"error": "Invalid badge type"}`, http.StatusBadRequest)
			return
		}

		query := "update users set " + update + " where username = $1"
		_, err = db.Exec(context.Background(), query, username)
		if err != nil {
			http.Error(w, `{"error": "Failed to update user badges"}`, http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": fmt.Sprintf("Badge %s successfully %sed for user %s", badge, action, username),
		})

	case "coterie":
		coterieName := r.Header.Get("X-username")
		var coterie types.Coterie
		err := db.QueryRow(context.Background(), "select id from coterie where name = $1", coterieName).Scan(&coterie.ID)
		if err != nil {
			http.Error(w, `{"error": "Coterie not found"}`, http.StatusNotFound)
			return
		}

		update := handleBadgeUpdateForCoterie(badge, action)
		if update == "" {
			http.Error(w, `{"error": "Invalid badge type"}`, http.StatusBadRequest)
			return
		}

		query := "update coterie set " + update + " where name = $1"
		_, err = db.Exec(context.Background(), query, coterieName)
		if err != nil {
			http.Error(w, `{"error": "Failed to update coterie badges"}`, http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": fmt.Sprintf("Badge %s successfully %sed for coterie %s", badge, action, coterieName),
		})

	default:
		http.Error(w, `{"error": "Invalid entity type"}`, http.StatusBadRequest)
	}
}

func handleBadgeUpdateForUser(badge string, action string) string {
	switch badge {
	case "dev":
		if action == "add" {
			return "isdeveloper = true"
		} else if action == "remove" {
			return "isdeveloper = false"
		}
	case "verified":
		if action == "add" {
			return "isverified = true"
		} else if action == "remove" {
			return "isverified = false"
		}
	case "partner":
		if action == "add" {
			return "ispartner = true"
		} else if action == "remove" {
			return "ispartner = false"
		}
	case "owner":
		if action == "add" {
			return "isowner = true"
		} else if action == "remove" {
			return "isowner = false"
		}
	case "moderator":
		if action == "add" {
			return "ismoderator = true"
		} else if action == "remove" {
			return "ismoderator = false"
		}
	}
	return ""
}

func handleBadgeUpdateForCoterie(badge string, action string) string {
	switch badge {
	case "organisation":
		if action == "add" {
			return "isorganisation = true"
		} else if action == "remove" {
			return "isorganisation = false"
		}
	case "verified":
		if action == "add" {
			return "isverified = true"
		} else if action == "remove" {
			return "isverified = false"
		}
	}
	return ""
}

func DeletePostAdmin(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	postID := r.Header.Get("X-postId")
	modID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	// Check if the mod is an owner or moderator
	var isOwner, isModerator bool
	err = db.QueryRow(context.Background(), "select isowner, ismoderator from users where id = $1", modID).Scan(&isOwner, &isModerator)
	if err != nil {
		http.Error(w, `{"error": "Moderator not found"}`, http.StatusInternalServerError)
		return
	}

	// Check if the user has permission
	if !isOwner && !isModerator {
		http.Error(w, `{"error": "Permission denied. Only owners and moderators can delete posts."}`, http.StatusForbidden)
		return
	}

	// Delete the post from the database
	result, err := db.Exec(context.Background(), "delete from post where id = $1", postID)
	if err != nil {
		http.Error(w, `{"error": "Failed to delete post"}`, http.StatusInternalServerError)
		return
	}
	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, `{"error": "Post not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"message": fmt.Sprintf("Post with ID %s successfully deleted", postID),
	})
}

func DeleteCoterieAdmin(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	coterieName := r.Header.Get("X-name")
	modID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	// Validate modID
	_, err = uuid.Parse(modID)
	if err != nil {
		http.Error(w, `{"error": "Invalid modID"}`, http.StatusBadRequest)
		return
	}

	// Check if the mod is an owner or moderator
	var isOwner, isModerator bool
	err = db.QueryRow(context.Background(), "select isowner, ismoderator from users where id = $1", modID).Scan(&isOwner, &isModerator)
	if err != nil {
		http.Error(w, `{"error": "Moderator not found"}`, http.StatusInternalServerError)
		return
	}

	// Check if the user has permission
	if !isOwner && !isModerator {
		http.Error(w, `{"error": "Permission denied. Only owners and moderators can delete coteries."}`, http.StatusForbidden)
		return
	}

	// Posts reference the coterie, so detach them first
	if _, err = db.Exec(r.Context(), "update post set coterie = null where coterie = $1", coterieName); err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	// Delete the coterie from the database
	result, err := db.Exec(context.Background(), "delete from coterie where name = $1", coterieName)
	if err != nil {
		http.Error(w, `{"error": "Failed to delete coterie"}`, http.StatusInternalServerError)
		return
	}
	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, `{"error": "Coterie not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"message": fmt.Sprintf("Coterie with name %s successfully deleted", coterieName),
	})
}

func ManageUser(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	username := r.Header.Get("X-username")
	action := r.Header.Get("X-action")
	modID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	// Check if the mod is an owner or moderator
	var isOwner, isModerator bool
	err = db.QueryRow(context.Background(), "select isowner, ismoderator from users where id = $1", modID).Scan(&isOwner, &isModerator)
	if err != nil {
		http.Error(w, `{"error": "Moderator not found"}`, http.StatusInternalServerError)
		return
	}

	// Check if the user has permission
	if !isOwner && !isModerator {
		http.Error(w, `{"error": "Permission denied. Only owners and moderators can manage users."}`, http.StatusForbidden)
		return
	}

	// Moderators cannot act on staff; owners can.
	if !isOwner {
		var targetIsStaff bool
		err = db.QueryRow(r.Context(), "select isowner or ismoderator or isdeveloper from users where username = $1", username).Scan(&targetIsStaff)
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, `{"error": "User not found"}`, http.StatusNotFound)
			return
		}
		if err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}
		if targetIsStaff {
			http.Error(w, `{"error": "Permission denied. Only owners can ban or unban staff."}`, http.StatusForbidden)
			return
		}
	}

	// Update the user's ban status based on action
	var query string
	switch action {
	case "ban":
		query = "update users set isbanned = true where username = $1"
	case "unban":
		query = "update users set isbanned = false where username = $1"
	default:
		http.Error(w, `{"error": "Invalid action"}`, http.StatusBadRequest)
		return
	}

	result, err := db.Exec(context.Background(), query, username)
	if err != nil {
		http.Error(w, `{"error": "Failed to update user status"}`, http.StatusInternalServerError)
		return
	}
	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, `{"error": "User not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"message": fmt.Sprintf("User %s successfully %sed", username, action),
	})
}

func Admin(r chi.Router) {
	r.With(RateLimit(5, 10*time.Minute), requireActiveUser).Post("/admin/manage/badge", ManageBadge)
	r.With(RateLimit(5, 10*time.Minute), requireActiveUser).Post("/admin/manage/user", ManageUser)
	r.With(RateLimit(5, 10*time.Minute), requireActiveUser).Delete("/admin/manage/post", DeletePostAdmin)
	r.With(RateLimit(5, 10*time.Minute), requireActiveUser).Delete("/admin/manage/coterie", DeleteCoterieAdmin)
}

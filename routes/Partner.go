package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"netsocial/database"
	"netsocial/types"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// GetAllPartner retrieves all partners from the DB
func GetAllPartner(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, "Database connection not available - partners", http.StatusInternalServerError)
		return
	}

	rows, err := db.Query(context.Background(), "SELECT id, coalesce(banner, ''), logo, title, text, link FROM partner")
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}
	defer rows.Close()

	var partners []types.Partner
	for rows.Next() {
		var partner types.Partner
		err := rows.Scan(&partner.ID, &partner.Banner, &partner.Logo, &partner.Title, &partner.Text, &partner.Link)
		if err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}
		partners = append(partners, partner)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(partners); err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}
}

func AddNewPartner(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error":"Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	title := r.URL.Query().Get("name")
	text := r.URL.Query().Get("description")
	link := r.URL.Query().Get("link")
	logo := r.URL.Query().Get("logo")
	banner := r.URL.Query().Get("banner")
	decryptedUserID, err := authenticatedUserID(r)
	if err != nil {
		http.Error(w, `{"error": "Authentication required"}`, http.StatusUnauthorized)
		return
	}

	var isDeveloper, isOwner bool
	err = db.QueryRow(context.Background(), `SELECT isdeveloper, isowner FROM users WHERE id = $1`, decryptedUserID).Scan(&isDeveloper, &isOwner)
	if err != nil {
		http.Error(w, `{"error":"User not found or not authorized"}`, http.StatusForbidden)
		return
	}

	if !(isDeveloper || isOwner) {
		http.Error(w, `{"error":"User not authorized to add partners"}`, http.StatusForbidden)
		return
	}

	if !isWebURL(link) || !isWebURL(logo) || (banner != "" && !isWebURL(banner)) {
		http.Error(w, `{"error":"Link, logo and banner must be http(s) URLs"}`, http.StatusBadRequest)
		return
	}

	newPartner := types.Partner{
		Title:  title,
		Text:   text,
		Link:   link,
		Banner: banner,
		Logo:   logo,
	}

	_, err = db.Exec(context.Background(), `
		INSERT INTO partner (title, text, link, banner, logo)
		VALUES ($1, $2, $3, $4, $5)`,
		newPartner.Title, newPartner.Text, newPartner.Link, newPartner.Banner, newPartner.Logo,
	)
	if err != nil {
		http.Error(w, `{"error":"Failed to insert partner"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	response := map[string]interface{}{
		"success": true,
		"message": "Partner added successfully",
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, `{"error":"Failed to encode success response"}`, http.StatusInternalServerError)
	}
}

func Partner(r chi.Router) {
	r.With(RateLimit(5, 5*time.Minute)).Get("/partners/@all", GetAllPartner)
	r.With(RateLimit(5, 5*time.Minute), requireActiveUser).Post("/partner/new", AddNewPartner)
}

package routes

import (
	"time"

	"github.com/go-chi/chi/v5"
)

func PostRoutes(r chi.Router) {
	r.With(RateLimit(5, 5*time.Minute), requireActiveUser).Post("/comment/add", AddComment)
	r.With(RateLimit(5, 5*time.Minute), requireActiveUser).Post("/post/action", PostActions)
	r.With(RateLimit(5, 5*time.Minute), requireActiveUser).Delete("/post/delete", DeletePost)
	r.With(RateLimit(5, 5*time.Minute), requireActiveUser).Post("/post/add", AddPost)

	r.With(RateLimit(60, time.Minute)).Get("/link/extract", ExtractLinkPreview)
	r.Get("/posts/@all", GetAllPosts)
	r.Get("/posts/{id}", GetPostById)
}

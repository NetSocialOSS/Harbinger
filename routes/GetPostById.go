package routes

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"netsocial/database"
	"netsocial/types"

	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Function to handle fetching a single post by ID from PostgreSQL
func GetPostById(w http.ResponseWriter, r *http.Request) {
	postID := chi.URLParam(r, "id")

	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, "Database connection not available", http.StatusInternalServerError)
		return
	}

	var indexed bool
	var image []string
	var coterie *string
	var hearts []string
	var comments *string
	var poll []byte

	var post types.Post
	query := `
			select id, author, title, content, coterie, scheduledfor, image, poll, createdat, hearts, comments, isindexed
			from post where id = $1`
	err := db.QueryRow(context.Background(), query, postID).Scan(
		&post.ID, &post.Author, &post.Title, &post.Content, &coterie, &post.ScheduledFor, &image,
		&poll, &post.CreatedAt, &hearts, &comments, &indexed)

	if comments != nil && *comments != "" {
		var commentList []types.Comment

		// Try to unmarshal the comments field into a slice of Comment
		if err := json.Unmarshal([]byte(*comments), &commentList); err != nil {
			// If unmarshalling into a slice fails, try unmarshalling into a single Comment object
			var singleComment types.Comment
			if err := json.Unmarshal([]byte(*comments), &singleComment); err != nil {
				// Log the issue and default to an empty list without crashing
				post.Comments = []types.Comment{}
			} else {
				commentList = append(commentList, singleComment)
			}
		}

		post.Comments = commentList
	} else {
		// Default to an empty comments list if the data is NULL or empty
		post.Comments = []types.Comment{}
	}

	// Handle error if the query fails
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, "Post not found", http.StatusNotFound)
			return
		}
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	// Members-only and not-yet-published posts look the same as missing ones.
	viewer := optionalUserID(r)
	if viewer != post.Author {
		visible := post.ScheduledFor == nil || !post.ScheduledFor.After(time.Now())
		if visible && !indexed {
			visible = false
			if viewer != "" && coterie != nil {
				err = db.QueryRow(r.Context(), "select exists (select 1 from coterie where name = $1 and $2 = any(members))", *coterie, viewer).Scan(&visible)
				if err != nil {
					serverError(w, r.Method+" "+r.URL.Path, err)
					return
				}
			}
		}
		if !visible {
			http.Error(w, "Post not found", http.StatusNotFound)
			return
		}
	}

	// Handle the nullable coterie field
	if coterie != nil {
		post.Coterie = *coterie
	} else {
		post.Coterie = ""
	}

	// Handle the nullable image field (TEXT[])
	if image != nil {
		post.Image = image
	} else {
		post.Image = []string{}
	}

	// Handle the nullable hearts field (TEXT[])
	if hearts != nil {
		post.Hearts = hearts
	} else {
		post.Hearts = []string{}
	}

	// Handle the poll
	if post.Poll, err = decodePoll(poll); err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	// Fetch author details
	var author types.Author
	query = `select username, isverified, isorganisation, profilebanner, profilepicture, isdeveloper, ispartner, isowner, ismoderator, createdat
						from users where id = $1`
	err = db.QueryRow(context.Background(), query, post.Author).Scan(
		&author.Username, &author.IsVerified, &author.IsOrganisation, &author.ProfileBanner, &author.ProfilePicture,
		&author.IsDeveloper, &author.IsPartner, &author.IsOwner, &author.IsModerator, &author.CreatedAt)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}

	// Fetch comments with authors
	var commentsWithAuthor []types.Comment
	for _, comment := range post.Comments {
		var commentAuthor types.Author
		query := `select username, isverified, isorganisation, profilepicture, isowner, ismoderator, isdeveloper
						from users where id = $1`
		err = db.QueryRow(context.Background(), query, comment.Author).Scan(
			&commentAuthor.Username, &commentAuthor.IsVerified, &commentAuthor.IsOrganisation, &commentAuthor.ProfilePicture,
			&commentAuthor.IsOwner, &commentAuthor.IsModerator, &commentAuthor.IsDeveloper)

		// Handle if no rows were returned (author doesn't exist)
		if err != nil && errors.Is(err, pgx.ErrNoRows) {
			commentAuthor.Username = "Unknown"
			commentAuthor.IsVerified = false
			commentAuthor.IsOrganisation = false
			commentAuthor.ProfilePicture = nil
			commentAuthor.IsOwner = false
			commentAuthor.IsModerator = false
			commentAuthor.IsDeveloper = false
		} else if err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}

		commentData := types.Comment{
			ID:             comment.ID,
			Content:        comment.Content,
			IsVerified:     commentAuthor.IsVerified,
			IsOrganisation: commentAuthor.IsOrganisation,
			IsPartner:      commentAuthor.IsPartner,
			TimeAgo:        calculateTimeAgo(comment.CreatedAt),
			AuthorName:     commentAuthor.Username,
			IsOwner:        commentAuthor.IsOwner,
			IsModerator:    commentAuthor.IsModerator,
			ProfilePicture: func() string {
				if commentAuthor.ProfilePicture != nil {
					return *commentAuthor.ProfilePicture
				}
				return ""
			}(),
			IsDeveloper: commentAuthor.IsDeveloper,
			Replies:     comment.Replies,
			CreatedAt:   comment.CreatedAt,
		}
		commentsWithAuthor = append(commentsWithAuthor, commentData)
	}

	// Sort comments by CreatedAt in descending order (most recent first)
	sort.Slice(commentsWithAuthor, func(i, j int) bool {
		return commentsWithAuthor[i].CreatedAt.After(commentsWithAuthor[j].CreatedAt)
	})

	// Update hearts with author usernames
	var heartsWithUsernames []string
	for _, heartID := range post.Hearts {
		var heartAuthor types.Author
		if err := db.QueryRow(context.Background(), `select username from users where id = $1`, heartID).Scan(&heartAuthor.Username); err != nil {
			heartsWithUsernames = append(heartsWithUsernames, "Unknown")
			continue
		}
		heartsWithUsernames = append(heartsWithUsernames, heartAuthor.Username)
	}

	hideVotes(post.Poll)

	// Construct the response data
	responseData := map[string]interface{}{
		"_id":     post.ID,
		"title":   post.Title,
		"content": post.Content,
		"author": map[string]interface{}{
			"username":       author.Username,
			"isVerified":     author.IsVerified,
			"isOrganisation": author.IsOrganisation,
			"profileBanner":  author.ProfileBanner,
			"profilePicture": author.ProfilePicture,
			"isDeveloper":    author.IsDeveloper,
			"isPartner":      author.IsPartner,
			"isOwner":        author.IsOwner,
			"isModerator":    author.IsModerator,
			"createdAt":      author.CreatedAt,
		},
		"createdAt": post.CreatedAt,
		"poll":      post.Poll,
		"hearts":    heartsWithUsernames,
		"comments":  commentsWithAuthor,
	}

	// Add image field if it is not empty
	if len(post.Image) > 0 {
		responseData["image"] = post.Image
	}

	// Respond with JSON
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(responseData); err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}
}

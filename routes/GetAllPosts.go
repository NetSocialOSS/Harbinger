package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"netsocial/database"
	"netsocial/types"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/karlseguin/ccache/v3"
)

var (
	authorCache   = ccache.New(ccache.Configure[types.Author]().MaxSize(1000))
	usernameCache = ccache.New(ccache.Configure[string]().MaxSize(1000))
	postCache     = ccache.New(ccache.Configure[[]map[string]interface{}]().MaxSize(10))
)

// decodePoll reads a stored poll, which is either one object or an array.
func decodePoll(raw []byte) ([]types.Poll, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var polls []types.Poll
	if err := json.Unmarshal(raw, &polls); err == nil {
		return polls, nil
	}
	var single types.Poll
	if err := json.Unmarshal(raw, &single); err != nil {
		return nil, err
	}
	return []types.Poll{single}, nil
}

// hideVotes replaces voter IDs with counts before a poll is sent to clients.
func hideVotes(polls []types.Poll) {
	total := 0
	for i := range polls {
		for j := range polls[i].Options {
			option := &polls[i].Options[j]
			option.VoteCount = len(option.Votes)
			option.Votes = nil
			total += option.VoteCount
		}
	}
	if len(polls) > 0 {
		polls[0].TotalVotes = total
	}
}

func init() {
	go purgeCachePeriodically() // Start cache purging routine
}

func purgeCachePeriodically() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		<-ticker.C
		authorCache.Clear()
		usernameCache.Clear()
		postCache.Clear() // Purge post cache
	}
}

func GetAllPosts(w http.ResponseWriter, r *http.Request) {
	db, ok := r.Context().Value(database.DBContextKey).(*pgxpool.Pool)
	if !ok {
		http.Error(w, `{"error": "Database connection not available"}`, http.StatusInternalServerError)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if cachedPosts := postCache.Get("all_posts"); cachedPosts != nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(cachedPosts.Value())
		return
	}

	query := `SELECT id, title, content, author, coalesce(coterie, ''), scheduledfor, image, poll, createdat, hearts, comments, isIndexed
			FROM post
			WHERE isIndexed = true AND (scheduledfor is null or scheduledfor <= (now() at time zone 'utc'))
			ORDER BY createdat DESC`

	rows, err := db.Query(ctx, query)
	if err != nil {
		serverError(w, r.Method+" "+r.URL.Path, err)
		return
	}
	defer rows.Close()

	var posts []types.Post
	for rows.Next() {
		var post types.Post
		var commentsJSON []byte
		var pollJSON []byte

		err := rows.Scan(
			&post.ID, &post.Title, &post.Content, &post.Author, &post.Coterie, &post.ScheduledFor,
			&post.Image, &pollJSON, &post.CreatedAt, &post.Hearts,
			&commentsJSON, &post.Indexing,
		)
		if err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}

		if err := json.Unmarshal(commentsJSON, &post.Comments); err != nil {
			post.Comments = nil
		}

		if post.Poll, err = decodePoll(pollJSON); err != nil {
			serverError(w, r.Method+" "+r.URL.Path, err)
			return
		}

		posts = append(posts, post)
	}

	var visiblePosts []map[string]interface{}
	for _, post := range posts {
		if !post.Indexing {
			continue
		}

		var author types.Author
		if cachedAuthor := authorCache.Get(post.Author); cachedAuthor != nil {
			author = cachedAuthor.Value()
		} else {
			authorQuery := `SELECT username, isverified, isorganisation, profilebanner, profilepicture, 
							isdeveloper, isowner, ismoderator, ispartner, isprivate
							FROM users WHERE id = $1`
			err := db.QueryRow(ctx, authorQuery, post.Author).Scan(
				&author.Username, &author.IsVerified, &author.IsOrganisation, &author.ProfileBanner,
				&author.ProfilePicture, &author.IsDeveloper, &author.IsOwner,
				&author.IsModerator, &author.IsPartner, &author.IsPrivate,
			)
			if err != nil {
				continue
			}
			authorCache.Set(post.Author, author, 3*time.Minute)
		}

		if author.IsPrivate {
			continue
		}

		hideVotes(post.Poll)

		var heartsDetails []string
		for _, heart := range post.Hearts {
			userID, err := uuid.Parse(heart)
			if err != nil {
				continue
			}

			if cached := usernameCache.Get(userID.String()); cached != nil {
				heartsDetails = append(heartsDetails, cached.Value())
				continue
			}
			var username string
			if err := db.QueryRow(ctx, `SELECT username FROM users WHERE id = $1`, userID.String()).Scan(&username); err != nil {
				continue
			}
			heartsDetails = append(heartsDetails, username)
			usernameCache.Set(userID.String(), username, 3*time.Minute)
		}

		postResponse := map[string]interface{}{
			"_id":           post.ID,
			"title":         post.Title,
			"content":       post.Content,
			"image":         post.Image,
			"hearts":        heartsDetails,
			"poll":          post.Poll,
			"timeAgo":       calculateTimeAgo(post.CreatedAt),
			"commentNumber": len(post.Comments),
			"authorDetails": map[string]interface{}{
				"isVerified":     author.IsVerified,
				"isOrganisation": author.IsOrganisation,
				"isDeveloper":    author.IsDeveloper,
				"profilePicture": author.ProfilePicture,
				"isPartner":      author.IsPartner,
				"isOwner":        author.IsOwner,
				"isModerator":    author.IsModerator,
				"username":       author.Username,
			},
		}

		if post.ScheduledFor != nil {
			postResponse["scheduledFor"] = post.ScheduledFor
		}

		visiblePosts = append(visiblePosts, postResponse)
	}

	postCache.Set("all_posts", visiblePosts, 3*time.Minute)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(visiblePosts)
}

func calculateTimeAgo(createdAt time.Time) string {
	now := time.Now().UTC()
	diff := now.Sub(createdAt)

	years := int(diff.Hours() / 24 / 365)
	if years > 0 {
		return fmt.Sprintf("%d years ago", years)
	}

	months := int(diff.Hours() / 24 / 30)
	if months > 0 {
		return fmt.Sprintf("%d months ago", months)
	}

	days := int(diff.Hours() / 24)
	if days > 0 {
		return fmt.Sprintf("%d days ago", days)
	}

	hours := int(diff.Hours())
	if hours > 0 {
		return fmt.Sprintf("%d hours ago", hours)
	}

	minutes := int(diff.Minutes())
	if minutes > 0 {
		return fmt.Sprintf("%d minutes ago", minutes)
	}

	return "Just now"
}

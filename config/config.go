// Package config loads Harbinger's settings once at startup.
//
// Precedence, highest first: real environment variables, the .env file, then
// the legacy config.yaml (still read if present), then built-in defaults.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"netsocial/types"

	"github.com/goccy/go-yaml"
	"github.com/joho/godotenv"
)

var current types.Config

// Get returns the loaded configuration. Load must have been called first.
func Get() *types.Config { return &current }

// Load reads and validates the configuration.
func Load() error {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reading .env: %w", err)
	}

	cfg := types.Config{
		Port:           8080,
		Workers:        100,
		Environment:    "development",
		ApiVersion:     "4.0.0",
		AllowedOrigins: []string{"http://localhost:3000"},
		Algor:          types.Algor{OllamaURL: "http://localhost:11434"},
	}

	data, err := os.ReadFile("config.yaml")
	if err == nil {
		if err := yaml.UnmarshalWithOptions(data, &cfg, yaml.DisallowUnknownField()); err != nil {
			return fmt.Errorf("parsing config.yaml: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reading config.yaml: %w", err)
	}

	if err := applyEnv(&cfg); err != nil {
		return err
	}
	if err := validate(&cfg); err != nil {
		return err
	}
	current = cfg
	return nil
}

func applyEnv(cfg *types.Config) error {
	for name, dst := range map[string]*string{
		"DATABASE_URL":           &cfg.PsqlURL,
		"REDIS_URL":              &cfg.RedisURL,
		"JWT_SECRET":             &cfg.JwtSecret,
		"AES_KEY":                &cfg.AESKey,
		"ENVIRONMENT":            &cfg.Environment,
		"API_VERSION":            &cfg.ApiVersion,
		"TRUSTED_IP_HEADER":      &cfg.TrustedIPHeader,
		"REPORT_WEBHOOK_URL":     &cfg.ReportWebhook,
		"BUG_REPORT_WEBHOOK_URL": &cfg.BugReportWebhook,
		"SMTP_HOST":              &cfg.SMTP.Host,
		"SMTP_USERNAME":          &cfg.SMTP.Username,
		"SMTP_PASSWORD":          &cfg.SMTP.Password,
		"SMTP_ACCESS_TOKEN":      &cfg.SMTP.AccessToken,
		"OLLAMA_URL":             &cfg.Algor.OllamaURL,
	} {
		if v := os.Getenv(name); v != "" {
			*dst = v
		}
	}
	for name, dst := range map[string]*int{
		"PORT":      &cfg.Port,
		"WORKERS":   &cfg.Workers,
		"SMTP_PORT": &cfg.SMTP.Port,
	} {
		if v := os.Getenv(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("%s must be a number", name)
			}
			*dst = n
		}
	}
	if v := os.Getenv("ALGOR_RUN_MODEL"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("ALGOR_RUN_MODEL must be true or false")
		}
		cfg.Algor.RunModel = b
	}
	if v := os.Getenv("ALLOWED_ORIGINS"); v != "" {
		cfg.AllowedOrigins = nil
		for _, origin := range strings.Split(v, ",") {
			if origin = strings.TrimSpace(origin); origin != "" {
				cfg.AllowedOrigins = append(cfg.AllowedOrigins, origin)
			}
		}
	}
	return nil
}

func validate(cfg *types.Config) error {
	var errs []error
	check := func(ok bool, msg string) {
		if !ok {
			errs = append(errs, errors.New(msg))
		}
	}
	check(cfg.PsqlURL != "", "DATABASE_URL is required")
	check(cfg.RedisURL != "", "REDIS_URL is required")
	check(len(cfg.JwtSecret) >= 32, "JWT_SECRET is required and must be at least 32 characters")
	check(len(cfg.AESKey) == 32, "AES_KEY is required and must be exactly 32 characters")
	check(cfg.Port > 0 && cfg.Port <= 65535, "PORT must be between 1 and 65535")
	check(cfg.Workers > 0, "WORKERS must be at least 1")
	check(cfg.Environment == "production" || cfg.Environment == "development",
		"ENVIRONMENT must be production or development")
	for _, origin := range cfg.AllowedOrigins {
		u, err := url.Parse(origin)
		check(err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" &&
			!strings.Contains(origin, "*") && origin == u.Scheme+"://"+u.Host,
			fmt.Sprintf("ALLOWED_ORIGINS entry %q must be an exact origin such as https://example.com", origin))
	}
	return errors.Join(errs...)
}

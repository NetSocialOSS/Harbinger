package middlewares

import (
	"errors"
	"fmt"
	"net/mail"
	"net/smtp"
	"netsocial/config"
	"strconv"
	"strings"
)

type EmailData struct {
	From    string
	To      string
	Subject string
	Text    string
	Html    string
}

// SendEmail sends an email using the global SMTP configuration and email data
func SendEmail(emailData EmailData) error {
	globalConfig := config.Get()
	if globalConfig.SMTP.Host == "" || globalConfig.SMTP.Port == 0 {
		return errors.New("SMTP configuration not set")
	}
	// A line break in a header value would let a caller add headers or recipients.
	if strings.ContainsAny(emailData.From+emailData.To+emailData.Subject, "\r\n") {
		return errors.New("invalid email header")
	}
	envelopeFrom, err := mail.ParseAddress(emailData.From)
	if err != nil {
		return err
	}

	var smtpAuth smtp.Auth
	if globalConfig.SMTP.AccessToken != "" {
		// Use XOAUTH2 for ms360
		smtpAuth = OAuth2Auth(globalConfig.SMTP.Username, globalConfig.SMTP.AccessToken)
	} else {
		smtpAuth = smtp.PlainAuth("", globalConfig.SMTP.Username, globalConfig.SMTP.Password, globalConfig.SMTP.Host)
	}
	msg := constructEmailMessage(emailData)
	smtpServerAddress := globalConfig.SMTP.Host + ":" + strconv.Itoa(globalConfig.SMTP.Port)

	return smtp.SendMail(smtpServerAddress, smtpAuth, envelopeFrom.Address, []string{emailData.To}, []byte(msg))
}

// OAuth2Auth returns an smtp.Auth implementation for XOAUTH2 (ms360)
func OAuth2Auth(username, accessToken string) smtp.Auth {
	return &oauth2Auth{username, accessToken}
}

type oauth2Auth struct {
	username    string
	accessToken string
}

func (a *oauth2Auth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	// XOAUTH2 format: base64("user=<user>\x01auth=Bearer <token>\x01\x01")
	authString := fmt.Sprintf("user=%s\x01auth=Bearer %s\x01\x01", a.username, a.accessToken)
	if !server.TLS {
		return "", nil, errors.New("refusing to send credentials over an unencrypted connection")
	}
	return "XOAUTH2", []byte(authString), nil
}

func (a *oauth2Auth) Next(fromServer []byte, more bool) ([]byte, error) {
	return nil, nil
}

func constructEmailMessage(emailData EmailData) string {
	boundary := "boundary"
	header := "From: " + emailData.From + "\n" +
		"To: " + emailData.To + "\n" +
		"Subject: " + emailData.Subject + "\n" +
		"MIME-Version: 1.0\n" +
		"Content-Type: multipart/alternative; boundary=" + boundary + "\n\n"

	body := "--" + boundary + "\n" +
		"Content-Type: text/plain; charset=UTF-8\n\n" +
		emailData.Text + "\n\n"
	if emailData.Html != "" {
		body += "--" + boundary + "\n" +
			"Content-Type: text/html; charset=UTF-8\n\n" +
			emailData.Html + "\n\n"
	}
	body += "--" + boundary + "--"

	return header + body
}

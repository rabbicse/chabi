package social

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
)

func (c *Client) exchangeGitHub(ctx context.Context, s Settings, code, redirectURI, verifier string) (*Identity, error) {
	raw, f := c.do(ctx, "POST", c.endpoints.GitHubToken, url.Values{
		"client_id":     {s.ClientID},
		"client_secret": {s.ClientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}, map[string]string{"Accept": "application/json"})
	if f != nil {
		return nil, f
	}
	// GitHub answers 200 for a refused code, with an "error" member.
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if json.Unmarshal(raw, &tok) != nil {
		return nil, fail("provider_response")
	}
	if tok.Error != "" {
		return nil, fail("github_token_error")
	}
	if tok.AccessToken == "" {
		return nil, fail("provider_response")
	}
	auth := map[string]string{"Authorization": "Bearer " + tok.AccessToken, "Accept": "application/vnd.github+json"}

	raw, f = c.do(ctx, "GET", c.endpoints.GitHubUser, nil, auth)
	if f != nil {
		return nil, f
	}
	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
	}
	if json.Unmarshal(raw, &user) != nil || user.ID <= 0 {
		return nil, fail("provider_response")
	}

	raw, f = c.do(ctx, "GET", c.endpoints.GitHubEmails, nil, auth)
	if f != nil {
		return nil, f
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if json.Unmarshal(raw, &emails) != nil {
		return nil, fail("provider_response")
	}
	email := ""
	for _, e := range emails {
		if e.Primary && e.Verified && e.Email != "" {
			email = e.Email
			break
		}
	}
	if email == "" {
		return nil, fail("github_no_verified_email")
	}
	name := user.Name
	if name == "" {
		name = user.Login
	}
	return &Identity{Subject: strconv.FormatInt(user.ID, 10), Email: email, Name: name, EmailVerified: true}, nil
}

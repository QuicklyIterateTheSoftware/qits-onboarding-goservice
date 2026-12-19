package clients

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// RegisterToken is a register token qits-idp minted for a PERSON redeem: id
// names it for GET /idp/api/register-tokens/{id}, Token is the secret the
// person registers with.
type RegisterToken struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

// Idp is the client of qits-idp's register tokens.
type Idp struct {
	// BaseURL is qits-idp with its path prefix: https://idp.qits.<domain>/idp.
	BaseURL string
	HTTP    *http.Client
}

// NewIdp is a client of base whose calls carry tokens' bearer.
func NewIdp(base string, tokens httpx.TokenSource) *Idp {
	base = strings.TrimRight(base, "/")
	t := &httpx.Transport{Tokens: tokens}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		t.AllowedHosts = []string{u.Scheme + "://" + u.Host}
	}
	return &Idp{BaseURL: base, HTTP: &http.Client{Transport: t, Timeout: 10 * time.Second}}
}

// MintRegisterToken mints one register token: POST /idp/api/register-tokens,
// which admits this service's own client. Any failure is an error naming it;
// the token never appears in one.
func (i *Idp) MintRegisterToken(ctx context.Context) (*RegisterToken, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.BaseURL+"/api/register-tokens", nil)
	if err != nil {
		return nil, fmt.Errorf("qits-idp could not be asked for a register token: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := i.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("qits-idp could not be asked for a register token: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("qits-idp's register token answer could not be read: %w", err)
	}
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("qits-idp answered %d when asked for a register token", res.StatusCode)
	}
	var t RegisterToken
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, errors.New("qits-idp's register token answer is not JSON")
	}
	if t.ID == "" || t.Token == "" {
		return nil, errors.New("qits-idp's register token answer names no id or token")
	}
	return &t, nil
}

// ErrNoSuchRegisterToken is qits-idp's 404 {"error":"not_found"} for a
// register token id: it will never be consumed.
var ErrNoSuchRegisterToken = errors.New("qits-idp knows no such register token")

// RegisterTokenState is what qits-idp tells of a register token it minted for
// this service: CreatedUserID is the user who registered with it, nil until
// somebody has.
type RegisterTokenState struct {
	ID            string  `json:"id"`
	CreatedAt     string  `json:"createdAt"`
	ConsumedAt    *string `json:"consumedAt"`
	CreatedUserID *string `json:"createdUserId"`
}

// RegisterToken reads the register token id: GET /idp/api/register-tokens/{id},
// which admits this service's own client. ErrNoSuchRegisterToken for qits-idp's
// 404; any other failure is an error naming it.
func (i *Idp) RegisterToken(ctx context.Context, id string) (*RegisterTokenState, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, i.BaseURL+"/api/register-tokens/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, fmt.Errorf("qits-idp could not be asked for the register token: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := i.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("qits-idp could not be asked for the register token: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("qits-idp's answer for the register token could not be read: %w", err)
	}
	if res.StatusCode == http.StatusNotFound {
		// Only qits-idp's own refusal: a 404 of something in between (a
		// wrong address) is a failure to retry, not a token that is gone.
		var r struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &r) == nil && r.Error == "not_found" {
			return nil, ErrNoSuchRegisterToken
		}
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("qits-idp answered %d when asked for the register token", res.StatusCode)
	}
	var s RegisterTokenState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, errors.New("qits-idp's answer for the register token is not JSON")
	}
	if s.ID == "" {
		return nil, errors.New("qits-idp's answer for the register token names no id")
	}
	if s.CreatedUserID != nil && *s.CreatedUserID == "" {
		s.CreatedUserID = nil
	}
	return &s, nil
}

// Package clients holds this service's clients of other qits services. Every
// call carries the service's own bearer (its idp client, qits:system).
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

// ErrNoSuchTarget is qits-system's 404 for a target id.
var ErrNoSuchTarget = errors.New("qits-system knows no such target")

// Target is what this service reads of a qits-system target.
type Target struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// System is the client of qits-system's targets API.
type System struct {
	// BaseURL is qits-system with its path prefix: https://system.qits.<domain>/system.
	BaseURL string
	HTTP    *http.Client
}

// NewSystem is a client of base whose calls carry tokens' bearer. tokens may be nil.
func NewSystem(base string, tokens httpx.TokenSource) *System {
	base = strings.TrimRight(base, "/")
	t := &httpx.Transport{Tokens: tokens}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		t.AllowedHosts = []string{u.Scheme + "://" + u.Host}
	}
	return &System{BaseURL: base, HTTP: &http.Client{Transport: t, Timeout: 10 * time.Second}}
}

// Target reads the target id: GET /system/api/targets/{id}. ErrNoSuchTarget
// when qits-system answers 404; any other failure is an error naming it.
func (s *System) Target(ctx context.Context, id string) (*Target, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.BaseURL+"/api/targets/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, fmt.Errorf("qits-system could not be asked for the target: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := s.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("qits-system could not be asked for the target: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("qits-system's answer for the target could not be read: %w", err)
	}
	switch {
	case res.StatusCode == http.StatusNotFound:
		return nil, ErrNoSuchTarget
	case res.StatusCode/100 != 2:
		return nil, fmt.Errorf("qits-system answered %d when asked for the target", res.StatusCode)
	}
	var t Target
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("qits-system's answer for the target is not JSON: %w", err)
	}
	if t.ID == "" {
		return nil, errors.New("qits-system's answer for the target names no id")
	}
	return &t, nil
}

package tokens

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
)

// PublicActor is the audit's actor of a redeem: nobody signs in to redeem.
const PublicActor = "public"

// DefaultNodeName is a TARGET redeem's name when it sends none.
const DefaultNodeName = "node"

var (
	// tokenForm is the whole token: the prefix, the kind letter and 43
	// characters of unpadded base64url (32 bytes).
	tokenForm = regexp.MustCompile(`^qits_onb_[pdwt]_[A-Za-z0-9_-]{43}$`)
	// nameForm is network-access's peer name rule: a DNS label.
	nameForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// KindOfToken is the kind the token's letter names, "" for a string that is
// not of the token form.
func KindOfToken(token string) string {
	if !tokenForm.MatchString(token) {
		return ""
	}
	for kind, letter := range letters {
		if token[len(Prefix)] == letter[0] {
			return kind
		}
	}
	return ""
}

// ValidPublicKey reports whether key is a WireGuard public key as wg prints
// it: 44 characters of standard base64 over 32 bytes.
func ValidPublicKey(key string) bool {
	if len(key) != 44 {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(raw) == 32
}

// RedeemRequest is the public redeem's body.
type RedeemRequest struct {
	Token     string `json:"token"`
	PublicKey string `json:"publicKey"`
	Name      string `json:"name"`
	// Client names the program redeeming, optional. "qits-app" (the qits
	// Android app) or "qits-cli" on a DEVICE token, or "qits-cli" on a WORKSTATION one, makes the peer managed
	// CLIENT; anything else, an unknown value too, leaves it MANUAL.
	Client string `json:"client,omitempty"`
}

// The Clients that keep their own peer config current.
const (
	ClientApp = "qits-app"
	ClientCLI = "qits-cli"
)

// Peer managements network-access knows.
const (
	ManagementManual = "MANUAL"
	ManagementClient = "CLIENT"
)

// managementOf is the management of the peer a redeem of kind enrolls.
func managementOf(kind, client string) string {
	switch {
	case kind == Device && (client == ClientApp || client == ClientCLI):
		return ManagementClient
	case kind == Workstation && client == ClientCLI:
		// `qits onboarding`: its companion keeps the config current, as `network-access up`'s does.
		return ManagementClient
	}
	return ManagementManual
}

// Next is what the person does after the tunnel is up, by kind.
type Next struct {
	Register      string `json:"register,omitempty"`
	RegisterToken string `json:"registerToken,omitempty"`
	Idp           string `json:"idp,omitempty"`
	TargetID      string `json:"targetId,omitempty"`
}

// Redemption is a redeem's outcome: the tunnel as network-access answered it.
type Redemption struct {
	Kind   string
	Tunnel *clients.Tunnel
	Next   Next
}

// Refused is a token that cannot be redeemed: unknown, used, expired or
// revoked. The public answer is the same for all four; Reason is the audit's.
type Refused struct{ Reason string }

func (e *Refused) Error() string { return "the token is refused (" + e.Reason + ")" }

// ErrNameTaken is network-access's refusal of the name or the key.
var ErrNameTaken = errors.New("the name or the key is taken")

// TryAgain is a redeem that failed for a reason that passes: no edge has
// reported yet, or a peer could not be reached. The token is unchanged.
type TryAgain struct {
	Reason string // audit.ReasonNoEdge or audit.ReasonUpstream
	Err    error
}

func (e *TryAgain) Error() string { return e.Err.Error() }
func (e *TryAgain) Unwrap() error { return e.Err }

// Tunnels are network-access's doors the redeem uses.
type Tunnels interface {
	Enroll(ctx context.Context, owner, name, publicKey, management string) (*clients.Tunnel, error)
	Join(ctx context.Context, targetID, name, publicKey string) (*clients.Tunnel, error)
	Revoke(ctx context.Context, peerID string) error
}

// RegisterTokens mints qits-idp register tokens.
type RegisterTokens interface {
	MintRegisterToken(ctx context.Context) (*clients.RegisterToken, error)
}

// TxBeginner opens a transaction (*db.Pool is one).
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// revokeTimeout bounds the best-effort revoke of a peer whose redeem failed.
const revokeTimeout = 10 * time.Second

// Redeem spends the token for a tunnel, in one transaction: the token row is
// locked, network-access enrolls the device (or joins the node), a PERSON
// token also gets a qits-idp register token, and the row is marked redeemed.
// A failure after the peer exists revokes it, best effort, and leaves the
// token ACTIVE. Every call is audited (REDEEM), a refused one too.
//
// Errors: *BadRequest, *Refused, ErrNameTaken, *TryAgain; anything else is a
// failure of this service.
func (s *Service) Redeem(ctx context.Context, req RedeemRequest) (*Redemption, error) {
	entry := audit.Entry{Actor: PublicActor, Operation: audit.Redeem, Kind: KindOfToken(req.Token)}
	if req.Token != "" {
		entry.TokenHint = audit.Hint(req.Token)
	}
	out, row, err := s.redeem(ctx, req)
	if row.ID != "" {
		entry.TokenID, entry.Kind = row.ID, row.Kind
	}
	var bad *BadRequest
	var refused *Refused
	var again *TryAgain
	switch {
	case err == nil:
		entry.Outcome, entry.PeerID = audit.OK, out.Tunnel.PeerID
		if managementOf(out.Kind, req.Client) == ManagementClient {
			entry.Detail = "client=" + req.Client
		}
	case errors.As(err, &bad):
		entry.Outcome, entry.Reason, entry.Detail = audit.Refused, audit.ReasonBadRequest, bad.Detail
	case errors.As(err, &refused):
		entry.Outcome, entry.Reason = audit.Refused, refused.Reason
	case errors.Is(err, ErrNameTaken):
		entry.Outcome, entry.Reason, entry.Detail = audit.Refused, audit.ReasonNameTaken, err.Error()
	case errors.As(err, &again):
		entry.Outcome, entry.Reason, entry.Detail = audit.Failed, again.Reason, err.Error()
	default:
		entry.Outcome, entry.Detail = audit.Failed, err.Error()
	}
	s.Audit.Record(ctx, entry)
	return out, err
}

func (s *Service) redeem(ctx context.Context, req RedeemRequest) (*Redemption, store.ObToken, error) {
	var none store.ObToken
	if req.Token == "" {
		return nil, none, &BadRequest{"token is required"}
	}
	if !ValidPublicKey(req.PublicKey) {
		return nil, none, &BadRequest{"publicKey must be a WireGuard public key: 44 characters of base64 over 32 bytes"}
	}
	kind := KindOfToken(req.Token)
	if kind == "" {
		// Not of the token form: no token this service ever minted.
		return nil, none, &Refused{Reason: audit.ReasonUnknown}
	}
	name := req.Name
	switch {
	case name == "" && kind == Target:
		name = DefaultNodeName
	case name == "":
		return nil, none, &BadRequest{"name is required: a DNS label such as pixel-8"}
	case !nameForm.MatchString(name):
		return nil, none, &BadRequest{"name must be a DNS label: lower-case letters, digits and inner dashes, at most 63"}
	}
	if s.Pool == nil || s.Tunnels == nil {
		return nil, none, errors.New("the redeem is not wired: no database pool or network-access client")
	}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, none, &TryAgain{Reason: audit.ReasonUpstream, Err: fmt.Errorf("the database could not start the redeem: %w", err)}
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := s.Queries.WithTx(tx)

	row, err := q.LockTokenByHash(ctx, Hash(req.Token))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, none, &Refused{Reason: audit.ReasonUnknown}
	}
	if err != nil {
		return nil, none, &TryAgain{Reason: audit.ReasonUpstream, Err: fmt.Errorf("the token could not be read: %w", err)}
	}
	now := s.now()
	if state := StateOf(row, now); state != Active {
		return nil, row, &Refused{Reason: reasonOf(state)}
	}

	var tunnel *clients.Tunnel
	switch row.Kind {
	case Target:
		if row.TargetID == nil {
			return nil, row, errors.New("the TARGET token names no target")
		}
		tunnel, err = s.Tunnels.Join(ctx, *row.TargetID, name, req.PublicKey)
	default:
		if row.OwnerUserID == nil {
			return nil, row, errors.New("the " + row.Kind + " token names no owner")
		}
		tunnel, err = s.Tunnels.Enroll(ctx, *row.OwnerUserID, name, req.PublicKey, managementOf(row.Kind, req.Client))
	}
	switch {
	case errors.Is(err, clients.ErrTaken):
		return nil, row, fmt.Errorf("%w: %v", ErrNameTaken, err)
	case errors.Is(err, clients.ErrNoEdge):
		return nil, row, &TryAgain{Reason: audit.ReasonNoEdge, Err: err}
	case err != nil:
		return nil, row, &TryAgain{Reason: audit.ReasonUpstream, Err: err}
	}

	out := &Redemption{Kind: row.Kind, Tunnel: tunnel}
	var registerID *string
	switch row.Kind {
	case Person:
		if s.Registers == nil {
			err = errors.New("no qits-idp client to mint a register token")
		} else {
			var rt *clients.RegisterToken
			rt, err = s.Registers.MintRegisterToken(ctx)
			if err == nil {
				registerID = &rt.ID
				out.Next = Next{Register: s.Config.SignInURL + "/register?token=" + url.QueryEscape(rt.Token), RegisterToken: rt.Token}
			}
		}
	case Target:
		out.Next = Next{TargetID: *row.TargetID}
	default:
		out.Next = Next{Idp: s.Config.SignInURL}
	}
	if err == nil {
		peerID, peerName := tunnel.PeerID, name
		_, err = q.MarkRedeemed(ctx, store.MarkRedeemedParams{Now: now, PeerID: &peerID, PeerName: &peerName, RegisterTokenID: registerID, ID: row.ID})
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		return nil, row, &TryAgain{Reason: audit.ReasonUpstream, Err: fmt.Errorf("%v; %s", err, s.revokePeer(ctx, tunnel.PeerID))}
	}
	return out, row, nil
}

// revokePeer revokes a peer whose redeem failed after it was made, best
// effort, and says how that went.
func (s *Service) revokePeer(ctx context.Context, peerID string) string {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
	defer cancel()
	if err := s.Tunnels.Revoke(rctx, peerID); err != nil {
		return "the new peer " + peerID + " could not be revoked: " + err.Error()
	}
	return "the new peer " + peerID + " was revoked"
}

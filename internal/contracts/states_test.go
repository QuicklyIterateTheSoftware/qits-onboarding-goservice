package contracts_test

import (
	"context"
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

// operator is the default caller of the golden masters: qits:admin and qits:system.
const operator = "operator"

// The ids the states hand over. Their values do not matter: the replay
// freezes every UUID.
const (
	knownTarget   = "0193b6e2-7a00-7000-8000-00000000a001"
	unknownTarget = "0193b6e2-7a00-7000-8000-00000000a002"
	unknownToken  = "0193b6e2-7a00-7000-8000-00000000b001"
)

type providerStates struct {
	t   *testing.T
	env *testkit.Env
	// params are the parameters a consumer's pact gives the state being set up:
	// a consumer replays this service's golden masters with their frozen ids, so
	// a state honours the id the pact names when there is one.
	params map[string]any
}

func (s *providerStates) handlers() map[string]func() map[string]any {
	return map[string]func() map[string]any{
		"no onboarding tokens":               func() map[string]any { return map[string]any{} },
		"a target registered in qits-system": s.aTargetRegisteredInQitsSystem,
		"a target qits-system does not know": func() map[string]any { return map[string]any{"targetId": unknownTarget} },
		"an active device token":             s.anActiveDeviceToken,
		"a revoked device token":             s.aRevokedDeviceToken,
		"no token with the given id":         func() map[string]any { return map[string]any{"tokenId": unknownToken} },
		// The public redeem's states (qits-4239): each hands over the token string,
		// which the replay's token stream makes the same every run.
		"an active device token to redeem":                   func() map[string]any { return s.toRedeem(apigen.KindDevice, testkit.NAOK) },
		"an active device token to redeem from the qits app": func() map[string]any { return s.toRedeem(apigen.KindDevice, testkit.NAOK) },
		"an active person token to redeem":                   func() map[string]any { return s.toRedeem(apigen.KindPerson, testkit.NAOK) },
		"an active target token to redeem":                   func() map[string]any { return s.toRedeem(apigen.KindTarget, testkit.NAOK) },
		"an active device token whose name network-access holds": func() map[string]any {
			return s.toRedeem(apigen.KindDevice, testkit.NATaken)
		},
		"an active device token while no edge has reported itself": func() map[string]any {
			return s.toRedeem(apigen.KindDevice, testkit.NANoEdge)
		},
	}
}

// toRedeem mints an active token of kind to redeem, with network-access
// answering in mode.
func (s *providerStates) toRedeem(kind apigen.Kind, mode string) map[string]any {
	req := tokens.MintRequest{Kind: kind, Label: "to redeem"}
	switch kind {
	case apigen.KindDevice:
		req.OwnerUserID = "alice"
	case apigen.KindTarget:
		s.env.System.Add(knownTarget, "lab")
		req.TargetID = knownTarget
	}
	m, err := s.env.Tokens.Mint(context.Background(), s.caller(), req)
	if err != nil {
		s.t.Fatalf("mint the state's token: %v", err)
	}
	s.env.NetworkAccess.Mode(mode)
	token := m.Secret
	if named, ok := s.params["token"].(string); ok && named != "" && named != token {
		// A consumer's pact names its token, one of the shape it was recorded
		// with (the old qits_onb_<k>_<secret> before qits-5197, still
		// redeemed): the state's token is that one, with the minted row's fields.
		var keyID *string
		if p, err := downloadkey.Parse(tokens.KeyOf(named)); err == nil {
			id := downloadkey.IDText(p.ID)
			keyID = &id
		}
		if _, err := s.env.Pool.Exec(context.Background(), "UPDATE ob_token SET token_hash = $1, key_id = $2 WHERE id = $3",
			tokens.Hash(named), keyID, m.Token.ID); err != nil {
			s.t.Fatalf("name the state's token: %v", err)
		}
		token = named
	}
	out := map[string]any{"token": token}
	if kind == apigen.KindTarget {
		out["targetId"] = knownTarget
	}
	return out
}

func (s *providerStates) caller() tokens.Caller {
	return tokens.Caller{Subject: operator, Roles: []string{"qits:admin", "qits:system"}, Admin: true}
}

func (s *providerStates) aTargetRegisteredInQitsSystem() map[string]any {
	id := knownTarget
	if v, ok := s.params["targetId"].(string); ok && v != "" {
		id = v
	}
	s.env.System.Add(id, "lab")
	return map[string]any{"targetId": id}
}

func (s *providerStates) mintDevice() string {
	m, err := s.env.Tokens.Mint(context.Background(), s.caller(), tokens.MintRequest{Kind: apigen.KindDevice, Label: "laptop"})
	if err != nil {
		s.t.Fatalf("mint the state's token: %v", err)
	}
	return m.Token.ID
}

func (s *providerStates) anActiveDeviceToken() map[string]any {
	return map[string]any{"tokenId": s.mintDevice()}
}

func (s *providerStates) aRevokedDeviceToken() map[string]any {
	id := s.mintDevice()
	if _, _, err := s.env.Tokens.Revoke(context.Background(), s.caller(), id); err != nil {
		s.t.Fatalf("revoke the state's token: %v", err)
	}
	return map[string]any{"tokenId": id}
}

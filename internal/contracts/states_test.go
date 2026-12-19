package contracts_test

import (
	"context"
	"testing"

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
}

func (s *providerStates) handlers() map[string]func() map[string]any {
	return map[string]func() map[string]any{
		"no onboarding tokens":               func() map[string]any { return map[string]any{} },
		"a target registered in qits-system": s.aTargetRegisteredInQitsSystem,
		"a target qits-system does not know": func() map[string]any { return map[string]any{"targetId": unknownTarget} },
		"an active device token":             s.anActiveDeviceToken,
		"a revoked device token":             s.aRevokedDeviceToken,
		"no token with the given id":         func() map[string]any { return map[string]any{"tokenId": unknownToken} },
	}
}

func (s *providerStates) caller() tokens.Caller {
	return tokens.Caller{Subject: operator, Roles: []string{"qits:admin", "qits:system"}, Admin: true}
}

func (s *providerStates) aTargetRegisteredInQitsSystem() map[string]any {
	s.env.System.Add(knownTarget, "lab")
	return map[string]any{"targetId": knownTarget}
}

func (s *providerStates) mintDevice() string {
	m, err := s.env.Tokens.Mint(context.Background(), s.caller(), tokens.MintRequest{Kind: tokens.Device, Label: "laptop"})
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

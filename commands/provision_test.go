// Copyright 2026 OpenPubkey
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/opkssh/commands/config"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
)

func TestDeriveLinuxUsernameAndValidation(t *testing.T) {
	t.Parallel()

	username, err := DeriveLinuxUsername("subject-123", "opk_", 12)
	require.NoError(t, err)
	require.Equal(t, "opk_", username[:4])
	require.Len(t, username, 16)
	require.NoError(t, ValidateLinuxUsername(username))

	_, err = DeriveLinuxUsername("subject-123", "opk_", 0)
	require.ErrorContains(t, err, "hash length")

	badPrefixUser, err := DeriveLinuxUsername("subject-123", "9bad_", 12)
	require.NoError(t, err)
	require.ErrorContains(t, ValidateLinuxUsername(badPrefixUser), "invalid linux username")
}

func TestHasRequiredRole(t *testing.T) {
	t.Parallel()

	require.True(t, HasRequiredRole([]string{"user", "admin"}, []string{"admin"}))
	require.True(t, HasRequiredRole([]string{" user ", "auditor"}, []string{"user"}))
	require.False(t, HasRequiredRole([]string{"user"}, []string{"admin"}))
	require.True(t, HasRequiredRole([]string{"user"}, nil))
}

func TestLinuxProvisionerIdempotent(t *testing.T) {
	t.Parallel()

	createHome := true
	cfg := config.ProvisionConfig{
		Mode:           ProvisionModeRequired,
		TrustedIssuer:  "https://issuer.example.com",
		RequiredRoles:  []string{"bastion-users"},
		AdminRoles:     []string{"bastion-admins"},
		DefaultGroup:   "bastion-users",
		AdminGroup:     "sudo",
		UsernamePrefix: "opk_",
		HashLen:        12,
		AuditMapPath:   "/var/lib/opkssh/user-map.csv",
		Shell:          "/bin/bash",
		CreateHome:     &createHome,
	}
	claims := ProvisionClaims{
		Issuer:            "https://issuer.example.com",
		Subject:           "oidc-subject-1",
		Email:             "alice@example.com",
		PreferredUsername: "alice",
		Roles:             []string{"bastion-users", "bastion-admins"},
	}

	fakeSystem := &fakeUserSystem{}
	fs := afero.NewMemMapFs()
	p := &LinuxProvisioner{
		Fs:     fs,
		System: fakeSystem,
		Now: func() time.Time {
			return time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC)
		},
	}

	firstUser, err := p.Provision(context.Background(), cfg, claims)
	require.NoError(t, err)
	secondUser, err := p.Provision(context.Background(), cfg, claims)
	require.NoError(t, err)
	require.Equal(t, firstUser, secondUser)
	require.Equal(t, 1, fakeSystem.createGroupCalls)
	require.Equal(t, 1, fakeSystem.createUserCalls)

	mapBytes, err := afero.ReadFile(fs, cfg.AuditMapPath)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(mapBytes)), "\n")
	require.Len(t, lines, 1)
}

func TestProvisionManagerModes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		mode          string
		claims        ProvisionClaims
		hookCommand   string
		provErr       error
		hookErr       error
		wantErr       string
		wantWarnCount int
		wantProvCalls int
		wantHookCalls int
	}{
		{
			name:          "off mode does nothing",
			mode:          ProvisionModeOff,
			provErr:       errors.New("should not run"),
			wantWarnCount: 0,
			wantProvCalls: 0,
		},
		{
			name:          "best effort ignores missing claims",
			mode:          ProvisionModeBestEffort,
			claims:        ProvisionClaims{},
			wantWarnCount: 1,
			wantProvCalls: 0,
		},
		{
			name:    "required fails missing claims",
			mode:    ProvisionModeRequired,
			claims:  ProvisionClaims{},
			wantErr: "missing verified issuer/sub claims",
		},
		{
			name: "best effort logs provisioning error",
			mode: ProvisionModeBestEffort,
			claims: ProvisionClaims{
				Issuer:  "https://issuer.example.com",
				Subject: "sub-1",
			},
			provErr:       errors.New("boom"),
			wantWarnCount: 1,
			wantProvCalls: 1,
		},
		{
			name: "required returns provisioning error",
			mode: ProvisionModeRequired,
			claims: ProvisionClaims{
				Issuer:  "https://issuer.example.com",
				Subject: "sub-1",
			},
			provErr:       errors.New("boom"),
			wantErr:       "boom",
			wantProvCalls: 1,
		},
		{
			name: "hook execution path",
			mode: ProvisionModeRequired,
			claims: ProvisionClaims{
				Issuer:  "https://issuer.example.com",
				Subject: "sub-1",
			},
			hookCommand:   "/bin/true",
			wantProvCalls: 0,
			wantHookCalls: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fakeProvisioner := &fakeProvisioner{err: tt.provErr}
			fakeHook := &fakeHookExecutor{err: tt.hookErr}
			warnings := []string{}
			m := &ProvisionManager{
				Provisioner:  fakeProvisioner,
				HookExecutor: fakeHook,
				TreatAsUnsafe: func(msg string) {
					warnings = append(warnings, msg)
				},
			}

			err := m.Run(context.Background(), config.ProvisionConfig{
				Mode:        tt.mode,
				HookCommand: tt.hookCommand,
			}, tt.claims)

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			require.Len(t, warnings, tt.wantWarnCount)
			require.Equal(t, tt.wantProvCalls, fakeProvisioner.calls)
			require.Equal(t, tt.wantHookCalls, fakeHook.calls)
		})
	}
}

func TestClaimsFromPKToken(t *testing.T) {
	t.Parallel()

	pkt := &pktoken.PKToken{Payload: []byte(`{"iss":"https://issuer.example.com","sub":"abc","email":"alice@example.com","preferred_username":"alice","roles":["admin","users"]}`)}
	claims, err := ClaimsFromPKToken(pkt, "root")
	require.NoError(t, err)
	require.Equal(t, "https://issuer.example.com", claims.Issuer)
	require.Equal(t, "abc", claims.Subject)
	require.Equal(t, []string{"admin", "users"}, claims.Roles)
	require.Equal(t, "root", claims.RequestedPrincipal)
}

type fakeProvisioner struct {
	calls int
	err   error
}

func (f *fakeProvisioner) Provision(_ context.Context, _ config.ProvisionConfig, _ ProvisionClaims) (string, error) {
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	return "opk_123", nil
}

type fakeHookExecutor struct {
	calls int
	err   error
}

func (f *fakeHookExecutor) Execute(_ context.Context, _ config.ProvisionConfig, _ ProvisionClaims) error {
	f.calls++
	return f.err
}

type fakeUserSystem struct {
	groups           map[string]struct{}
	users            map[string]struct{}
	createGroupCalls int
	createUserCalls  int
}

func (f *fakeUserSystem) GroupExists(name string) (bool, error) {
	if f.groups == nil {
		f.groups = map[string]struct{}{}
	}
	_, ok := f.groups[name]
	return ok, nil
}

func (f *fakeUserSystem) CreateGroup(name string) error {
	if f.groups == nil {
		f.groups = map[string]struct{}{}
	}
	f.createGroupCalls++
	f.groups[name] = struct{}{}
	return nil
}

func (f *fakeUserSystem) UserExists(name string) (bool, error) {
	if f.users == nil {
		f.users = map[string]struct{}{}
	}
	_, ok := f.users[name]
	return ok, nil
}

func (f *fakeUserSystem) CreateUser(username string, group string, shell string, createHome bool) error {
	if f.users == nil {
		f.users = map[string]struct{}{}
	}
	_ = group
	_ = shell
	_ = createHome
	f.createUserCalls++
	f.users[username] = struct{}{}
	return nil
}

func (f *fakeUserSystem) AddUserToGroup(username string, group string) error {
	_ = username
	_ = group
	return nil
}

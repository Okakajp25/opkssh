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
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/opkssh/commands/config"
	"github.com/spf13/afero"
)

const (
	ProvisionModeOff        = "off"
	ProvisionModeBestEffort = "best_effort"
	ProvisionModeRequired   = "required"
)

var linuxUsernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{2,31}$`)

type ProvisionClaims struct {
	Issuer             string
	Subject            string
	Email              string
	PreferredUsername  string
	Roles              []string
	RequestedPrincipal string
}

type UserSystem interface {
	GroupExists(name string) (bool, error)
	CreateGroup(name string) error
	UserExists(name string) (bool, error)
	CreateUser(username string, group string, shell string, createHome bool) error
	AddUserToGroup(username string, group string) error
}

type Provisioner interface {
	Provision(ctx context.Context, cfg config.ProvisionConfig, claims ProvisionClaims) (string, error)
}

type HookExecutor interface {
	Execute(ctx context.Context, cfg config.ProvisionConfig, claims ProvisionClaims) error
}

type LinuxProvisioner struct {
	Fs     afero.Fs
	System UserSystem
	Now    func() time.Time
}

type ProvisionManager struct {
	Provisioner   Provisioner
	HookExecutor  HookExecutor
	TreatAsUnsafe func(msg string)
}

type CommandHookExecutor struct{}

type ExecUserSystem struct{}

func NewLinuxProvisioner(fs afero.Fs) *LinuxProvisioner {
	return &LinuxProvisioner{
		Fs:     fs,
		System: ExecUserSystem{},
		Now:    time.Now,
	}
}

func NewProvisionManager(fs afero.Fs) *ProvisionManager {
	return &ProvisionManager{
		Provisioner:  NewLinuxProvisioner(fs),
		HookExecutor: CommandHookExecutor{},
		TreatAsUnsafe: func(msg string) {
			log.Printf("provision warning: %s", msg)
		},
	}
}

func (m *ProvisionManager) Run(ctx context.Context, cfg config.ProvisionConfig, claims ProvisionClaims) error {
	mode := normalizeProvisionMode(cfg.Mode)
	if mode == ProvisionModeOff {
		return nil
	}

	if claims.Issuer == "" || claims.Subject == "" {
		err := errors.New("missing verified issuer/sub claims")
		if mode == ProvisionModeRequired {
			return err
		}
		m.TreatAsUnsafe(err.Error())
		return nil
	}

	var err error
	if cfg.HookCommand != "" {
		err = m.HookExecutor.Execute(ctx, cfg, claims)
	} else {
		_, err = m.Provisioner.Provision(ctx, cfg, claims)
	}

	if err != nil {
		if mode == ProvisionModeRequired {
			return err
		}
		m.TreatAsUnsafe(err.Error())
	}

	return nil
}

func (p *LinuxProvisioner) Provision(_ context.Context, cfg config.ProvisionConfig, claims ProvisionClaims) (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("opkssh provisioning currently supports linux only")
	}

	cfg.ApplyDefaults()

	if strings.TrimSpace(claims.Issuer) == "" || strings.TrimSpace(claims.Subject) == "" {
		return "", fmt.Errorf("issuer and sub claims are required")
	}
	if strings.TrimSpace(cfg.TrustedIssuer) == "" {
		return "", fmt.Errorf("provision.trusted_issuer must be configured")
	}
	if claims.Issuer != cfg.TrustedIssuer {
		return "", fmt.Errorf("issuer mismatch")
	}
	if len(cfg.RequiredRoles) > 0 && !HasRequiredRole(claims.Roles, cfg.RequiredRoles) {
		return "", fmt.Errorf("missing required role")
	}

	username, err := DeriveLinuxUsername(claims.Subject, cfg.UsernamePrefix, cfg.HashLen)
	if err != nil {
		return "", err
	}
	if err := ValidateLinuxUsername(username); err != nil {
		return "", err
	}

	exists, err := p.System.GroupExists(cfg.DefaultGroup)
	if err != nil {
		return "", err
	}
	if !exists {
		if err := p.System.CreateGroup(cfg.DefaultGroup); err != nil {
			return "", err
		}
	}

	exists, err = p.System.UserExists(username)
	if err != nil {
		return "", err
	}
	if !exists {
		if err := p.System.CreateUser(username, cfg.DefaultGroup, cfg.Shell, cfg.CreateHome != nil && *cfg.CreateHome); err != nil {
			return "", err
		}
	}

	if cfg.AdminGroup != "" && HasRequiredRole(claims.Roles, cfg.AdminRoles) {
		if err := p.System.AddUserToGroup(username, cfg.AdminGroup); err != nil {
			return "", err
		}
	}

	if err := appendAuditMap(p.Fs, cfg.AuditMapPath, username, claims, p.Now().UTC()); err != nil {
		return "", err
	}

	return username, nil
}

func (CommandHookExecutor) Execute(ctx context.Context, cfg config.ProvisionConfig, claims ProvisionClaims) error {
	args := append([]string{}, cfg.HookArgs...)
	if claims.RequestedPrincipal != "" {
		args = append(args, claims.RequestedPrincipal)
	}
	cmd := exec.CommandContext(ctx, cfg.HookCommand, args...)
	cmd.Env = append(os.Environ(),
		"OPKSSH_OIDC_ISS="+claims.Issuer,
		"OPKSSH_OIDC_SUB="+claims.Subject,
		"OPKSSH_OIDC_EMAIL="+claims.Email,
		"OPKSSH_OIDC_PREFERRED_USERNAME="+claims.PreferredUsername,
		"OPKSSH_OIDC_ROLES="+strings.Join(claims.Roles, ","),
		"OPKSSH_OIDC_PRINCIPAL="+claims.RequestedPrincipal,
	)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("provision hook failed: %w", err)
	}
	return nil
}

func (ExecUserSystem) GroupExists(name string) (bool, error) {
	_, err := exec.Command("getent", "group", name).Output()
	if err == nil {
		return true, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 2 {
		return false, nil
	}
	return false, err
}

func (ExecUserSystem) CreateGroup(name string) error {
	return exec.Command("groupadd", "--system", name).Run()
}

func (ExecUserSystem) UserExists(name string) (bool, error) {
	if err := exec.Command("id", name).Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() != 0 {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (ExecUserSystem) CreateUser(username string, group string, shell string, createHome bool) error {
	args := []string{"--gid", group, "--shell", shell}
	if createHome {
		args = append(args, "--create-home")
	}
	args = append(args, username)
	return exec.Command("useradd", args...).Run()
}

func (ExecUserSystem) AddUserToGroup(username string, group string) error {
	return exec.Command("usermod", "-aG", group, username).Run()
}

func normalizeProvisionMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ProvisionModeBestEffort:
		return ProvisionModeBestEffort
	case ProvisionModeRequired:
		return ProvisionModeRequired
	default:
		return ProvisionModeOff
	}
}

func DeriveLinuxUsername(sub, prefix string, hashLen int) (string, error) {
	if strings.TrimSpace(sub) == "" {
		return "", fmt.Errorf("sub claim cannot be empty")
	}
	if hashLen <= 0 || hashLen > 64 {
		return "", fmt.Errorf("hash length must be between 1 and 64")
	}
	if prefix == "" {
		prefix = "opk_"
	}
	hash := sha256.Sum256([]byte(sub))
	hexHash := hex.EncodeToString(hash[:])
	username := prefix + hexHash[:hashLen]
	return username, nil
}

func ValidateLinuxUsername(username string) error {
	if !linuxUsernamePattern.MatchString(username) {
		return fmt.Errorf("invalid linux username %q", username)
	}
	return nil
}

func HasRequiredRole(userRoles []string, requiredRoles []string) bool {
	if len(requiredRoles) == 0 {
		return true
	}
	roleSet := map[string]struct{}{}
	for _, role := range userRoles {
		r := strings.TrimSpace(role)
		if r != "" {
			roleSet[r] = struct{}{}
		}
	}
	for _, required := range requiredRoles {
		if _, ok := roleSet[strings.TrimSpace(required)]; ok {
			return true
		}
	}
	return false
}

func ParseRolesCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	roles := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			roles = append(roles, part)
		}
	}
	sort.Strings(roles)
	return roles
}

func ClaimsFromPKToken(pkt *pktoken.PKToken, requestedPrincipal string) (ProvisionClaims, error) {
	if pkt == nil {
		return ProvisionClaims{}, fmt.Errorf("pk token is required")
	}
	var payload struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`

		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
		Roles             any    `json:"roles"`
	}
	if err := json.Unmarshal(pkt.Payload, &payload); err != nil {
		return ProvisionClaims{}, fmt.Errorf("failed to parse verified token claims: %w", err)
	}
	roles := extractRoles(payload.Roles)
	return ProvisionClaims{
		Issuer:             payload.Iss,
		Subject:            payload.Sub,
		Email:              payload.Email,
		PreferredUsername:  payload.PreferredUsername,
		Roles:              roles,
		RequestedPrincipal: requestedPrincipal,
	}, nil
}

func extractRoles(input any) []string {
	switch value := input.(type) {
	case string:
		return ParseRolesCSV(value)
	case []any:
		roles := make([]string, 0, len(value))
		for _, item := range value {
			if role, ok := item.(string); ok && strings.TrimSpace(role) != "" {
				roles = append(roles, strings.TrimSpace(role))
			}
		}
		sort.Strings(roles)
		return roles
	default:
		return nil
	}
}

func appendAuditMap(fs afero.Fs, auditMapPath, username string, claims ProvisionClaims, now time.Time) error {
	if strings.TrimSpace(auditMapPath) == "" {
		return fmt.Errorf("provision.audit_map_path cannot be empty")
	}

	dir := filepath.Dir(auditMapPath)
	if err := fs.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := fs.Chmod(dir, 0o700); err != nil {
		return err
	}

	if _, err := fs.Stat(auditMapPath); errors.Is(err, os.ErrNotExist) {
		if err := afero.WriteFile(fs, auditMapPath, []byte(""), 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := fs.Chmod(auditMapPath, 0o600); err != nil {
		return err
	}

	exists, err := mappingExists(fs, auditMapPath, username, claims.Subject)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}

	f, err := fs.OpenFile(auditMapPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if err := w.Write([]string{
		username,
		claims.Subject,
		claims.Issuer,
		claims.Email,
		claims.PreferredUsername,
		strings.Join(claims.Roles, ";"),
		claims.RequestedPrincipal,
		now.Format(time.RFC3339),
	}); err != nil {
		return err
	}
	w.Flush()
	return w.Error()
}

func mappingExists(fs afero.Fs, auditMapPath, username, sub string) (bool, error) {
	content, err := afero.ReadFile(fs, auditMapPath)
	if err != nil {
		return false, err
	}

	r := csv.NewReader(strings.NewReader(string(content)))
	for {
		row, err := r.Read()
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			continue
		}
		if len(row) >= 2 && row[0] == username && row[1] == sub {
			return true, nil
		}
	}
}

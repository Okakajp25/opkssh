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

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestServerConfigProvisionDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := NewServerConfig([]byte("---\n"))
	require.NoError(t, err)
	require.Equal(t, "off", cfg.Provision.Mode)
	require.Equal(t, "bastion-users", cfg.Provision.DefaultGroup)
	require.Equal(t, "sudo", cfg.Provision.AdminGroup)
	require.Equal(t, "opk_", cfg.Provision.UsernamePrefix)
	require.Equal(t, 12, cfg.Provision.HashLen)
	require.Equal(t, "/var/lib/opkssh/user-map.csv", cfg.Provision.AuditMapPath)
	require.Equal(t, "/bin/bash", cfg.Provision.Shell)
	require.NotNil(t, cfg.Provision.CreateHome)
	require.True(t, *cfg.Provision.CreateHome)
}

func TestServerConfigProvisionConfiguredValues(t *testing.T) {
	t.Parallel()

	cfg, err := NewServerConfig([]byte(`---
provision:
  mode: required
  trusted_issuer: https://issuer.example.com
  required_roles: [bastion-users]
  admin_roles: [bastion-admins]
  default_group: bastion-users
  admin_group: wheel
  username_prefix: bastion_
  hash_len: 10
  audit_map_path: /secure/maps/audit.csv
  shell: /bin/zsh
  create_home: false
  hook_command: /usr/local/bin/opkssh-provision-hook
  hook_args: [--format, env]
`))
	require.NoError(t, err)

	require.Equal(t, "required", cfg.Provision.Mode)
	require.Equal(t, "https://issuer.example.com", cfg.Provision.TrustedIssuer)
	require.Equal(t, []string{"bastion-users"}, cfg.Provision.RequiredRoles)
	require.Equal(t, []string{"bastion-admins"}, cfg.Provision.AdminRoles)
	require.Equal(t, "wheel", cfg.Provision.AdminGroup)
	require.Equal(t, "bastion_", cfg.Provision.UsernamePrefix)
	require.Equal(t, 10, cfg.Provision.HashLen)
	require.Equal(t, "/secure/maps/audit.csv", cfg.Provision.AuditMapPath)
	require.Equal(t, "/bin/zsh", cfg.Provision.Shell)
	require.NotNil(t, cfg.Provision.CreateHome)
	require.False(t, *cfg.Provision.CreateHome)
	require.Equal(t, "/usr/local/bin/opkssh-provision-hook", cfg.Provision.HookCommand)
	require.Equal(t, []string{"--format", "env"}, cfg.Provision.HookArgs)
}

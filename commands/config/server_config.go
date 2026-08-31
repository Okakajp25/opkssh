// Copyright 2025 OpenPubkey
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
	"os"

	"gopkg.in/yaml.v3"
)

// ServerConfig struct to represent the /etc/opk/config.yml file that runs on the server that the user is SSHing into
type ServerConfig struct {
	EnvVars    map[string]string `yaml:"env_vars"`
	DenyUsers  []string          `yaml:"deny_users"`
	DenyEmails []string          `yaml:"deny_emails"`
	Provision  ProvisionConfig   `yaml:"provision"`
}

type ProvisionConfig struct {
	Mode              string   `yaml:"mode"`
	TrustedIssuer     string   `yaml:"trusted_issuer"`
	RequiredRoles     []string `yaml:"required_roles"`
	AdminRoles        []string `yaml:"admin_roles"`
	DefaultGroup      string   `yaml:"default_group"`
	AdminGroup        string   `yaml:"admin_group"`
	UsernamePrefix    string   `yaml:"username_prefix"`
	HashLen           int      `yaml:"hash_len"`
	AuditMapPath      string   `yaml:"audit_map_path"`
	Shell             string   `yaml:"shell"`
	CreateHome        *bool    `yaml:"create_home"`
	HookCommand       string   `yaml:"hook_command"`
	HookArgs          []string `yaml:"hook_args"`
}

func NewServerConfig(c []byte) (*ServerConfig, error) {
	var serverConfig ServerConfig
	if err := yaml.Unmarshal(c, &serverConfig); err != nil {
		return nil, err
	}
	serverConfig.Provision.ApplyDefaults()

	return &serverConfig, nil
}

func (c *ServerConfig) SetEnvVars() error {
	for k, v := range c.EnvVars {
		if err := os.Setenv(k, v); err != nil {
			return err
		}

		func (c *ProvisionConfig) ApplyDefaults() {
			if c.Mode == "" {
				c.Mode = "off"
			}
			if c.DefaultGroup == "" {
				c.DefaultGroup = "bastion-users"
			}
			if c.AdminGroup == "" {
				c.AdminGroup = "sudo"
			}
			if c.UsernamePrefix == "" {
				c.UsernamePrefix = "opk_"
			}
			if c.HashLen == 0 {
				c.HashLen = 12
			}
			if c.AuditMapPath == "" {
				c.AuditMapPath = "/var/lib/opkssh/user-map.csv"
			}
			if c.Shell == "" {
				c.Shell = "/bin/bash"
			}
			if c.CreateHome == nil {
				createHome := true
				c.CreateHome = &createHome
			}
		}
	}
	return nil
}

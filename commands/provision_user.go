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
	"fmt"
	"os"
	"runtime"

	"github.com/openpubkey/opkssh/commands/config"
	"github.com/spf13/afero"
)

type ProvisionUserCmd struct {
	Fs            afero.Fs
	ConfigPathArg string
	Issuer        string
	Subject       string
	Email         string
	PreferredUser string
	RolesCSV      string
	Principal     string
	Provisioner   Provisioner
}

func NewProvisionUserCmd(configPath string) *ProvisionUserCmd {
	fs := afero.NewOsFs()
	return &ProvisionUserCmd{
		Fs:            fs,
		ConfigPathArg: configPath,
		Provisioner:   NewLinuxProvisioner(fs),
	}
}

func (c *ProvisionUserCmd) Run(ctx context.Context) (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("opkssh provision-user is currently supported on linux only")
	}
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("opkssh provision-user must be run as root")
	}
	if c.ConfigPathArg == "" {
		return "", fmt.Errorf("config path is required")
	}

	cfgBytes, err := afero.ReadFile(c.Fs, c.ConfigPathArg)
	if err != nil {
		return "", fmt.Errorf("failed to read config file: %w", err)
	}
	serverCfg, err := config.NewServerConfig(cfgBytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse config file: %w", err)
	}

	claims := ProvisionClaims{
		Issuer:             c.Issuer,
		Subject:            c.Subject,
		Email:              c.Email,
		PreferredUsername:  c.PreferredUser,
		Roles:              ParseRolesCSV(c.RolesCSV),
		RequestedPrincipal: c.Principal,
	}

	username, err := c.Provisioner.Provision(ctx, serverCfg.Provision, claims)
	if err != nil {
		return "", err
	}
	return username, nil
}

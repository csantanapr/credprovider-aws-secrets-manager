// Copyright 2026 The Agent Substrate Authors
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

package provider

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSecretAuthorizer(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "secret-policy.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("loads grants", func(t *testing.T) {
		authz, err := LoadSecretAuthorizer(write(t, `
policies:
- atespace: team-a
  allowedSecrets:
  - account: "111122223333"
    region: us-west-2
    namePrefix: ate/team-a/
  - account: "111122223333"
    region: us-west-2
    name: shared/token
`))
		if err != nil {
			t.Fatal(err)
		}
		ref := func(name string) secretRef {
			return secretRef{Account: "111122223333", Region: "us-west-2", Name: name}
		}
		for name, want := range map[string]bool{
			"ate/team-a/github": true,
			"ate/team-a/a/b":    true,
			"shared/token":      true,
			"ate/team-a":        false,
			"ate/team-ab/x":     false,
			"shared/token2":     false,
		} {
			if got := authz.Allowed("team-a", ref(name)); got != want {
				t.Errorf("Allowed(team-a, %q) = %v, want %v", name, got, want)
			}
		}
		if authz.Allowed("team-b", ref("shared/token")) {
			t.Error("another atespace was granted team-a's secret")
		}
		otherAccount := ref("shared/token")
		otherAccount.Account = "444455556666"
		if authz.Allowed("team-a", otherAccount) {
			t.Error("a grant for one account admitted another")
		}
	})

	t.Run("a nil authorizer denies", func(t *testing.T) {
		var authz *SecretAuthorizer
		if authz.Allowed("team-a", secretRef{}) {
			t.Error("nil authorizer allowed a secret")
		}
	})

	grant := func(fields string) string {
		return "policies:\n- atespace: a\n  allowedSecrets:\n  - {" + fields + "}\n"
	}
	const acct = `account: "111122223333", region: us-west-2`
	bad := map[string]string{
		"unknown field":        "policies:\n- atespace: team-a\n  allowedSecret: []\n",
		"bad atespace":         "policies:\n- atespace: Team_A\n",
		"bad region":           grant(`account: "111122223333", region: nowhere, name: x`),
		"name and prefix":      grant(acct + `, name: x, namePrefix: y/`),
		"neither name":         grant(acct),
		"prefix without slash": grant(acct + `, namePrefix: ate/team-a`),
		"bare slash prefix":    grant(acct + `, namePrefix: /`),
		"name with a space":    grant(acct + `, name: "a b"`),
		"name with dot dot":    grant(acct + `, name: a/../b`),
		"prefix with a typo":   grant(acct + `, namePrefix: "ate/team a/"`),
	}
	for name, body := range bad {
		t.Run("rejects "+name, func(t *testing.T) {
			if _, err := LoadSecretAuthorizer(write(t, body)); err == nil {
				t.Fatal("LoadSecretAuthorizer() succeeded, want an error")
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		if _, err := LoadSecretAuthorizer(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
			t.Fatal("LoadSecretAuthorizer() succeeded, want an error")
		}
	})
}

func TestActorAtespace(t *testing.T) {
	good := map[string]string{
		"spiffe://substrate-actor.local/actor/team-a/agent": "team-a",
		"spiffe://substrate-actor.local/actor/a/b":          "a",
	}
	for id, want := range good {
		if got, err := actorAtespace(id); err != nil || got != want {
			t.Errorf("actorAtespace(%q) = %q, %v; want %q", id, got, err, want)
		}
	}
	for _, id := range []string{
		"",
		"spiffe://other.local/actor/team-a/agent",
		"spiffe://substrate-actor.local/actor/team-a",
		"spiffe://substrate-actor.local/actor/team-a/agent/extra",
		"spiffe://substrate-actor.local/actor/Team_A/agent",
		"spiffe://substrate-actor.local/actor/team-a/agent?x=1",
		"https://substrate-actor.local/actor/team-a/agent",
	} {
		if got, err := actorAtespace(id); err == nil {
			t.Errorf("actorAtespace(%q) = %q, want an error", id, got)
		}
	}
}

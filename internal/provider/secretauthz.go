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
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

// secretPolicyFile is the policy YAML: grants mapping an atespace to the
// secrets it may resolve.
type secretPolicyFile struct {
	Policies []atespaceSecretPolicy `json:"policies"`
}

type atespaceSecretPolicy struct {
	Atespace       string        `json:"atespace"`
	AllowedSecrets []secretGrant `json:"allowedSecrets"`
}

// secretGrant admits one secret by name, or every secret under a prefix.
// Exactly one of Name and NamePrefix is set.
type secretGrant struct {
	Account string `json:"account"`
	Region  string `json:"region"`
	Name    string `json:"name,omitempty"`
	// NamePrefix must end in "/", so ate/team-a/ never admits ate/team-ab.
	NamePrefix string `json:"namePrefix,omitempty"`
}

func (g secretGrant) admits(ref secretRef) bool {
	if g.Account != ref.Account || g.Region != ref.Region {
		return false
	}
	if g.Name != "" {
		return g.Name == ref.Name
	}
	return strings.HasPrefix(ref.Name, g.NamePrefix)
}

// SecretAuthorizer decides which secrets an atespace may resolve. It is
// default-deny; a nil authorizer refuses everything. Accounts match as written.
type SecretAuthorizer struct {
	// grants maps atespace -> the grants it holds.
	grants map[string][]secretGrant
}

// LoadSecretAuthorizer loads the YAML policy at path. Unknown fields are
// errors, so a misspelled grant fails loudly rather than granting nothing.
func LoadSecretAuthorizer(path string) (*SecretAuthorizer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading secret policy file %q: %w", path, err)
	}
	var file secretPolicyFile
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parsing secret policy file %q: %w", path, err)
	}
	return newSecretAuthorizer(file)
}

// newSecretAuthorizer validates file and builds an authorizer from it.
func newSecretAuthorizer(file secretPolicyFile) (*SecretAuthorizer, error) {
	grants := make(map[string][]secretGrant)
	for i, p := range file.Policies {
		if !dns1123Label.MatchString(p.Atespace) {
			return nil, fmt.Errorf("secret policy %d: atespace %q is not a valid atespace name", i, p.Atespace)
		}
		for j, g := range p.AllowedSecrets {
			switch {
			case !accountID.MatchString(g.Account):
				return nil, fmt.Errorf("secret policy %d grant %d: account %q must be a 12-digit account ID", i, j, g.Account)
			case !region.MatchString(g.Region):
				return nil, fmt.Errorf("secret policy %d grant %d: region %q is not a region", i, j, g.Region)
			case (g.Name == "") == (g.NamePrefix == ""):
				return nil, fmt.Errorf("secret policy %d grant %d: set exactly one of name and namePrefix", i, j)
			case g.Name != "" && !validName(g.Name):
				return nil, fmt.Errorf("secret policy %d grant %d: name %q is not a valid secret name", i, j, g.Name)
			case g.NamePrefix != "" && !validName(strings.TrimSuffix(g.NamePrefix, "/")):
				return nil, fmt.Errorf("secret policy %d grant %d: namePrefix %q is not a valid secret name", i, j, g.NamePrefix)
			case g.NamePrefix != "" && !strings.HasSuffix(g.NamePrefix, "/"):
				return nil, fmt.Errorf("secret policy %d grant %d: namePrefix %q must end in /", i, j, g.NamePrefix)
			}
			grants[p.Atespace] = append(grants[p.Atespace], g)
		}
	}
	return &SecretAuthorizer{grants: grants}, nil
}

// Allowed reports whether atespace may resolve ref.
func (a *SecretAuthorizer) Allowed(atespace string, ref secretRef) bool {
	if a == nil {
		return false
	}
	for _, g := range a.grants[atespace] {
		if g.admits(ref) {
			return true
		}
	}
	return false
}

// actorTrustDomain is the trust domain of the actor SPIFFE IDs substrate mints.
const actorTrustDomain = "substrate-actor.local"

// dns1123Label matches a substrate resource name, atespaces included.
var dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// actorAtespace returns the atespace of an actor SPIFFE ID,
// spiffe://substrate-actor.local/actor/<atespace>/<name>. It follows substrate's
// internal/resources.ActorRefFromActorSPIFFEID, which this module cannot import.
func actorAtespace(id string) (string, error) {
	const format = "spiffe://" + actorTrustDomain + "/actor/<atespace>/<name>"
	u, err := url.Parse(id)
	if err != nil {
		return "", fmt.Errorf("invalid actor SPIFFE ID %q: %w", id, err)
	}
	if u.Scheme != "spiffe" || u.Host != actorTrustDomain || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q does not have format %s", id, format)
	}
	segments := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(segments) != 3 || segments[0] != "actor" {
		return "", fmt.Errorf("%q does not have format %s", id, format)
	}
	atespace, name := segments[1], segments[2]
	if !dns1123Label.MatchString(atespace) {
		return "", fmt.Errorf("%q is not a valid atespace", atespace)
	}
	if !dns1123Label.MatchString(name) {
		return "", fmt.Errorf("%q is not a valid actor name", name)
	}
	return atespace, nil
}

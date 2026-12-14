package provider

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

// actorTrustDomain is the trust domain of the actor SPIFFE IDs substrate mints.
const actorTrustDomain = "substrate-actor.local"

var dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

type vaultPolicyFile struct {
	Policies []atespaceVaultPolicy `json:"policies"`
}

type atespaceVaultPolicy struct {
	Atespace      string   `json:"atespace"`
	AllowedVaults []string `json:"allowedVaults"`
}

// VaultAuthorizer says which vaults an atespace may resolve secrets from.
// An atespace that no policy names may resolve nothing.
type VaultAuthorizer struct {
	allowed map[string]map[string]struct{}
}

// LoadVaultAuthorizer reads the atespace -> vaults policy file.
func LoadVaultAuthorizer(path string) (*VaultAuthorizer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading vault policy file %q: %w", path, err)
	}
	var file vaultPolicyFile
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parsing vault policy file %q: %w", path, err)
	}
	return newVaultAuthorizer(file)
}

func newVaultAuthorizer(file vaultPolicyFile) (*VaultAuthorizer, error) {
	allowed := make(map[string]map[string]struct{})
	for i, p := range file.Policies {
		if !dns1123Label.MatchString(p.Atespace) {
			return nil, fmt.Errorf("vault policy %d: atespace %q is not a valid atespace name", i, p.Atespace)
		}
		set := allowed[p.Atespace]
		if set == nil {
			set = make(map[string]struct{})
			allowed[p.Atespace] = set
		}
		for _, v := range p.AllowedVaults {
			if !opID.MatchString(v) {
				return nil, fmt.Errorf("vault policy %d: allowed vault %q must be a 1Password vault ID", i, v)
			}
			set[v] = struct{}{}
		}
	}
	return &VaultAuthorizer{allowed: allowed}, nil
}

// Allowed reports whether atespace may resolve secrets from vault.
func (a *VaultAuthorizer) Allowed(atespace, vault string) bool {
	_, ok := a.allowed[atespace][vault]
	return ok
}

// actorAtespace extracts the atespace from an actor SPIFFE ID of the form
// spiffe://substrate-actor.local/actor/<atespace>/<name>.
func actorAtespace(id string) (string, error) {
	const format = "spiffe://" + actorTrustDomain + "/actor/<atespace>/<name>"
	u, err := url.Parse(id)
	if err != nil {
		return "", fmt.Errorf("invalid actor SPIFFE ID %q: %w", id, err)
	}
	if u.Scheme != "spiffe" || u.Host != actorTrustDomain || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q does not have format %s", id, format)
	}
	seg := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(seg) != 3 || seg[0] != "actor" || !dns1123Label.MatchString(seg[1]) || !dns1123Label.MatchString(seg[2]) {
		return "", fmt.Errorf("%q does not have format %s", id, format)
	}
	return seg[1], nil
}

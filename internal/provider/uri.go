// Package provider implements substrate's CredentialProvider for secrets kept
// in 1Password.
package provider

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ProviderName is the host part of the credential URIs this provider serves.
const ProviderName = "1password.com"

const uriScheme = "ate-secret"

// uriFormat is the only accepted path. IDs only, never titles: a title can be
// renamed or duplicated, and resolving one costs more 1Password requests.
const uriFormat = "ate-secret://" + ProviderName + "/vaults/<vault-id>/items/<item-id>/fields/<field-id>"

var (
	opID    = regexp.MustCompile(`^[a-z0-9]{26}$`)
	fieldID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// SecretRef names one field of one item.
type SecretRef struct {
	Vault string
	Item  string
	Field string
}

// OpReference is the 1Password secret reference of r.
func (r SecretRef) OpReference() string {
	return "op://" + r.Vault + "/" + r.Item + "/" + r.Field
}

// ParseURI parses a credential URI of the form uriFormat.
func ParseURI(raw string) (SecretRef, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return SecretRef{}, fmt.Errorf("parsing credential URI: %w", err)
	}
	switch {
	case u.Scheme != uriScheme:
		return SecretRef{}, fmt.Errorf("credential URI %q: scheme is %q, want %q", raw, u.Scheme, uriScheme)
	case u.Host != ProviderName:
		return SecretRef{}, fmt.Errorf("credential URI %q: provider is %q, this provider serves %q", raw, u.Host, ProviderName)
	case u.User != nil:
		return SecretRef{}, fmt.Errorf("credential URI %q: user information is not allowed", raw)
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return SecretRef{}, fmt.Errorf("credential URI %q: query and fragment are not allowed", raw)
	case u.EscapedPath() != u.Path:
		return SecretRef{}, fmt.Errorf("credential URI %q: percent-encoding is not allowed", raw)
	}
	seg := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(seg) != 6 || seg[0] != "vaults" || seg[2] != "items" || seg[4] != "fields" {
		return SecretRef{}, fmt.Errorf("credential URI %q: want %s", raw, uriFormat)
	}
	if !opID.MatchString(seg[1]) {
		return SecretRef{}, fmt.Errorf("credential URI %q: vault %q is not a 1Password ID", raw, seg[1])
	}
	if !opID.MatchString(seg[3]) {
		return SecretRef{}, fmt.Errorf("credential URI %q: item %q is not a 1Password ID", raw, seg[3])
	}
	if !fieldID.MatchString(seg[5]) {
		return SecretRef{}, fmt.Errorf("credential URI %q: field %q is not a field ID", raw, seg[5])
	}
	return SecretRef{Vault: seg[1], Item: seg[3], Field: seg[5]}, nil
}

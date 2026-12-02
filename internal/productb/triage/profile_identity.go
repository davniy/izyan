package triage

import (
	"fmt"
	"strings"
)

// TriageProfileKind names the deployment/configuration boundary a profile
// describes. A source profile is not a deployed instance, and a release
// profile is not a runtime configuration.
type TriageProfileKind string

const (
	TriageProfileSource     TriageProfileKind = "SOURCE_PROFILE"
	TriageProfileRelease    TriageProfileKind = "RELEASE_PROFILE"
	TriageProfileDeployment TriageProfileKind = "DEPLOYMENT_PROFILE"
)

func (k TriageProfileKind) Valid() bool {
	switch k {
	case TriageProfileSource, TriageProfileRelease, TriageProfileDeployment:
		return true
	}
	return false
}

// TriageProfile is the explicit identity of the selected target profile.
// SHA256 is the digest of this identity plus the pinned configuration and
// material digests; it is recomputed, never supplied by a model.
type TriageProfile struct {
	ID                  string            `json:"id"`
	Kind                TriageProfileKind `json:"kind"`
	Source              string            `json:"source,omitempty"`
	ConfigurationDigest string            `json:"configuration_digest,omitempty"`
	MaterialDigest      string            `json:"material_digest,omitempty"`
	// Verified records that the profile was actually observed (a deployment
	// instance) rather than selected as an opt-in source/release assumption.
	Verified bool   `json:"verified,omitempty"`
	SHA256   string `json:"sha256"`
}

type triageProfileIdentity struct {
	ID                  string            `json:"id"`
	Kind                TriageProfileKind `json:"kind"`
	Source              string            `json:"source,omitempty"`
	ConfigurationDigest string            `json:"configuration_digest,omitempty"`
	MaterialDigest      string            `json:"material_digest,omitempty"`
	Verified            bool              `json:"verified,omitempty"`
}

// CanonicalTriageProfileDigest is the stable digest of a profile identity
// and its pinned configuration/material. It excludes SHA256 itself.
func CanonicalTriageProfileDigest(profile TriageProfile) string {
	return hashCanonical(triageProfileIdentity{
		ID:                  strings.TrimSpace(profile.ID),
		Kind:                profile.Kind,
		Source:              strings.TrimSpace(profile.Source),
		ConfigurationDigest: strings.TrimSpace(profile.ConfigurationDigest),
		MaterialDigest:      strings.TrimSpace(profile.MaterialDigest),
		Verified:            profile.Verified,
	})
}

// NewTriageProfile seals a profile and returns it with its canonical digest.
func NewTriageProfile(profile TriageProfile) TriageProfile {
	profile.ID = strings.TrimSpace(profile.ID)
	profile.Source = strings.TrimSpace(profile.Source)
	profile.ConfigurationDigest = strings.TrimSpace(profile.ConfigurationDigest)
	profile.MaterialDigest = strings.TrimSpace(profile.MaterialDigest)
	profile.SHA256 = CanonicalTriageProfileDigest(profile)
	return profile
}

// Validate checks that a present profile carries a complete, matching
// identity. It does not infer a default profile when one is absent.
func (p TriageProfile) Validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("profile id is required")
	}
	if !p.Kind.Valid() {
		return fmt.Errorf("invalid profile kind %q", p.Kind)
	}
	if strings.TrimSpace(p.SHA256) == "" {
		return fmt.Errorf("profile %q is missing its digest", p.ID)
	}
	if got := CanonicalTriageProfileDigest(p); got != p.SHA256 {
		return fmt.Errorf("profile %q digest does not match its identity and pinned material", p.ID)
	}
	return nil
}

// profileDigestOf is the key fragment used by prerequisite scope. An absent
// profile is represented by the empty string, never by a fabricated one.
func profileDigestOf(profile *TriageProfile) string {
	if profile == nil {
		return ""
	}
	if strings.TrimSpace(profile.SHA256) != "" {
		return profile.SHA256
	}
	return CanonicalTriageProfileDigest(*profile)
}

func cloneTriageProfile(profile *TriageProfile) *TriageProfile {
	if profile == nil {
		return nil
	}
	cloned := *profile
	return &cloned
}

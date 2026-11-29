package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const defaultImage = "ghcr.io/holos-run/holos-authenticator"

var (
	// reVersion is a release version: v and three numbers without leading
	// zeros. No pre-release or build suffix; a release is a release.
	reVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	reSHA     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// reImage is a repository without a tag or digest: a registry host, then
	// lowercase path components.
	reImage = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)+$`)
)

func checkVersion(v string) error {
	if v == "" {
		return fmt.Errorf("-version is required, as vX.Y.Z")
	}
	if !reVersion.MatchString(v) {
		return fmt.Errorf("version %q is not vX.Y.Z", v)
	}
	return nil
}

func checkImage(image string) error {
	if !reImage.MatchString(image) {
		return fmt.Errorf("image %q is not a repository without a tag, such as %s", image, defaultImage)
	}
	return nil
}

// isNotFound reports whether docker buildx imagetools inspect failed because
// the registry has no such tag, which it reports as "ERROR: <ref>: not found".
// The workflow pins buildx, so that wording does not change underneath it;
// anything else is a failed lookup, and the release stops.
func isNotFound(stderr []byte, ref string) bool {
	for _, line := range strings.Split(string(stderr), "\n") {
		if strings.TrimSpace(line) == "ERROR: "+ref+": not found" {
			return true
		}
	}
	return false
}

// metadataDigest reads the digest buildx reports for a pushed image from the
// file --metadata-file writes, and checks the image name it reports.
func metadataDigest(metadata []byte, want string) (string, error) {
	var m struct {
		Digest string `json:"containerimage.digest"`
		Name   string `json:"image.name"`
	}
	if err := json.Unmarshal(metadata, &m); err != nil {
		return "", fmt.Errorf("decoding the buildx metadata: %w", err)
	}
	if m.Name != want {
		return "", fmt.Errorf("buildx reported pushing %q, want %q", m.Name, want)
	}
	if !reDigest.MatchString(m.Digest) {
		return "", fmt.Errorf("buildx reported no sha256 digest for %s (got %q)", want, m.Digest)
	}
	return m.Digest, nil
}

// manifest is the part of `docker buildx imagetools inspect --format
// '{{json .Manifest}}'` the release checks.
type manifest struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Manifests []struct {
		Platform *struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Variant      string `json:"variant"`
		} `json:"platform"`
	} `json:"manifests"`
}

func parseManifest(b []byte) (*manifest, error) {
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("decoding imagetools output: %w", err)
	}
	if !reDigest.MatchString(m.Digest) {
		return nil, fmt.Errorf("imagetools reported no sha256 digest (got %q)", m.Digest)
	}
	return &m, nil
}

func (m *manifest) isIndex() bool {
	return m.MediaType == "application/vnd.oci.image.index.v1+json" ||
		m.MediaType == "application/vnd.docker.distribution.manifest.list.v2+json"
}

// missingPlatforms returns the wanted platforms, such as linux/arm64, that an
// index holds no image for. A wanted platform without a variant accepts any
// variant. buildx's attestation manifests, unknown/unknown, match nothing.
func (m *manifest) missingPlatforms(want []string) []string {
	var missing []string
	for _, w := range want {
		parts := strings.Split(w, "/")
		found := false
		for _, d := range m.Manifests {
			p := d.Platform
			if p == nil || len(parts) < 2 || p.OS != parts[0] || p.Architecture != parts[1] {
				continue
			}
			if len(parts) > 2 && p.Variant != parts[2] {
				continue
			}
			found = true
			break
		}
		if !found {
			missing = append(missing, w)
		}
	}
	return missing
}

// checkPushed checks what the registry resolves the pushed tag to: an index
// holding every platform, at the digest buildx reported pushing, so what is
// attested is what this run built.
func checkPushed(m *manifest, reported string, platforms []string) error {
	if !m.isIndex() {
		return fmt.Errorf("the pushed tag names a single %s, not an index of %s", m.MediaType, strings.Join(platforms, ", "))
	}
	if missing := m.missingPlatforms(platforms); len(missing) > 0 {
		return fmt.Errorf("the pushed index %s has no image for %s", m.Digest, strings.Join(missing, ", "))
	}
	if m.Digest != reported {
		return fmt.Errorf("the pushed tag names %s, not the %s buildx reported pushing", m.Digest, reported)
	}
	return nil
}

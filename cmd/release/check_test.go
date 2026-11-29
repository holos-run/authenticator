package main

import (
	"io"
	"strings"
	"testing"
)

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestCheckVersion(t *testing.T) {
	for _, v := range []string{"v0.22.0", "v1.0.0", "v10.20.30", "v0.0.0"} {
		if err := checkVersion(v); err != nil {
			t.Errorf("checkVersion(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range []string{
		"", "0.23.0", "v0.23", "v0.22.0.1", "v01.2.3", "v1.02.3", "v1.2.03",
		"v1.2.3-rc.1", "v1.2.3+build", "holos-authenticator-v0.22.0", "V1.2.3",
		" v1.2.3", "v1.2.3\n", "v1.2.3;rm", "vX.Y.Z",
	} {
		if err := checkVersion(v); err == nil {
			t.Errorf("checkVersion(%q) = nil, want an error", v)
		}
	}
}

func TestCheckImage(t *testing.T) {
	for _, s := range []string{defaultImage, "localhost:5000/holos-authenticator", "ghcr.io/a/b/c"} {
		if err := checkImage(s); err != nil {
			t.Errorf("checkImage(%q) = %v, want nil", s, err)
		}
	}
	for _, s := range []string{"", "holos-authenticator", defaultImage + ":v1.0.0", defaultImage + "@" + digestA, "GHCR.io/x/y", "ghcr.io/x/y/"} {
		if err := checkImage(s); err == nil {
			t.Errorf("checkImage(%q) = nil, want an error", s)
		}
	}
}

func TestParseFlags(t *testing.T) {
	sha := strings.Repeat("a", 40)
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "minimal", args: []string{"-version", "v0.22.0"}},
		{name: "from main", args: []string{"-version", "v0.22.0", "-ref", "refs/heads/main", "-commit", sha}},
		{name: "no version", args: nil, wantErr: "-version is required"},
		{name: "bad version", args: []string{"-version", "0.23.0"}, wantErr: "is not vX.Y.Z"},
		{name: "old tag scheme", args: []string{"-version", "holos-authenticator-v0.22.0"}, wantErr: "is not vX.Y.Z"},
		{name: "from a branch", args: []string{"-version", "v0.22.0", "-ref", "refs/heads/feature"}, wantErr: "only from refs/heads/main"},
		{name: "from a tag", args: []string{"-version", "v0.22.0", "-ref", "refs/tags/v0.22.0"}, wantErr: "only from refs/heads/main"},
		{name: "short commit", args: []string{"-version", "v0.22.0", "-commit", "abc1234"}, wantErr: "full 40-character"},
		{name: "tagged image", args: []string{"-version", "v0.22.0", "-image", defaultImage + ":latest"}, wantErr: "without a tag"},
		{name: "no platforms", args: []string{"-version", "v0.22.0", "-platforms", " , "}, wantErr: "-platforms is empty"},
		{name: "skip tag in a workflow", args: []string{"-version", "v0.22.0", "-ref", "refs/heads/main", "-skip-tag"}, wantErr: "cannot be combined with -ref"},
		{name: "extra argument", args: []string{"-version", "v0.22.0", "now"}, wantErr: "unexpected argument"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, err := parseFlags(tt.args, io.Discard)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("parseFlags = %v, want nil", err)
				}
				if got := strings.Join(o.platforms, ","); got != "linux/amd64,linux/arm64" {
					t.Errorf("platforms = %s, want linux/amd64,linux/arm64", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("parseFlags = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestCheckRemoteTag(t *testing.T) {
	const remote = "https://example.test/holos-run/authenticator.git"
	object, commit, other := strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("3", 40)
	annotated := object + "\trefs/tags/v0.22.0\n" + commit + "\trefs/tags/v0.22.0^{}\n"
	tests := []struct {
		name, ls, wantErr string
	}{
		{name: "annotated on the commit", ls: annotated},
		{name: "missing", ls: "", wantErr: "does not exist"},
		{name: "only similar names", ls: object + "\trefs/tags/v0.22.0-rc\n" + object + "\trefs/tags/xv0.22.0\n", wantErr: "does not exist"},
		{name: "lightweight", ls: commit + "\trefs/tags/v0.22.0\n", wantErr: "lightweight"},
		{name: "another commit", ls: object + "\trefs/tags/v0.22.0\n" + other + "\trefs/tags/v0.22.0^{}\n", wantErr: "not the dispatched commit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkRemoteTag([]byte(tt.ls), remote, "v0.22.0", commit)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkRemoteTag = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkRemoteTag = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestIsNotFound(t *testing.T) {
	ref := defaultImage + ":v0.22.0"
	if !isNotFound([]byte("ERROR: "+ref+": not found\n"), ref) {
		t.Error("the registry's not-found was not recognized")
	}
	for _, stderr := range []string{
		"",
		"ERROR: failed to authorize: 403 Forbidden\n",
		"ERROR: " + defaultImage + ":v0.23.1: not found\n",
	} {
		if isNotFound([]byte(stderr), ref) {
			t.Errorf("isNotFound(%q) = true, want false", stderr)
		}
	}
}

func TestMetadataDigest(t *testing.T) {
	ref := defaultImage + ":v0.22.0"
	got, err := metadataDigest([]byte(`{"containerimage.digest":"`+digestA+`","image.name":"`+ref+`"}`), ref)
	if err != nil || got != digestA {
		t.Fatalf("metadataDigest = %q, %v; want %q", got, err, digestA)
	}
	for name, raw := range map[string]string{
		"other image": `{"containerimage.digest":"` + digestA + `","image.name":"ghcr.io/x/y:v0.22.0"}`,
		"no digest":   `{"image.name":"` + ref + `"}`,
		"bad digest":  `{"containerimage.digest":"sha256:abc","image.name":"` + ref + `"}`,
		"not json":    `nope`,
	} {
		if _, err := metadataDigest([]byte(raw), ref); err == nil {
			t.Errorf("%s: metadataDigest = nil error, want one", name)
		}
	}
}

func TestCheckPushed(t *testing.T) {
	index := `{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"` + digestA + `","manifests":[
		{"platform":{"os":"linux","architecture":"amd64"}},
		{"platform":{"os":"linux","architecture":"arm64","variant":"v8"}},
		{"platform":{"os":"unknown","architecture":"unknown"}}]}`
	platforms := []string{"linux/amd64", "linux/arm64"}
	m, err := parseManifest([]byte(index))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPushed(m, digestA, platforms); err != nil {
		t.Errorf("checkPushed = %v, want nil", err)
	}
	if err := checkPushed(m, digestB, platforms); err == nil || !strings.Contains(err.Error(), "buildx reported") {
		t.Errorf("checkPushed with another digest = %v, want a mismatch", err)
	}
	if err := checkPushed(m, digestA, []string{"linux/amd64", "linux/s390x"}); err == nil || !strings.Contains(err.Error(), "linux/s390x") {
		t.Errorf("checkPushed with a missing platform = %v, want it named", err)
	}
	if err := checkPushed(m, digestA, []string{"linux/arm64/v7"}); err == nil {
		t.Error("checkPushed accepted the wrong variant")
	}

	single, err := parseManifest([]byte(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + digestA + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPushed(single, digestA, platforms); err == nil || !strings.Contains(err.Error(), "not an index") {
		t.Errorf("checkPushed with a single image = %v, want a refusal", err)
	}
	if _, err := parseManifest([]byte(`{"digest":"latest"}`)); err == nil {
		t.Error("parseManifest accepted a manifest without a digest")
	}
}

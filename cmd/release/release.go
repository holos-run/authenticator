package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The OCI metadata on every image and on the index, as the Makefile sets it.
var imageMetadata = []struct{ key, value string }{
	{"title", "holos-authenticator"},
	{"description", "An Istio gRPC ext_authz authorizer that turns OIDC identities into Kubernetes impersonation."},
	{"source", "https://github.com/holos-run/authenticator"},
	{"url", "https://github.com/holos-run/authenticator"},
	{"documentation", "https://github.com/holos-run/authenticator#readme"},
	{"licenses", "Apache-2.0"},
	{"vendor", "Open Infrastructure Operations LLC"},
}

// subject is the pushed image: what the attestation names.
type subject struct {
	// Name is the repository without a tag, the attestation's subject-name.
	Name string `json:"name"`
	// Digest is the index digest the tag named after the push.
	Digest string `json:"digest"`
	// Ref is Name:version@Digest.
	Ref string `json:"ref"`
}

type result struct {
	Version   string    `json:"version"`
	Commit    string    `json:"commit"`
	Tag       string    `json:"tag,omitempty"`
	Platforms []string  `json:"platforms"`
	Subjects  []subject `json:"subjects"`
}

// executor runs git and docker with their output on stderr, so stdout carries
// only the result.
type executor struct {
	stderr io.Writer
}

func (x *executor) command(ctx context.Context, env []string, stdout io.Writer, name string, args ...string) *exec.Cmd {
	logf(x.stderr, "+ %s %s", name, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, name, args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.Stdout, cmd.Stderr = stdout, x.stderr
	return cmd
}

func (x *executor) run(ctx context.Context, env []string, name string, args ...string) error {
	if err := x.command(ctx, env, x.stderr, name, args...).Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func (x *executor) output(ctx context.Context, name string, args ...string) ([]byte, error) {
	var out bytes.Buffer
	if err := x.command(ctx, nil, &out, name, args...).Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return out.Bytes(), nil
}

func release(ctx context.Context, x *executor, o *options, token string) (*result, error) {
	for _, tool := range []string{"git", "docker"} {
		if _, err := exec.LookPath(tool); err != nil {
			return nil, fmt.Errorf("%s is not installed: %w", tool, err)
		}
	}
	if _, err := os.Stat(o.dockerfile); err != nil {
		return nil, err
	}

	head, err := x.output(ctx, "git", "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return nil, err
	}
	commit := strings.TrimSpace(string(head))
	if o.commit != "" && commit != o.commit {
		return nil, fmt.Errorf("the working tree is at %s, not the dispatched %s", commit, o.commit)
	}
	if status, err := x.output(ctx, "git", "status", "--porcelain", "--untracked-files=no"); err != nil {
		return nil, err
	} else if len(bytes.TrimSpace(status)) > 0 {
		return nil, fmt.Errorf("the working tree has uncommitted changes:\n%s", status)
	}

	if !o.skipTag {
		ls, err := x.output(ctx, "git", "ls-remote", "--tags", o.remote, "refs/tags/"+o.version)
		if err != nil {
			return nil, err
		}
		if remoteHasTag(ls, o.version) {
			return nil, fmt.Errorf("tag %s already exists on %s; a version is released once", o.version, o.remote)
		}
	}

	logf(x.stderr, "releasing %s at %s", o.version, commit)
	digest, err := build(ctx, x, o, commit)
	if err != nil {
		return nil, err
	}
	ref := o.image + ":" + o.version
	inspect, err := x.output(ctx, "docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}")
	if err != nil {
		return nil, err
	}
	m, err := parseManifest(inspect)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ref, err)
	}
	if err := checkPushed(m, digest, o.platforms); err != nil {
		return nil, fmt.Errorf("%s: %w", ref, err)
	}

	res := &result{
		Version:   o.version,
		Commit:    commit,
		Platforms: o.platforms,
		Subjects:  []subject{{Name: o.image, Digest: digest, Ref: ref + "@" + digest}},
	}
	if o.skipTag {
		return res, nil
	}
	if err := pushTag(ctx, x, o.remote, commit, o.version, token); err != nil {
		return nil, fmt.Errorf("the image %s@%s is pushed, but the tag is not: %w", ref, digest, err)
	}
	res.Tag = o.version
	return res, nil
}

// build pushes the image index and returns the digest buildx reports.
func build(ctx context.Context, x *executor, o *options, commit string) (string, error) {
	dir, err := os.MkdirTemp("", "release-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	metadata := filepath.Join(dir, "metadata.json")

	ref := o.image + ":" + o.version
	args := []string{
		"buildx", "build",
		"--platform", strings.Join(o.platforms, ","),
		"--file", o.dockerfile,
		"--tag", ref,
		"--metadata-file", metadata,
		"--provenance=false",
		"--build-arg", "VERSION=" + o.version,
	}
	for _, md := range imageMetadata {
		// The Dockerfile writes the source label itself, so it takes no
		// build argument for it.
		if md.key != "source" {
			args = append(args, "--build-arg", "IMAGE_"+strings.ToUpper(md.key)+"="+md.value)
		}
		args = append(args, "--annotation", "index:org.opencontainers.image."+md.key+"="+md.value)
	}
	args = append(args,
		"--annotation", "index:org.opencontainers.image.version="+o.version,
		"--annotation", "index:org.opencontainers.image.revision="+commit,
		"--push", ".")
	if err := x.run(ctx, nil, "docker", args...); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(metadata)
	if err != nil {
		return "", fmt.Errorf("buildx wrote no metadata for %s: %w", ref, err)
	}
	return metadataDigest(raw, ref)
}

// pushTag pushes a lightweight tag on commit. The token, when given, reaches
// git through GIT_CONFIG_* as an extra header for that one command, so it is
// never on a command line, in the log or in the checkout's config.
func pushTag(ctx context.Context, x *executor, remote, commit, tag, token string) error {
	var env []string
	if token != "" {
		if !strings.HasPrefix(remote, "https://github.com/") {
			return fmt.Errorf("refusing to send the token to %s", remote)
		}
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		env = []string{
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.https://github.com/.extraheader",
			"GIT_CONFIG_VALUE_0=AUTHORIZATION: basic " + basic,
		}
	}
	return x.run(ctx, env, "git", "push", remote, commit+":refs/tags/"+tag)
}

func report(res *result, out string, stdout io.Writer) error {
	if len(res.Subjects) == 0 {
		return errors.New("nothing was published")
	}
	_, _ = fmt.Fprintf(stdout, "holos-authenticator %s at %s\n", res.Version, res.Commit)
	for _, s := range res.Subjects {
		_, _ = fmt.Fprintf(stdout, "  %s\n", s.Ref)
	}
	if res.Tag != "" {
		_, _ = fmt.Fprintf(stdout, "  tag %s\n", res.Tag)
	}
	if out == "" {
		return nil
	}
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(data, '\n'), 0o644)
}

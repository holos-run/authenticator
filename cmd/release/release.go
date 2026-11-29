package main

import (
	"bytes"
	"context"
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
	TagObject string    `json:"tagObject,omitempty"`
	Signer    string    `json:"signer,omitempty"`
	Platforms []string  `json:"platforms"`
	Subjects  []subject `json:"subjects"`
}

// executor runs git, gpg and docker with their output on stderr, so stdout
// carries only the result.
type executor struct {
	stderr io.Writer
	// dir is the directory commands run in; empty is the working directory.
	dir string
}

func (x *executor) command(ctx context.Context, env []string, stdout io.Writer, name string, args ...string) *exec.Cmd {
	logf(x.stderr, "+ %s %s", name, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = x.dir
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

// capture runs a command and returns its stdout and stderr, copying stderr to
// the log as well.
func (x *executor) capture(ctx context.Context, env []string, name string, args ...string) (stdout, stderr []byte, err error) {
	var out, errOut bytes.Buffer
	cmd := x.command(ctx, env, &out, name, args...)
	cmd.Stderr = io.MultiWriter(&errOut, x.stderr)
	if err := cmd.Run(); err != nil {
		return out.Bytes(), errOut.Bytes(), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return out.Bytes(), errOut.Bytes(), nil
}

func release(ctx context.Context, x *executor, o *options) (*result, error) {
	for _, tool := range []string{"git", "gpg", "docker"} {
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
	// Untracked files count too: they would enter the build context.
	if status, err := x.output(ctx, "git", "status", "--porcelain", "--untracked-files=all"); err != nil {
		return nil, err
	} else if len(bytes.TrimSpace(status)) > 0 {
		return nil, fmt.Errorf("the working tree has uncommitted or untracked files:\n%s", status)
	}

	var tag *tagInfo
	if !o.skipTag {
		if tag, err = checkReleaseTag(ctx, x, o.remote, o.version, commit, o.signers); err != nil {
			return nil, err
		}
		logf(x.stderr, "tag %s (%s) on %s is signed by release signer %s", tag.Name, tag.Object, tag.Commit, tag.Signer)
	}

	ref := o.image + ":" + o.version
	if err := checkUnpublished(ctx, x, ref); err != nil {
		return nil, err
	}

	logf(x.stderr, "releasing %s at %s", o.version, commit)
	digest, err := build(ctx, x, o, commit)
	if err != nil {
		return nil, err
	}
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
	if tag != nil {
		res.Tag, res.TagObject, res.Signer = tag.Name, tag.Object, tag.Signer
	}
	return res, nil
}

// checkUnpublished refuses an image tag the registry already resolves, so a
// version is published once: the git tag is made before the release and
// cannot be moved, so it no longer marks a finished one. Only the registry's
// own not-found passes; any other failure to inspect is an error, not a
// licence to overwrite.
func checkUnpublished(ctx context.Context, x *executor, ref string) error {
	_, stderr, err := x.capture(ctx, nil, "docker", "buildx", "imagetools", "inspect", ref)
	if err == nil {
		return fmt.Errorf("%s is already published; a version is released once", ref)
	}
	if isNotFound(stderr, ref) {
		return nil
	}
	return fmt.Errorf("checking %s is not yet published: %w", ref, err)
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

func report(res *result, out string, stdout io.Writer) error {
	if len(res.Subjects) == 0 {
		return errors.New("nothing was published")
	}
	_, _ = fmt.Fprintf(stdout, "holos-authenticator %s at %s\n", res.Version, res.Commit)
	for _, s := range res.Subjects {
		_, _ = fmt.Fprintf(stdout, "  %s\n", s.Ref)
	}
	if res.Tag != "" {
		_, _ = fmt.Fprintf(stdout, "  tag %s signed by %s\n", res.Tag, res.Signer)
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

// Command release publishes one holos-authenticator release: the multi-arch
// image ghcr.io/holos-run/holos-authenticator:<version> and the git tag
// <version> on the commit it was built from. It is what
// .github/workflows/release.yaml runs; the workflow attests the digest it
// reports.
//
//	go run ./cmd/release -version vX.Y.Z [flags]
//
// In order, it:
//
//  1. refuses a version that is not vX.Y.Z, and a run from any ref but
//     -allowed-ref when -ref is given;
//  2. reads the commit checked out in the working tree, and refuses it if it
//     is not -commit when -commit is given;
//  3. refuses the version if the tag already exists on -remote;
//  4. builds Dockerfile.authenticator for every -platforms entry with docker
//     buildx and pushes <image>:<version>, with the version stamped into the
//     binary and the OCI metadata on each image and on the index;
//  5. resolves the pushed tag in the registry, checks it is an index holding
//     every platform and that it names the digest buildx reported pushing;
//  6. pushes the tag <version> on the commit to -remote, a lightweight tag,
//     authenticated with $GITHUB_TOKEN when it is set;
//  7. prints the digest reference and writes the result to -out as JSON,
//     whose subjects are the workflow's attest matrix.
//
// The image is pushed before the tag, so a failed build leaves no tag and the
// same version can be dispatched again; a re-run overwrites an image tag a
// failed run left behind, which no release ever named.
//
// It uses the current buildx builder, so the caller decides how images are
// built; the Dockerfile cross-compiles, so no emulation is needed. Registry
// credentials are docker's.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

type options struct {
	version    string
	image      string
	platforms  []string
	remote     string
	commit     string
	ref        string
	allowedRef string
	dockerfile string
	out        string
	skipTag    bool
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	o, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	x := &executor{stderr: stderr}
	res, err := release(ctx, x, o, os.Getenv("GITHUB_TOKEN"))
	if err != nil {
		return err
	}
	return report(res, o.out, stdout)
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	var platforms string
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.version, "version", "", "the release version, vX.Y.Z; it is both the image tag and the git tag")
	fs.StringVar(&o.image, "image", defaultImage, "the image repository to push, without a tag")
	fs.StringVar(&platforms, "platforms", "linux/amd64,linux/arm64", "platforms to build, comma separated")
	fs.StringVar(&o.remote, "remote", "https://github.com/holos-run/authenticator.git", "the git repository the tag is checked against and pushed to")
	fs.StringVar(&o.commit, "commit", "", "the full commit SHA the release must be built from, such as $GITHUB_SHA (default: whatever is checked out)")
	fs.StringVar(&o.ref, "ref", "", "the ref the run was started from, such as $GITHUB_REF; checked against -allowed-ref when given")
	fs.StringVar(&o.allowedRef, "allowed-ref", "refs/heads/main", "the only ref a release may be made from, when -ref is given")
	fs.StringVar(&o.dockerfile, "dockerfile", "Dockerfile.authenticator", "the Dockerfile to build, relative to the working directory")
	fs.StringVar(&o.out, "out", "", "file to write the result to as JSON (default: none)")
	fs.BoolVar(&o.skipTag, "skip-tag", false, "push the image but not the git tag, for a test against a local registry")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err := checkVersion(o.version); err != nil {
		return nil, err
	}
	if o.ref != "" && o.ref != o.allowedRef {
		return nil, fmt.Errorf("a release is made only from %s, not %s", o.allowedRef, o.ref)
	}
	if o.commit != "" && !reSHA.MatchString(o.commit) {
		return nil, fmt.Errorf("-commit %q is not a full 40-character commit SHA", o.commit)
	}
	if err := checkImage(o.image); err != nil {
		return nil, err
	}
	for _, p := range strings.Split(platforms, ",") {
		if p = strings.TrimSpace(p); p != "" {
			o.platforms = append(o.platforms, p)
		}
	}
	if len(o.platforms) == 0 {
		return nil, errors.New("-platforms is empty")
	}
	return o, nil
}

func logf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, "release: "+format+"\n", args...)
}

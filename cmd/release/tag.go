package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// defaultSigners is the directory of armored public keys a release tag may be
// signed by, one key per file named <long key ID>.asc.
const defaultSigners = ".github/release-signers"

var (
	reKeyFile     = regexp.MustCompile(`^([0-9A-F]{16})\.asc$`)
	reFingerprint = regexp.MustCompile(`^[0-9A-F]{40}$`)
)

// tagInfo is a verified release tag.
type tagInfo struct {
	Name   string
	Object string
	Commit string
	// Signer is the primary-key fingerprint of the allow-listed key whose
	// signature verified.
	Signer string
}

// checkRemoteTag reads refs/tags/<tag> on the remote from git ls-remote
// output and refuses a tag that is missing, lightweight, or that peels to a
// commit other than want, before anything is fetched.
func checkRemoteTag(lsRemote []byte, remote, tag, want string) error {
	ref := "refs/tags/" + tag
	var object, peeled string
	for _, line := range strings.Split(string(lsRemote), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch fields[1] {
		case ref:
			object = fields[0]
		case ref + "^{}":
			peeled = fields[0]
		}
	}
	switch {
	case object == "":
		return fmt.Errorf("tag %s does not exist on %s; push a signed tag first: git tag -s %s -m %s %s && git push origin %s",
			tag, remote, tag, tag, want, tag)
	case peeled == "":
		return fmt.Errorf("tag %s on %s is a lightweight tag; a release tag is annotated and signed, made with git tag -s", tag, remote)
	case peeled != want:
		return fmt.Errorf("tag %s on %s points at %s, not the dispatched commit %s", tag, remote, peeled, want)
	}
	return nil
}

// fetchTag fetches refs/tags/<tag> from the remote into the local repository,
// replacing any local tag of that name. The checkout a workflow makes is
// shallow and has no tags, so the tag object is fetched by name. The remote
// already showed the tag peels to the commit checked out, so only the tag
// object comes across, and the clone stays as shallow, or as deep, as it was.
func fetchTag(ctx context.Context, x *executor, remote, tag string) error {
	ref := "refs/tags/" + tag
	return x.run(ctx, nil, "git", "fetch", "--no-tags", remote, "+"+ref+":"+ref)
}

// checkReleaseTag requires refs/tags/<tag> on the remote to be an annotated
// tag named tag, on exactly commit, signed by a key in signersDir. It fetches
// the tag and verifies the local copy, the object the signature covers.
func checkReleaseTag(ctx context.Context, x *executor, remote, tag, commit, signersDir string) (*tagInfo, error) {
	// ls-remote lists the peeled ^{} line only when a pattern names it.
	ref := "refs/tags/" + tag
	ls, err := x.output(ctx, "git", "ls-remote", "--tags", remote, ref, ref+"^{}")
	if err != nil {
		return nil, err
	}
	if err := checkRemoteTag(ls, remote, tag, commit); err != nil {
		return nil, err
	}
	if err := fetchTag(ctx, x, remote, tag); err != nil {
		return nil, err
	}
	return verifyTag(ctx, x, tag, commit, signersDir)
}

// verifyTag checks the local refs/tags/<tag>: an annotated tag object whose
// own name is tag, pointing directly at commit, carrying an OpenPGP signature
// that verifies against a keyring holding only the keys in signersDir.
func verifyTag(ctx context.Context, x *executor, tag, commit, signersDir string) (*tagInfo, error) {
	ref := "refs/tags/" + tag
	out, err := x.output(ctx, "git", "rev-parse", "--verify", "--quiet", ref)
	if err != nil {
		return nil, fmt.Errorf("tag %s is not in the local repository: %w", tag, err)
	}
	object := strings.TrimSpace(string(out))
	kind, err := x.output(ctx, "git", "cat-file", "-t", object)
	if err != nil {
		return nil, err
	}
	if k := strings.TrimSpace(string(kind)); k != "tag" {
		return nil, fmt.Errorf("tag %s is a lightweight tag naming a %s; a release tag is annotated and signed, made with git tag -s", tag, k)
	}
	raw, err := x.output(ctx, "git", "cat-file", "tag", object)
	if err != nil {
		return nil, err
	}
	h := parseTagHeader(raw)
	switch {
	case h.tag != tag:
		return nil, fmt.Errorf("refs/tags/%s holds a tag object named %q; the ref and the tag must have the same name", tag, h.tag)
	case h.typ != "commit":
		return nil, fmt.Errorf("tag %s tags a %s, not a commit", tag, h.typ)
	case h.object != commit:
		return nil, fmt.Errorf("tag %s points at %s, not the dispatched commit %s", tag, h.object, commit)
	}
	if err := checkSignatureBlock(raw); err != nil {
		return nil, fmt.Errorf("tag %s %w", tag, err)
	}

	home, err := os.MkdirTemp("", "release-gnupg-")
	if err != nil {
		return nil, err
	}
	defer func() {
		// gpg may have started an agent for the temporary home; stop it.
		_ = x.command(ctx, nil, nil, "gpgconf", "--homedir", home, "--kill", "all").Run()
		_ = os.RemoveAll(home)
	}()
	allowed, err := importSigners(ctx, x, home, signersDir)
	if err != nil {
		return nil, err
	}

	// The temporary home is the only keyring gpg sees, and git's own
	// settings are pinned so no global or system config picks another
	// program or a trust level: the signature is checked against the
	// allow-list and nothing else.
	env := []string{"GNUPGHOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
	_, status, verr := x.capture(ctx, env, "git",
		"-c", "gpg.format=openpgp",
		"-c", "gpg.program=gpg",
		"-c", "gpg.openpgp.program=gpg",
		"-c", "gpg.x509.program=false",
		"-c", "gpg.ssh.program=false",
		"-c", "gpg.minTrustLevel=undefined",
		"verify-tag", "--raw", object)
	signer, err := validSigner(status, allowed)
	if err != nil {
		return nil, fmt.Errorf("tag %s: %w", tag, err)
	}
	if verr != nil {
		return nil, fmt.Errorf("tag %s: %w", tag, verr)
	}
	return &tagInfo{Name: tag, Object: object, Commit: commit, Signer: signer}, nil
}

// checkSignatureBlock requires a raw tag object to end in one OpenPGP
// signature: the last line starting "-----BEGIN " must be the PGP signature's,
// the block git hands to gpg, and no x509 or SSH signature block may appear
// anywhere, so git never dispatches the tag to another verifier.
func checkSignatureBlock(raw []byte) error {
	const pgp = "-----BEGIN PGP SIGNATURE-----"
	last := ""
	for _, line := range strings.Split(string(raw), "\n") {
		switch line {
		case "-----BEGIN SIGNED MESSAGE-----", "-----BEGIN SSH SIGNATURE-----":
			return fmt.Errorf("carries a %s block; a release tag carries only an OpenPGP signature, made with git tag -s", strings.Trim(line, "- "))
		}
		if strings.HasPrefix(line, "-----BEGIN ") {
			last = line
		}
	}
	switch last {
	case pgp:
		return nil
	case "":
		return errors.New("is not signed; a release tag is made with git tag -s")
	default:
		return fmt.Errorf("ends in a %q block, not an OpenPGP signature; a release tag is made with git tag -s", last)
	}
}

type tagHeader struct{ object, typ, tag string }

// parseTagHeader reads the object, type and tag headers of a raw tag object,
// up to the blank line that ends them.
func parseTagHeader(raw []byte) tagHeader {
	var h tagHeader
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "object":
			h.object = value
		case "type":
			h.typ = value
		case "tag":
			h.tag = value
		}
	}
	return h
}

// importSigners imports every <long key ID>.asc in dir into the keyring at
// home, refusing a file that holds other than one primary key or whose name
// is not that key's ID, and returns the primary-key fingerprints.
func importSigners(ctx context.Context, x *executor, home, dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading the release signers: %w", err)
	}
	allowed := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".asc") {
			continue
		}
		m := reKeyFile.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("release signer %s is not named <long key ID>.asc, such as 7716CCA9F8F7BE25.asc", e.Name())
		}
		file := filepath.Join(dir, e.Name())
		shown, err := x.output(ctx, "gpg", "--homedir", home, "--batch", "--with-colons",
			"--import-options", "show-only", "--import", file)
		if err != nil {
			return nil, fmt.Errorf("release signer %s: %w", e.Name(), err)
		}
		fprs := primaryFingerprints(shown)
		if len(fprs) != 1 {
			return nil, fmt.Errorf("release signer %s holds %d primary keys, want 1", e.Name(), len(fprs))
		}
		if !reFingerprint.MatchString(fprs[0]) {
			return nil, fmt.Errorf("release signer %s holds key %s, which is not a v4 key with a 40-hex fingerprint", e.Name(), fprs[0])
		}
		if !strings.HasSuffix(fprs[0], m[1]) {
			return nil, fmt.Errorf("release signer %s holds key %s, whose long key ID is not %s", e.Name(), fprs[0], m[1])
		}
		if err := x.run(ctx, nil, "gpg", "--homedir", home, "--batch", "--quiet", "--import", file); err != nil {
			return nil, fmt.Errorf("release signer %s: %w", e.Name(), err)
		}
		allowed[fprs[0]] = true
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%s holds no release signers", dir)
	}
	// The keyring must hold the allow-list and nothing more.
	listed, err := x.output(ctx, "gpg", "--homedir", home, "--batch", "--with-colons", "--list-keys")
	if err != nil {
		return nil, err
	}
	for _, f := range primaryFingerprints(listed) {
		if !allowed[f] {
			return nil, fmt.Errorf("the release keyring holds %s, which is not a release signer", f)
		}
	}
	return allowed, nil
}

// primaryFingerprints returns the fingerprint of every primary key in gpg
// --with-colons output: the fpr record that follows each pub record.
func primaryFingerprints(colons []byte) []string {
	var fprs []string
	afterPub := false
	for _, line := range strings.Split(string(colons), "\n") {
		fields := strings.Split(line, ":")
		switch fields[0] {
		case "pub":
			afterPub = true
		case "fpr":
			if afterPub && len(fields) > 9 {
				fprs = append(fprs, fields[9])
			}
			afterPub = false
		case "sub", "uid", "sec", "ssb":
			afterPub = false
		}
	}
	return fprs
}

// validSigner reads gpg status lines, as git verify-tag --raw prints them,
// and returns the primary-key fingerprint of the one good signature, which
// must be in allowed. GOODSIG alone is not enough: the signature must also be
// VALIDSIG, whose last field is the primary key's fingerprint, and no line may
// report a bad, expired or revoked signature or key, or an error.
func validSigner(status []byte, allowed map[string]bool) (string, error) {
	var good bool
	var signers []string
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "[GNUPG:]" {
			continue
		}
		switch fields[1] {
		case "GOODSIG":
			good = true
		case "VALIDSIG":
			// VALIDSIG <fpr> <date> <timestamp> <expire> <version>
			// <reserved> <pubkey-algo> <hash-algo> <class> <primary-fpr>:
			// exactly ten arguments, and only v4 (40-hex) fingerprints.
			if len(fields) != 12 || !reFingerprint.MatchString(fields[11]) {
				return "", fmt.Errorf("a VALIDSIG line that is not ten fields ending in a v4 primary-key fingerprint: %s", line)
			}
			signers = append(signers, fields[11])
		case "ERRSIG", "NO_PUBKEY":
			return "", errors.New("it is not signed by a key in the release signers")
		case "BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "FAILURE":
			return "", fmt.Errorf("its signature does not verify: %s", strings.Join(fields[1:], " "))
		}
	}
	switch {
	case len(signers) == 0 || !good:
		return "", errors.New("it carries no good signature from a release signer")
	case len(signers) > 1:
		sort.Strings(signers)
		return "", fmt.Errorf("it carries %d signatures (%s); a release tag carries one", len(signers), strings.Join(signers, ", "))
	case !allowed[signers[0]]:
		return "", fmt.Errorf("it is signed by %s, which is not a release signer", signers[0])
	}
	return signers[0], nil
}

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The signers in these tests are throwaway keys generated in a temporary
// GNUPGHOME for the run; no key material is committed.

// gitEnv isolates the test's git from the user's configuration, such as a
// global tag.gpgSign or signing key, and gives commits an identity.
func gitEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "Release Test")
	t.Setenv("GIT_AUTHOR_EMAIL", "release@example.test")
	t.Setenv("GIT_COMMITTER_NAME", "Release Test")
	t.Setenv("GIT_COMMITTER_EMAIL", "release@example.test")
}

func requireTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"git", "gpg"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
}

func sh(t *testing.T, dir string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return strings.TrimSpace(out.String())
}

// gnupgHome makes a short-lived GNUPGHOME, short enough for gpg-agent's
// socket path, and stops its agent at the end of the test.
func gnupgHome(t *testing.T) string {
	t.Helper()
	home, err := os.MkdirTemp("", "rt-gpg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		_ = os.RemoveAll(home)
	})
	return home
}

// genKey makes an ed25519 signing key without a passphrase in home and
// returns its fingerprint.
func genKey(t *testing.T, home, email string) string {
	t.Helper()
	sh(t, "", "gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
		"--quick-gen-key", "Release Test <"+email+">", "ed25519", "sign", "never")
	fprs := primaryFingerprints([]byte(sh(t, "", "gpg", "--homedir", home, "--batch", "--with-colons", "--list-keys", "<"+email+">")))
	if len(fprs) != 1 {
		t.Fatalf("generated key for %s: %d fingerprints", email, len(fprs))
	}
	return fprs[0]
}

func exportKey(t *testing.T, home, fpr, file string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(sh(t, "", "gpg", "--homedir", home, "--armor", "--export", fpr)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReleaseTag(t *testing.T) {
	requireTools(t)
	gitEnv(t)

	// The signing home holds both keys and is the default GNUPGHOME for
	// every command, so a check that used the default keyring would accept
	// the unlisted key.
	home := gnupgHome(t)
	t.Setenv("GNUPGHOME", home)
	listed := genKey(t, home, "listed@example.test")
	unlisted := genKey(t, home, "unlisted@example.test")

	signers := t.TempDir()
	exportKey(t, home, listed, filepath.Join(signers, listed[24:]+".asc"))

	origin := t.TempDir()
	sh(t, origin, "git", "init", "--quiet", "--initial-branch=main")
	sh(t, origin, "git", "commit", "--quiet", "--allow-empty", "-m", "first")
	first := sh(t, origin, "git", "rev-parse", "HEAD")
	sh(t, origin, "git", "commit", "--quiet", "--allow-empty", "-m", "second")
	commit := sh(t, origin, "git", "rev-parse", "HEAD")

	signed := func(key, tag, target string) {
		sh(t, origin, "git", "-c", "gpg.program=gpg", "tag", "-s", "-u", key, "-m", tag, tag, target)
	}
	signed(listed, "v1.0.0", commit)
	sh(t, origin, "git", "tag", "-a", "-m", "v1.0.1", "v1.0.1", commit)
	sh(t, origin, "git", "tag", "v1.0.2", commit)
	signed(listed, "v1.0.3", first)
	signed(unlisted, "v1.0.4", commit)
	// A signed tag object named v1.0.9 under the ref refs/tags/v1.0.5.
	signed(listed, "v1.0.9", commit)
	sh(t, origin, "git", "update-ref", "refs/tags/v1.0.5", sh(t, origin, "git", "rev-parse", "refs/tags/v1.0.9"))
	// A signed tag of the signed tag v1.0.0: it peels to the commit, but
	// does not point at it.
	signed(listed, "v1.0.7", "v1.0.0")
	// A tag signed by a listed key that had expired when it is checked: the
	// key is made and the tag signed at a faked time in 2020, and the key
	// expired a day later.
	past := gnupgHome(t)
	if err := os.WriteFile(filepath.Join(past, "gpg.conf"), []byte("faked-system-time 20200101T000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh(t, "", "gpg", "--homedir", past, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
		"--quick-gen-key", "Release Test <expired@example.test>", "ed25519", "sign", "1d")
	expired := primaryFingerprints([]byte(sh(t, "", "gpg", "--homedir", past, "--batch", "--with-colons", "--list-keys", "<expired@example.test>")))[0]
	exportKey(t, past, expired, filepath.Join(signers, expired[24:]+".asc"))
	sh(t, origin, "env", "GNUPGHOME="+past, "git", "-c", "gpg.program=gpg", "tag", "-s", "-u", expired, "-m", "v1.0.8", "v1.0.8", commit)
	// Tags signed another way than OpenPGP, or carrying another block: an
	// x509-looking tag, a PGP signature with an SSH block after it, and,
	// when ssh-keygen is here, a real SSH-signed tag.
	mktag := func(tag, trailer string) {
		obj := "object " + commit + "\ntype commit\ntag " + tag + "\ntagger Release Test <release@example.test> 1795000000 +0000\n\n" + tag + "\n" + trailer
		cmd := exec.Command("git", "mktag")
		cmd.Dir, cmd.Stdin = origin, strings.NewReader(obj)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git mktag %s: %v", tag, err)
		}
		sh(t, origin, "git", "update-ref", "refs/tags/"+tag, strings.TrimSpace(string(out)))
	}
	mktag("v1.1.0", "-----BEGIN SIGNED MESSAGE-----\nMIIB\n-----END SIGNED MESSAGE-----\n")
	pgpBlock := sh(t, origin, "git", "cat-file", "tag", "v1.0.0")
	pgpBlock = pgpBlock[strings.Index(pgpBlock, "-----BEGIN PGP SIGNATURE-----"):] + "\n"
	mktag("v1.1.1", pgpBlock+"-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n")
	haveSSH := false
	if _, err := exec.LookPath("ssh-keygen"); err == nil {
		key := filepath.Join(t.TempDir(), "id_ed25519")
		sh(t, "", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "release@example.test", "-f", key)
		sh(t, origin, "git", "-c", "gpg.format=ssh", "-c", "user.signingkey="+key, "tag", "-s", "-m", "v1.1.2", "v1.1.2", commit)
		haveSSH = true
	}

	// The workflow's checkout: shallow, no tags.
	work := filepath.Join(t.TempDir(), "work")
	remote := "file://" + origin
	sh(t, "", "git", "clone", "--quiet", "--depth=1", "--no-tags", remote, work)
	if got := sh(t, work, "git", "tag", "--list"); got != "" {
		t.Fatalf("the clone has tags: %s", got)
	}

	x := &executor{stderr: &testWriter{t}, dir: work}
	tests := []struct {
		name, tag, wantErr string
	}{
		{name: "signed by a listed key", tag: "v1.0.0"},
		{name: "annotated, not signed", tag: "v1.0.1", wantErr: "is not signed"},
		{name: "lightweight", tag: "v1.0.2", wantErr: "lightweight"},
		{name: "on another commit", tag: "v1.0.3", wantErr: "not the dispatched commit"},
		{name: "signed by an unlisted key", tag: "v1.0.4", wantErr: "not signed by a key in the release signers"},
		{name: "ref and tag names differ", tag: "v1.0.5", wantErr: `holds a tag object named "v1.0.9"`},
		{name: "missing", tag: "v1.0.6", wantErr: "does not exist"},
		{name: "tag of a tag", tag: "v1.0.7", wantErr: "tags a tag, not a commit"},
		{name: "signed by an expired listed key", tag: "v1.0.8", wantErr: "EXPKEYSIG"},
		{name: "x509-looking", tag: "v1.1.0", wantErr: "SIGNED MESSAGE block"},
		{name: "PGP then SSH block", tag: "v1.1.1", wantErr: "SSH SIGNATURE block"},
	}
	if haveSSH {
		tests = append(tests, struct{ name, tag, wantErr string }{name: "SSH-signed", tag: "v1.1.2", wantErr: "SSH SIGNATURE block"})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := checkReleaseTag(t.Context(), x, remote, tt.tag, commit, signers)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkReleaseTag = %v, want nil", err)
				}
				if info.Signer != listed || info.Commit != commit || info.Name != tt.tag {
					t.Fatalf("checkReleaseTag = %+v, want %s on %s signed by %s", info, tt.tag, commit, listed)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkReleaseTag = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}

	// Fetching the tag left the clone as shallow as the checkout was.
	if got := sh(t, work, "git", "rev-parse", "--is-shallow-repository"); got != "true" {
		t.Errorf("the clone is no longer shallow: %s", got)
	}
	if got := sh(t, work, "git", "rev-list", "--count", "--all"); got != "1" {
		t.Errorf("the clone holds %s commits, want only the checked-out one", got)
	}

	// The checks on the local tag stand on their own, whatever the remote
	// reported.
	local := &executor{stderr: &testWriter{t}, dir: origin}
	for tag, wantErr := range map[string]string{
		"v1.0.2": "lightweight tag naming a commit",
		"v1.0.3": "not the dispatched commit",
	} {
		if _, err := verifyTag(t.Context(), local, tag, commit, signers); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("verifyTag(%s) = %v, want an error containing %q", tag, err, wantErr)
		}
	}

	// Listing the second key admits its tag.
	exportKey(t, home, unlisted, filepath.Join(signers, unlisted[24:]+".asc"))
	info, err := checkReleaseTag(t.Context(), x, remote, "v1.0.4", commit, signers)
	if err != nil || info.Signer != unlisted {
		t.Fatalf("after listing its key, checkReleaseTag(v1.0.4) = %+v, %v; want signer %s", info, err, unlisted)
	}
}

func TestImportSigners(t *testing.T) {
	requireTools(t)
	src := gnupgHome(t)
	a := genKey(t, src, "a@example.test")
	b := genKey(t, src, "b@example.test")

	tests := []struct {
		name    string
		files   map[string][]string // file name -> fingerprints exported into it
		other   []string            // other file names, empty
		wantErr string
	}{
		{name: "one key", files: map[string][]string{a[24:] + ".asc": {a}}},
		{name: "two keys", files: map[string][]string{a[24:] + ".asc": {a}, b[24:] + ".asc": {b}}},
		{name: "a README beside them", files: map[string][]string{a[24:] + ".asc": {a}}, other: []string{"README.md"}},
		{name: "empty", wantErr: "holds no release signers"},
		{name: "named by short ID", files: map[string][]string{a[32:] + ".asc": {a}}, wantErr: "not named <long key ID>.asc"},
		{name: "lowercase name", files: map[string][]string{strings.ToLower(a[24:]) + ".asc": {a}}, wantErr: "not named <long key ID>.asc"},
		{name: "named for another key", files: map[string][]string{b[24:] + ".asc": {a}}, wantErr: "whose long key ID is not"},
		{name: "two keys in one file", files: map[string][]string{a[24:] + ".asc": {a, b}}, wantErr: "holds 2 primary keys"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, fprs := range tt.files {
				args := append([]string{"--homedir", src, "--armor", "--export"}, fprs...)
				if err := os.WriteFile(filepath.Join(dir, name), []byte(sh(t, "", "gpg", args...)+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range tt.other {
				if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			x := &executor{stderr: &testWriter{t}}
			allowed, err := importSigners(t.Context(), x, gnupgHome(t), dir)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("importSigners = %v, want nil", err)
				}
				if len(allowed) != len(tt.files) {
					t.Fatalf("importSigners = %v, want %d keys", allowed, len(tt.files))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("importSigners = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestCommittedSigners checks the allow-list in the repository loads, and
// holds the maintainer's key.
func TestCommittedSigners(t *testing.T) {
	requireTools(t)
	x := &executor{stderr: &testWriter{t}}
	allowed, err := importSigners(t.Context(), x, gnupgHome(t), filepath.Join("..", "..", defaultSigners))
	if err != nil {
		t.Fatal(err)
	}
	if !allowed["6BECF9776F93E9F87BE9A2B87716CCA9F8F7BE25"] {
		t.Errorf("the release signers are %v, want 6BECF9776F93E9F87BE9A2B87716CCA9F8F7BE25 among them", allowed)
	}
}

func TestValidSigner(t *testing.T) {
	const (
		fpr     = "6BECF9776F93E9F87BE9A2B87716CCA9F8F7BE25"
		subFpr  = "2A28E62095E23210DF484F31A51E85C2B50A1AA2"
		another = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	)
	allowed := map[string]bool{fpr: true}
	good := "[GNUPG:] GOODSIG 7716CCA9F8F7BE25 Release Test <release@example.test>\n"
	valid := func(signing, primary string) string {
		return "[GNUPG:] VALIDSIG " + signing + " 2026-11-28 1795000000 0 4 0 22 10 00 " + primary + "\n"
	}
	tests := []struct {
		name, status, wantErr string
	}{
		{name: "good and valid", status: "[GNUPG:] NEWSIG\n[GNUPG:] KEY_CONSIDERED " + fpr + " 0\n" + good + valid(fpr, fpr) + "[GNUPG:] TRUST_UNDEFINED 0 pgp\n"},
		{name: "signed by a subkey of a listed key", status: good + valid(subFpr, fpr)},
		{name: "nothing", status: "", wantErr: "no good signature"},
		{name: "GOODSIG alone", status: good, wantErr: "no good signature"},
		{name: "VALIDSIG alone", status: valid(fpr, fpr), wantErr: "no good signature"},
		{name: "unlisted primary", status: good + valid(fpr, another), wantErr: "not a release signer"},
		{name: "listed signing key, unlisted primary", status: good + valid(fpr, another), wantErr: another},
		{name: "no primary field", status: good + "[GNUPG:] VALIDSIG " + fpr + " 2026-11-28 1795000000 0 4 0 22 10 00\n", wantErr: "not ten fields"},
		{name: "extra VALIDSIG field", status: good + strings.TrimSuffix(valid(fpr, fpr), "\n") + " extra\n", wantErr: "not ten fields"},
		{name: "v5 fingerprint", status: good + valid(fpr, strings.Repeat("A", 64)), wantErr: "not ten fields"},
		{name: "bad", status: "[GNUPG:] BADSIG 7716CCA9F8F7BE25 Release Test\n", wantErr: "does not verify: BADSIG"},
		{name: "expired key", status: "[GNUPG:] EXPKEYSIG 7716CCA9F8F7BE25 Release Test\n" + valid(fpr, fpr), wantErr: "EXPKEYSIG"},
		{name: "revoked key", status: "[GNUPG:] REVKEYSIG 7716CCA9F8F7BE25 Release Test\n" + good + valid(fpr, fpr), wantErr: "REVKEYSIG"},
		{name: "unknown key", status: "[GNUPG:] ERRSIG 7716CCA9F8F7BE25 22 10 00 1795000000 9 " + fpr + "\n[GNUPG:] NO_PUBKEY 7716CCA9F8F7BE25\n", wantErr: "not signed by a key in the release signers"},
		{name: "two signatures", status: good + valid(fpr, fpr) + good + valid(another, another), wantErr: "carries 2 signatures"},
		{name: "status text in a user ID is not a status line", status: "gpg: Good signature from \"x [GNUPG:] VALIDSIG " + fpr + "\"\n", wantErr: "no good signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := validSigner([]byte(tt.status), allowed)
			if tt.wantErr == "" {
				if err != nil || got != fpr {
					t.Fatalf("validSigner = %q, %v; want %s", got, err, fpr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validSigner = %q, %v; want an error containing %q", got, err, tt.wantErr)
			}
		})
	}
}

func TestCheckSignatureBlock(t *testing.T) {
	head := "object " + strings.Repeat("a", 40) + "\ntype commit\ntag v1.0.0\ntagger T <t@example.test> 1795000000 +0000\n\nv1.0.0\n"
	pgp := "-----BEGIN PGP SIGNATURE-----\n\niHUE\n-----END PGP SIGNATURE-----\n"
	tests := []struct {
		name, raw, wantErr string
	}{
		{name: "PGP", raw: head + pgp},
		{name: "unsigned", raw: head, wantErr: "is not signed"},
		{name: "PGP message", raw: head + "-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----\n", wantErr: "not an OpenPGP signature"},
		{name: "PGP then another block", raw: head + pgp + "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n", wantErr: "not an OpenPGP signature"},
		{name: "x509", raw: head + "-----BEGIN SIGNED MESSAGE-----\nx\n-----END SIGNED MESSAGE-----\n", wantErr: "SIGNED MESSAGE"},
		{name: "SSH before PGP", raw: head + "-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----\n" + pgp, wantErr: "SSH SIGNATURE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkSignatureBlock([]byte(tt.raw))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkSignatureBlock = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkSignatureBlock = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseTagHeader(t *testing.T) {
	raw := "object " + strings.Repeat("a", 40) + "\ntype commit\ntag v1.0.0\ntagger Release Test <release@example.test> 1795000000 +0000\n\nv1.0.0\ntag v9.9.9\n"
	h := parseTagHeader([]byte(raw))
	if h.object != strings.Repeat("a", 40) || h.typ != "commit" || h.tag != "v1.0.0" {
		t.Fatalf("parseTagHeader = %+v", h)
	}
}

// testWriter sends the program's log to the test log.
type testWriter struct{ t *testing.T }

func (w *testWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

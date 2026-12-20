package delegated

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// RefreshInterval is the least time between two fetches of the console's
// key set, as the authenticator's own verifier waits: a record that names
// a key id the client does not hold fetches the set again at most this
// often, so a rotated key is learnt within a minute and a flood of forged
// key ids cannot make the client hammer the console.
const RefreshInterval = time.Minute

// maxDocument is the most the client reads of a discovery document or a
// key set.
const maxDocument = 1 << 20

// Keys is the console's published key set, found by OIDC discovery from
// the issuer and kept. It implements holos-run/api's delegation.KeySet.
type Keys struct {
	issuer string
	http   *http.Client
	now    func() time.Time

	mu      sync.Mutex
	set     jose.JSONWebKeySet
	fetched time.Time
	err     error
}

// NewKeys returns the key set of issuer, fetched over hc, nil meaning
// http.DefaultClient. Nothing is fetched until Refresh or Key.
func NewKeys(issuer string, hc *http.Client) *Keys {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Keys{issuer: strings.TrimRight(issuer, "/"), http: hc, now: time.Now}
}

// Key implements delegation.KeySet: the keys of kid, fetching the set
// again when it holds none and RefreshInterval has passed since the last
// fetch. A failed fetch leaves the keys it held.
func (k *Keys) Key(kid string) []jose.JSONWebKey {
	k.mu.Lock()
	keys := k.set.Key(kid)
	due := k.fetched.IsZero() || k.now().Sub(k.fetched) >= RefreshInterval
	k.mu.Unlock()
	if len(keys) > 0 || !due {
		return keys
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = k.Refresh(ctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.set.Key(kid)
}

// Refresh fetches the discovery document and the key set now.
func (k *Keys) Refresh(ctx context.Context) error {
	set, err := k.fetch(ctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.fetched = k.now()
	k.err = err
	if err == nil {
		k.set = set
	}
	return err
}

func (k *Keys) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := k.get(ctx, k.issuer+"/.well-known/openid-configuration", &doc); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if doc.Issuer != k.issuer {
		return jose.JSONWebKeySet{}, fmt.Errorf("discovery names the issuer %q, not %q", doc.Issuer, k.issuer)
	}
	if !strings.HasPrefix(doc.JWKSURI, "https://") && !strings.HasPrefix(k.issuer, "http://") {
		return jose.JSONWebKeySet{}, fmt.Errorf("discovery's jwks_uri %q is not https", doc.JWKSURI)
	}
	var set jose.JSONWebKeySet
	if err := k.get(ctx, doc.JWKSURI, &set); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	for _, key := range set.Keys {
		if !key.IsPublic() {
			return jose.JSONWebKeySet{}, errors.New("the key set holds a private key")
		}
	}
	return set, nil
}

func (k *Keys) get(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.http.Do(req)
	if err != nil {
		return fmt.Errorf("get %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("get %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument))
	if err != nil {
		return fmt.Errorf("get %s: %w", url, err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("get %s: %w", url, err)
	}
	return nil
}

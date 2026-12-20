// Command present-record presents one delegation record to a cluster's
// holos-authenticator Backends, as the platform broker does, and prints the
// broker's answer as protobuf JSON. It is the stand-in caller of package
// delegated for the milestones of the Delegated_Writes planning project:
//
//	present-record --issuer https://console.holos.build \
//	  --audience organizations/acme/clusters/marina \
//	  --writes https://k8s-delegated-writes.seabank-authenticator.svc \
//	  --first-write https://k8s-delegated-first-write.seabank-authenticator.svc \
//	  --ca /etc/private-ca/ca.crt \
//	  --kind console.holos.run/v1alpha1/HolosAgent/holosagents \
//	  --kind console.holos.run/v1alpha1/ProjectRoot/projectroots/cluster \
//	  --record record.jwt --instance instance.json
//
// --instance is left out for a contract delete. It exits 0 when the answer
// is APPLIED, 1 when it is REFUSED or FAILED, and 2 on a usage error.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	delegationv1 "github.com/holos-run/api/gen/holos/console/delegation/v1"

	"go.holos.run/authenticator/delegated"
)

type kinds []delegated.Kind

func (k *kinds) String() string { return fmt.Sprint(*k) }

// Set parses group/version/Kind/resource, with /cluster for a
// cluster-scoped kind; the core group is written as an empty group, such as
// /v1/ConfigMap/configmaps.
func (k *kinds) Set(v string) error {
	p := strings.Split(v, "/")
	if len(p) != 4 && !(len(p) == 5 && p[4] == "cluster") {
		return fmt.Errorf("%q is not group/version/Kind/resource[/cluster]", v)
	}
	*k = append(*k, delegated.Kind{Group: p[0], Version: p[1], Kind: p[2], Resource: p[3], Namespaced: len(p) == 4})
	return nil
}

func main() {
	if err := run(); err != nil {
		var usage usageError
		fmt.Fprintln(os.Stderr, "present-record:", err)
		if errors.As(err, &usage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

type usageError struct{ error }

func run() error {
	var ks kinds
	issuer := flag.String("issuer", "", "the console's issuer URL")
	audience := flag.String("audience", "", "this cluster's identifier, organizations/ORG/clusters/CLUSTER")
	writes := flag.String("writes", "", "the base URL of the delegated writes Backend")
	firstWrite := flag.String("first-write", "", "the base URL of the first-write Backend")
	ca := flag.String("ca", "", "a PEM file of the CA the Backends' certificates chain to; empty trusts the system's")
	record := flag.String("record", "", "a file holding the record")
	instance := flag.String("instance", "", "a JSON file holding the instance; left out for a contract delete")
	timeout := flag.Duration("timeout", 30*time.Second, "how long to wait for the answer")
	flag.Var(&ks, "kind", "a kind the broker writes, group/version/Kind/resource[/cluster]; repeat it")
	flag.Parse()
	if *record == "" || flag.NArg() != 0 {
		return usageError{errors.New("--record is required, and no argument is taken")}
	}

	hc := &http.Client{}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return usageError{fmt.Errorf("--ca %s holds no certificate", *ca)}
		}
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	cl, err := delegated.New(delegated.Config{
		Issuer: *issuer, Audience: *audience, Keys: delegated.NewKeys(*issuer, nil),
		Backends: delegated.Backends{Writes: *writes, FirstWrite: *firstWrite},
		Kinds:    ks, HTTP: hc,
	})
	if err != nil {
		return usageError{err}
	}
	b, err := os.ReadFile(*record)
	if err != nil {
		return err
	}
	var obj map[string]any
	if *instance != "" {
		ib, err := os.ReadFile(*instance)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(ib, &obj); err != nil {
			return usageError{fmt.Errorf("--instance %s: %w", *instance, err)}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	a := cl.Present(ctx, strings.TrimSpace(string(b)), obj)
	out, err := protojson.MarshalOptions{Multiline: true}.Marshal(a)
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	if a.GetState() != delegationv1.Answer_STATE_APPLIED {
		return fmt.Errorf("%s: %s", a.GetState(), a.GetReason())
	}
	return nil
}

// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/elastic/elastic-transport-go/v8/elastictransport"
	"github.com/elastic/go-elasticsearch/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/policy"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"
)

// Which secrets of an agentless policy Fleet Server
// reads, keeps in its policy cache and sends, on the compiled path and on the params path.
// The doc has four fake secrets: S, a package var rendered into both enabled compiled
// inputs; A, a stream var of the cloudtrail input; B, an input var of the disabled
// aws-cloudwatch input only; V, a stream var of the guardduty input, which the version doc strips.

const secretDeliveryDoc = "testdata/secret_delivery/fleet_policy_doc.json"

type deliverySecret struct {
	label, id, value string
}

var deliverySecrets = []deliverySecret{
	{"S", "fake-secret-id-s-0001", "SECRET_S_MARKER"},
	{"A", "fake-secret-id-a-0001", "SECRET_A_MARKER"},
	{"B", "fake-secret-id-b-0001", "SECRET_B_MARKER"},
	{"V", "fake-secret-id-v-0001", "SECRET_V_MARKER"},
}

func deliverySecretByLabel(t *testing.T, label string) deliverySecret {
	t.Helper()
	for _, s := range deliverySecrets {
		if s.label == label {
			return s
		}
	}
	t.Fatalf("no secret %s", label)
	return deliverySecret{}
}

// fakeSecretStore is the Fleet secrets API of Elasticsearch (GET /_fleet/secret/<id>): 200 with
// the value, 404 for an unknown ID, 500 for an ID in failing. It records every ID read.
type fakeSecretStore struct {
	mu      sync.Mutex
	values  map[string]string
	failing map[string]bool
	reads   []string
}

func newFakeSecretStore() *fakeSecretStore {
	s := &fakeSecretStore{values: map[string]string{}, failing: map[string]bool{}}
	for _, sec := range deliverySecrets {
		s.values[sec.id] = sec.value
	}
	return s
}

func (s *fakeSecretStore) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := http.Header{}
	h.Set("X-Elastic-Product", "Elasticsearch")
	respond := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	id, ok := strings.CutPrefix(req.URL.Path, "/_fleet/secret/")
	if req.Method != http.MethodGet || !ok {
		return respond(http.StatusBadRequest, `{"error":"unexpected request"}`)
	}
	s.reads = append(s.reads, id)
	switch v, found := s.values[id]; {
	case s.failing[id]:
		return respond(http.StatusInternalServerError, `{"error":"fake failure"}`)
	case !found:
		return respond(http.StatusNotFound, `{"error":{"reason":"fake: no secret"}}`)
	default:
		b, _ := json.Marshal(map[string]string{"value": v})
		return respond(http.StatusOK, string(b))
	}
}

func (s *fakeSecretStore) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reads)
}

func (s *fakeSecretStore) read(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.reads, id)
}

// secretDeliveryBulk reads secrets with the real bulk.Bulker against a fakeSecretStore, so a
// missing secret goes through Fleet Server's own handling; the rest is the params test bulker.
type secretDeliveryBulk struct {
	*paramsSecretsBulk
	reader *bulk.Bulker
}

// ReadSecrets reads the output API key that processPolicy mints from the params test
// bulker, and every other secret from the store.
func (b *secretDeliveryBulk) ReadSecrets(ctx context.Context, ids []string) (map[string]string, error) {
	if slices.Equal(ids, []string{paramsTestMintedRef}) {
		return b.paramsSecretsBulk.ReadSecrets(ctx, ids)
	}
	return b.reader.ReadSecrets(ctx, ids)
}

func newSecretDeliveryBulk(t *testing.T, store *fakeSecretStore) *secretDeliveryBulk {
	t.Helper()
	es, err := elasticsearch.New(
		elasticsearch.WithAddresses("http://es.fake.example:9200"),
		elasticsearch.WithTransportOptions(elastictransport.WithTransport(store)),
	)
	require.NoError(t, err)
	return &secretDeliveryBulk{paramsSecretsBulk: newParamsBulk(t), reader: bulk.NewBulker(es, nil)}
}

// deliveryDocKind is the .fleet-policies doc Kibana writes for the agentless policy.
type deliveryDocKind int

const (
	// docParamsBase is a base doc with params: every secret reference kept.
	docParamsBase deliveryDocKind = iota
	// docParamsVersion is a version doc (<id>#<major.minor>) with params: the guardduty input
	// is stripped from the compiled inputs, the params and every reference are kept.
	docParamsVersion
	// docLegacyBase is a base doc without params: references pruned to the compiled inputs.
	docLegacyBase
	// docLegacyVersion is a version doc without params: the stripped input's reference is pruned too.
	docLegacyVersion
)

func (k deliveryDocKind) String() string {
	return [...]string{"params base doc", "params version doc", "legacy base doc", "legacy version doc"}[k]
}

func secretDeliveryPolicy(t *testing.T, kind deliveryDocKind) model.Policy {
	t.Helper()
	raw, err := os.ReadFile(secretDeliveryDoc)
	require.NoError(t, err)
	var p model.Policy
	require.NoError(t, json.Unmarshal(raw, &p))

	refs := func(labels ...string) []model.SecretReferencesItems {
		out := make([]model.SecretReferencesItems, 0, len(labels))
		for _, l := range labels {
			out = append(out, model.SecretReferencesItems{ID: deliverySecretByLabel(t, l).id})
		}
		return out
	}
	stripGuardDuty := func() {
		p.PolicyID += "#9.2"
		p.Data.ID += "#9.2"
		p.Data.Inputs = p.Data.Inputs[:1]
	}
	switch kind {
	case docParamsBase:
	case docParamsVersion:
		stripGuardDuty()
	case docLegacyBase:
		p.AgentlessParams = nil
		p.Data.SecretReferences = refs("S", "A", "V")
	case docLegacyVersion:
		stripGuardDuty()
		p.AgentlessParams = nil
		p.Data.SecretReferences = refs("S", "A")
	}
	return p
}

// deliveryObservation is what happened to one secret for one doc and check-in format.
type deliveryObservation struct {
	// Read: Fleet Server asked Elasticsearch for the secret.
	Read bool
	// Cached: the resolved value is in the parsed policy Fleet Server caches for the revision.
	Cached bool
	// Sent: the resolved value is in the check-in response.
	Sent bool
	// RefSent: the unresolved placeholder of the secret is in the check-in response.
	RefSent bool
}

func (o deliveryObservation) String() string {
	yn := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	return fmt.Sprintf("read=%s cached=%s sent=%s ref_sent=%s", yn(o.Read), yn(o.Cached), yn(o.Sent), yn(o.RefSent))
}

// deliveryRun parses the doc as the policy monitor does, then answers one check-in.
type deliveryRun struct {
	pp      *policy.ParsedPolicy
	cache   string
	resp    string
	secrets []string // secret_paths of the response
	store   *fakeSecretStore
}

func runSecretDelivery(t *testing.T, store *fakeSecretStore, doc model.Policy, params bool) (*deliveryRun, error) {
	t.Helper()
	bulker := newSecretDeliveryBulk(t, store)
	pp, err := policy.NewParsedPolicy(t.Context(), bulker, doc)
	if err != nil {
		return nil, err
	}
	run := &deliveryRun{pp: pp, store: store, cache: parsedPolicyText(t, pp)}
	run.respond(t, bulker, params)
	return run, nil
}

// respond answers a check-in from the cached parsed policy, as handleCheckin does with a clone.
func (r *deliveryRun) respond(t *testing.T, bulker bulk.Bulk, params bool) {
	t.Helper()
	opts := []processPolicyOpt{}
	if params {
		opts = append(opts, withPolicyFormat(paramsFormat()))
	}
	action, _, err := processPolicy(t.Context(), testlog.SetLogger(t), bulker, &model.Agent{Id: paramsTestAgentID}, r.pp.Clone(), true, nil, opts...)
	require.NoError(t, err)
	pc, err := action.Data.AsActionPolicyChange()
	require.NoError(t, err)
	b, err := json.Marshal(pc.Policy)
	require.NoError(t, err)
	r.resp = string(b)
	r.secrets = pc.Policy.SecretPaths
}

// parsedPolicyText is the text of everything the parsed policy holds that can carry a secret.
func parsedPolicyText(t *testing.T, pp *policy.ParsedPolicy) string {
	t.Helper()
	b, err := json.Marshal(struct {
		Data    *model.PolicyData `json:"data"`
		Inputs  []map[string]any  `json:"inputs"`
		Params  json.RawMessage   `json:"params"`
		Agent   map[string]any    `json:"agent"`
		Fleet   map[string]any    `json:"fleet"`
		Outputs any               `json:"outputs"`
	}{pp.Policy.Data, pp.Inputs, pp.AgentlessParams, pp.Agent, pp.Fleet, pp.Outputs})
	require.NoError(t, err)
	return string(b)
}

func (r *deliveryRun) observe(s deliverySecret) deliveryObservation {
	return deliveryObservation{
		Read:    r.store.read(s.id),
		Cached:  strings.Contains(r.cache, s.value),
		Sent:    strings.Contains(r.resp, s.value),
		RefSent: strings.Contains(r.resp, "$co.elastic.secret{"+s.id+"}"),
	}
}

// TestSecretDeliveryMatrix is the secret delivery matrix: for each doc Kibana writes and each
// check-in format, which of the four secrets Fleet Server reads, caches and sends.
func TestSecretDeliveryMatrix(t *testing.T) {
	type want map[string]deliveryObservation
	var (
		readOnly  = deliveryObservation{Read: true, Cached: true}
		delivered = deliveryObservation{Read: true, Cached: true, Sent: true}
		untouched = deliveryObservation{}
	)
	for _, tc := range []struct {
		doc    deliveryDocKind
		params bool
		want   want
	}{
		// Doc without params: Fleet Server reads only what the compiled inputs render.
		{docLegacyBase, false, want{"S": delivered, "A": delivered, "B": untouched, "V": delivered}},
		{docLegacyVersion, false, want{"S": delivered, "A": delivered, "B": untouched, "V": untouched}},
		// Doc with params, compiled check-in (a normal agent of the same doc): B and the stripped V
		// are read and their values cached (inside the params), but not sent.
		{docParamsBase, false, want{"S": delivered, "A": delivered, "B": readOnly, "V": delivered}},
		{docParamsVersion, false, want{"S": delivered, "A": delivered, "B": readOnly, "V": readOnly}},
		// Doc with params, params check-in: every secret of the package policy is sent.
		{docParamsBase, true, want{"S": delivered, "A": delivered, "B": delivered, "V": delivered}},
		{docParamsVersion, true, want{"S": delivered, "A": delivered, "B": delivered, "V": delivered}},
	} {
		format := "compiled check-in"
		if tc.params {
			format = "params check-in"
		}
		t.Run(tc.doc.String()+", "+format, func(t *testing.T) {
			run, err := runSecretDelivery(t, newFakeSecretStore(), secretDeliveryPolicy(t, tc.doc), tc.params)
			require.NoError(t, err)
			for _, s := range deliverySecrets {
				got := run.observe(s)
				t.Logf("%s: %s", s.label, got)
				assert.Equal(t, tc.want[s.label], got, "secret %s", s.label)
			}
			assert.NotContains(t, run.resp, "$co.elastic.secret{", "every placeholder of the response is resolved")
		})
	}
}

// TestSecretDeliveryParamsSecretPaths checks that a params response lists the path of the
// disabled-only secret B, so a client that hides secret_paths in its logs hides B too.
func TestSecretDeliveryParamsSecretPaths(t *testing.T) {
	run, err := runSecretDelivery(t, newFakeSecretStore(), secretDeliveryPolicy(t, docParamsBase), true)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"agentless_params.vars.access_key_id.value",
		"agentless_params.inputs.0.streams.0.vars.secret_access_key.value",
		"agentless_params.inputs.1.vars.api_key.value",
		"agentless_params.inputs.2.streams.0.vars.session_token.value",
	}, run.secrets)
}

// TestSecretDeliveryMissing deletes one secret from the store: Fleet Server logs a warning and
// keeps the policy (bulk.ErrSecretNotFound); the placeholder of that secret stays in the response.
func TestSecretDeliveryMissing(t *testing.T) {
	for _, tc := range []struct {
		missing string
		doc     deliveryDocKind
		params  bool
		// refSent: the placeholder of the missing secret is in the response.
		refSent bool
	}{
		// Disabled-only B: only the params response carries its placeholder.
		{"B", docLegacyBase, false, false},
		{"B", docParamsBase, false, false},
		{"B", docParamsBase, true, true},
		// Active A and shared S: both formats carry the placeholder.
		{"A", docLegacyBase, false, true},
		{"A", docParamsBase, false, true},
		{"A", docParamsBase, true, true},
		{"S", docParamsBase, false, true},
		{"S", docParamsBase, true, true},
	} {
		format := "compiled"
		if tc.params {
			format = "params"
		}
		t.Run(tc.missing+" missing, "+tc.doc.String()+", "+format, func(t *testing.T) {
			store := newFakeSecretStore()
			missing := deliverySecretByLabel(t, tc.missing)
			delete(store.values, missing.id)

			run, err := runSecretDelivery(t, store, secretDeliveryPolicy(t, tc.doc), tc.params)
			require.NoError(t, err, "Fleet Server serves the policy")
			assert.Equal(t, tc.refSent, strings.Contains(run.resp, "$co.elastic.secret{"+missing.id+"}"))
			for _, s := range deliverySecrets {
				if s.label == tc.missing {
					continue
				}
				got := run.observe(s)
				assert.False(t, got.RefSent, "secret %s stays resolved", s.label)
			}
			// The active secrets still reach the client.
			for _, label := range []string{"S", "A"} {
				if label != tc.missing {
					assert.True(t, run.observe(deliverySecretByLabel(t, label)).Sent, "secret %s is sent", label)
				}
			}
		})
	}
}

// TestSecretDeliveryReadFailure makes Elasticsearch fail (500) on the read of the
// disabled-only secret B. Any read error that is not a 404 fails the parse of the whole
// revision, for every client of the policy. With a doc without params, B is never read.
func TestSecretDeliveryReadFailure(t *testing.T) {
	b := deliverySecretByLabel(t, "B")
	for _, tc := range []struct {
		doc     deliveryDocKind
		wantErr bool
	}{
		{docLegacyBase, false},
		{docParamsBase, true},
	} {
		t.Run(tc.doc.String(), func(t *testing.T) {
			store := newFakeSecretStore()
			store.failing[b.id] = true
			_, err := runSecretDelivery(t, store, secretDeliveryPolicy(t, tc.doc), false)
			if tc.wantErr {
				require.ErrorContains(t, err, "failed to get secret values")
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestSecretDeliveryRotation rotates A as Kibana does: a new value is a new secret ID in a
// new revision; the old secret can be deleted once no .fleet-policies doc references it.
// Fleet Server reads secrets once per revision, when the monitor parses it.
func TestSecretDeliveryRotation(t *testing.T) {
	const (
		rotatedID    = "fake-secret-id-a-0002"
		rotatedValue = "SECRET_A2_MARKER"
	)
	a := deliverySecretByLabel(t, "A")
	rotate := func(t *testing.T, p model.Policy) model.Policy {
		t.Helper()
		raw, err := json.Marshal(p)
		require.NoError(t, err)
		raw = []byte(strings.ReplaceAll(string(raw), a.id, rotatedID))
		var out model.Policy
		require.NoError(t, json.Unmarshal(raw, &out))
		out.RevisionIdx++
		out.Data.Revision++
		return out
	}

	for _, params := range []bool{false, true} {
		name := "compiled"
		if params {
			name = "params"
		}
		t.Run(name, func(t *testing.T) {
			store := newFakeSecretStore()
			run3, err := runSecretDelivery(t, store, secretDeliveryPolicy(t, docParamsBase), params)
			require.NoError(t, err)
			require.Contains(t, run3.resp, a.value)

			// Kibana stores the new value under a new ID and deletes the old secret.
			store.mu.Lock()
			store.values[rotatedID] = rotatedValue
			delete(store.values, a.id)
			store.mu.Unlock()

			// Until the monitor parses revision 4, a check-in is answered from the cached
			// revision 3, with the old value, and nothing is read again.
			readsBefore := store.readCount()
			run3.respond(t, newSecretDeliveryBulk(t, store), params)
			assert.Contains(t, run3.resp, a.value)
			assert.NotContains(t, run3.resp, rotatedValue)
			assert.Equal(t, readsBefore, store.readCount(), "processPolicy reads no secret of the inputs or params")

			// NewParsedPolicy resolves the doc in place, so revision 4 starts from a fresh copy.
			run4, err := runSecretDelivery(t, store, rotate(t, secretDeliveryPolicy(t, docParamsBase)), params)
			require.NoError(t, err)
			assert.Contains(t, run4.resp, rotatedValue)
			assert.NotContains(t, run4.resp, a.value)
			assert.NotContains(t, run4.resp, "$co.elastic.secret{")
		})
	}
}

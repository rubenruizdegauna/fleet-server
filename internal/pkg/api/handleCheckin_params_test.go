// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/action"
	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	checkinbulk "github.com/elastic/fleet-server/v7/internal/pkg/checkin"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	mockmonitor "github.com/elastic/fleet-server/v7/internal/pkg/monitor/mock"
	"github.com/elastic/fleet-server/v7/internal/pkg/policy"
	"github.com/elastic/fleet-server/v7/internal/pkg/sqn"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"
)

// The agentless params schemas and example docs. All values are fake.
const agentlessParamsContractDir = "testdata/agentless_params"

const (
	paramsTestAgentID   = "fake-agent-0001"
	paramsTestAPIKeyID  = "fake-api-key-id"
	paramsTestAPIKey    = "fake-minted-api-key"
	paramsTestMintedRef = "fake-secret-id-minted-output-api-key"
)

// paramsSecretsBulk serves .fleet-secrets from a map, and stores what is written there.
type paramsSecretsBulk struct {
	*ftesting.MockBulk
	mu      sync.Mutex
	secrets map[string]string
}

func (b *paramsSecretsBulk) ReadSecrets(_ context.Context, ids []string) (map[string]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		if v, ok := b.secrets[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

func (b *paramsSecretsBulk) WriteSecret(_ context.Context, value string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.secrets[paramsTestMintedRef] = value
	return paramsTestMintedRef, nil
}

func readParamsFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(agentlessParamsContractDir, name))
	require.NoError(t, err)
	return b
}

// newParamsBulk returns a bulker with the fixture secrets that mints the fixture API key.
func newParamsBulk(t *testing.T) *paramsSecretsBulk {
	t.Helper()
	var secrets map[string]string
	require.NoError(t, json.Unmarshal(readParamsFixture(t, "secrets.json"), &secrets))
	b := &paramsSecretsBulk{MockBulk: ftesting.NewMockBulk(), secrets: secrets}
	b.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(&bulk.APIKey{ID: paramsTestAPIKeyID, Key: paramsTestAPIKey}, nil)
	b.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
	return b
}

// paramsFixtureResponse returns the first action of a contract response fixture,
// and its data.policy as a generic map.
func paramsFixtureResponse(t *testing.T, name string) (map[string]any, map[string]any) {
	t.Helper()
	var resp struct {
		Actions []map[string]any `json:"actions"`
	}
	require.NoError(t, json.Unmarshal(readParamsFixture(t, name), &resp))
	require.Len(t, resp.Actions, 1)
	data, ok := resp.Actions[0]["data"].(map[string]any)
	require.True(t, ok)
	pol, ok := data["policy"].(map[string]any)
	require.True(t, ok)
	return resp.Actions[0], pol
}

// paramsFixtureDoc returns a contract .fleet-policies doc fixture.
func paramsFixtureDoc(t *testing.T, name string) model.Policy {
	t.Helper()
	var p model.Policy
	require.NoError(t, json.Unmarshal(readParamsFixture(t, name), &p))
	return p
}

// policyChangeJSON returns the data.policy of a POLICY_CHANGE action as a generic map.
func policyChangeJSON(t *testing.T, a *Action) map[string]any {
	t.Helper()
	require.Equal(t, POLICYCHANGE, a.Type)
	pc, err := a.Data.AsActionPolicyChange()
	require.NoError(t, err)
	b, err := json.Marshal(pc.Policy)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

func paramsFormat() *CheckinRequestPolicyFormat {
	f := PolicyFormatParams
	return &f
}

func TestValidateCheckinRequestPolicyFormat(t *testing.T) {
	verCon := mustBuildConstraints("8.0.0")
	cfg := &config.Server{}

	validate := func(t *testing.T, body string) (validatedCheckin, error) {
		t.Helper()
		ct, err := NewCheckinT(verCon, cfg, nil, nil, nil, nil, nil, nil)
		require.NoError(t, err)
		req := &http.Request{Body: io.NopCloser(strings.NewReader(body))}
		return ct.validateRequest(testlog.SetLogger(t), httptest.NewRecorder(), req, time.Time{}, &model.Agent{LocalMetadata: json.RawMessage(`{}`)})
	}

	t.Run("absent: compiled policy", func(t *testing.T) {
		v, err := validate(t, `{"status": "online", "message": "Running"}`)
		require.NoError(t, err)
		assert.Nil(t, v.req.PolicyFormat)
	})

	t.Run("contract request fixture: params", func(t *testing.T) {
		v, err := validate(t, string(readParamsFixture(t, "checkin_request_params.json")))
		require.NoError(t, err)
		require.NotNil(t, v.req.PolicyFormat)
		assert.Equal(t, PolicyFormatParams, *v.req.PolicyFormat)
	})

	t.Run("null: same as absent", func(t *testing.T) {
		v, err := validate(t, `{"status": "online", "message": "Running", "policy_format": null}`)
		require.NoError(t, err)
		assert.Nil(t, v.req.PolicyFormat)
	})

	for _, format := range []string{`""`, `"compiled"`, `"PARAMS"`, `"params "`} {
		t.Run("other value "+format, func(t *testing.T) {
			_, err := validate(t, `{"status": "online", "message": "Running", "policy_format": `+format+`}`)
			var bre *BadRequestErr
			require.ErrorAs(t, err, &bre)
			assert.Equal(t, `policy_format must be omitted or set to "params"`, bre.msg)
		})
	}

	t.Run("other type: refused when the body is decoded", func(t *testing.T) {
		_, err := validate(t, `{"status": "online", "message": "Running", "policy_format": 1}`)
		var bre *BadRequestErr
		require.ErrorAs(t, err, &bre)
		assert.Equal(t, "unable to decode checkin request", bre.msg)
	})
}

func TestProcessPolicyParamsFormat(t *testing.T) {
	logger := testlog.SetLogger(t)

	t.Run("contract fixture: params with secrets resolved, minted API key, no inputs", func(t *testing.T) {
		wantAction, wantPolicy := paramsFixtureResponse(t, "checkin_response_params.json")
		bulker := newParamsBulk(t)
		pp, err := policy.NewParsedPolicy(t.Context(), bulker, paramsFixtureDoc(t, "fleet_policy_doc.json"))
		require.NoError(t, err)
		agent := &model.Agent{Id: paramsTestAgentID}

		action, _, err := processPolicy(t.Context(), logger, bulker, agent, pp, true, nil, withPolicyFormat(paramsFormat()))
		require.NoError(t, err)

		got := policyChangeJSON(t, action)
		gotJSON, err := json.Marshal(got)
		require.NoError(t, err)
		wantJSON, err := json.Marshal(wantPolicy)
		require.NoError(t, err)
		assert.JSONEq(t, string(wantJSON), string(gotJSON))
		assert.NotContains(t, got, "inputs")
		assert.NotContains(t, string(gotJSON), "$co.elastic.secret{")

		assert.Equal(t, wantAction["id"], action.Id)
		assert.Equal(t, wantAction["agent_id"], action.AgentId)
		assert.Equal(t, wantAction["type"], string(action.Type))
		assert.Equal(t, wantAction["created_at"], action.CreatedAt)

		// The key is minted and stored.
		bulker.AssertCalled(t, "APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		require.Contains(t, agent.Outputs, "default")
		assert.Equal(t, paramsTestAPIKeyID, agent.Outputs["default"].APIKeyID)
	})

	t.Run("contract fixture with overrides: params passed on as they are", func(t *testing.T) {
		bulker := newParamsBulk(t)
		doc := paramsFixtureDoc(t, "fleet_policy_doc_overrides.json")
		var docParams map[string]any
		require.NoError(t, json.Unmarshal(doc.AgentlessParams, &docParams))
		pp, err := policy.NewParsedPolicy(t.Context(), bulker, doc)
		require.NoError(t, err)

		action, _, err := processPolicy(t.Context(), logger, bulker, &model.Agent{Id: paramsTestAgentID}, pp, true, nil, withPolicyFormat(paramsFormat()))
		require.NoError(t, err)

		got := policyChangeJSON(t, action)
		params, ok := got["agentless_params"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, docParams["overrides"], params["overrides"])
		assert.Equal(t, docParams["condition"], params["condition"])
		assert.NotContains(t, got, "inputs")
	})

	t.Run("doc without params: params form without agentless_params, never the compiled inputs", func(t *testing.T) {
		_, wantPolicy := paramsFixtureResponse(t, "checkin_response_no_params.json")
		bulker := newParamsBulk(t)
		doc := paramsFixtureDoc(t, "fleet_policy_doc.json")
		doc.AgentlessParams = nil
		pp, err := policy.NewParsedPolicy(t.Context(), bulker, doc)
		require.NoError(t, err)
		require.NotEmpty(t, pp.Inputs, "the doc has compiled inputs")

		action, _, err := processPolicy(t.Context(), logger, bulker, &model.Agent{Id: paramsTestAgentID}, pp, true, nil, withPolicyFormat(paramsFormat()))
		require.NoError(t, err)

		got := policyChangeJSON(t, action)
		assert.NotContains(t, got, "inputs")
		assert.NotContains(t, got, "agentless_params")
		assert.NotContains(t, got, "secret_paths", "the secret paths of the compiled inputs are dropped with them")
		gotJSON, err := json.Marshal(got)
		require.NoError(t, err)
		wantJSON, err := json.Marshal(wantPolicy)
		require.NoError(t, err)
		assert.JSONEq(t, string(wantJSON), string(gotJSON))
	})

	t.Run("output secret paths are kept, input secret paths are dropped", func(t *testing.T) {
		bulker := newParamsBulk(t)
		bulker.secrets["fake-secret-id-output-ssl-key-0001"] = "fake-ssl-key"
		doc := paramsFixtureDoc(t, "fleet_policy_doc.json")
		doc.Data.Outputs["default"]["secrets"] = map[string]any{"ssl": map[string]any{"key": map[string]any{"id": "fake-secret-id-output-ssl-key-0001"}}}
		doc.Data.SecretReferences = append(doc.Data.SecretReferences, model.SecretReferencesItems{ID: "fake-secret-id-output-ssl-key-0001"})
		pp, err := policy.NewParsedPolicy(t.Context(), bulker, doc)
		require.NoError(t, err)

		action, _, err := processPolicy(t.Context(), logger, bulker, &model.Agent{Id: paramsTestAgentID}, pp, true, nil, withPolicyFormat(paramsFormat()))
		require.NoError(t, err)
		pc, err := action.Data.AsActionPolicyChange()
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			"outputs.default.ssl.key",
			"agentless_params.vars.access_key_id.value",
			"agentless_params.vars.secret_access_key.value",
		}, pc.Policy.SecretPaths)
	})
}

// TestProcessPolicyCompiledFormatUnchanged checks that a check-in without policy_format
// gets the compiled policy and never the params, and that the params in the doc do not
// change it.
func TestProcessPolicyCompiledFormatUnchanged(t *testing.T) {
	logger := testlog.SetLogger(t)

	// passNilFormat calls processPolicy with withPolicyFormat(nil) instead of no option.
	run := func(t *testing.T, withParams bool, passNilFormat bool) map[string]any {
		t.Helper()
		bulker := newParamsBulk(t)
		doc := paramsFixtureDoc(t, "fleet_policy_doc.json")
		if !withParams {
			doc.AgentlessParams = nil
		}
		pp, err := policy.NewParsedPolicy(t.Context(), bulker, doc)
		require.NoError(t, err)
		agent := &model.Agent{Id: paramsTestAgentID}
		var action *Action
		if passNilFormat {
			action, _, err = processPolicy(t.Context(), logger, bulker, agent, pp, true, nil, withPolicyFormat(nil))
		} else {
			action, _, err = processPolicy(t.Context(), logger, bulker, agent, pp, true, nil)
		}
		require.NoError(t, err)
		return policyChangeJSON(t, action)
	}

	withParams := run(t, true, false)
	assert.NotContains(t, withParams, "agentless_params")
	assert.Contains(t, withParams, "inputs")
	assert.Contains(t, withParams["secret_paths"], "inputs.0.streams.0.access_key_id")

	assert.Equal(t, run(t, false, false), withParams, "params in the doc do not change the compiled policy")
	assert.Equal(t, run(t, true, true), withParams, "a nil format is the compiled policy")
}

// otelSections are the OTel sections Kibana writes into the policy data from the
// otelcol inputs of a package. The secret in the receiver is a fake.
const otelSections = `{
	"receivers": {"awss3/0": {"queue_url": "https://sqs.fake.example/000000000000/fake", "secret_key": "$co.elastic.secret{fake-secret-id-otel-0001}"}},
	"processors": {"batch/0": {"timeout": "1s"}},
	"connectors": {"forward/0": {}},
	"extensions": {"health_check/0": {"endpoint": "localhost:13133"}},
	"exporters": {"elasticsearch/default": {"endpoints": ["https://fake.example:443"]}},
	"service": {"extensions": ["health_check/0"], "pipelines": {"logs/0": {"receivers": ["awss3/0"], "processors": ["batch/0"], "exporters": ["elasticsearch/default"]}}}
}`

var otelSectionNames = []string{"receivers", "processors", "connectors", "extensions", "exporters", "service"}

// TestProcessPolicyParamsFormatOTelSections checks that the params form has none of
// the OTel sections, and that a check-in without policy_format still gets them.
func TestProcessPolicyParamsFormatOTelSections(t *testing.T) {
	logger := testlog.SetLogger(t)

	run := func(t *testing.T, opts ...processPolicyOpt) map[string]any {
		t.Helper()
		bulker := newParamsBulk(t)
		bulker.secrets["fake-secret-id-otel-0001"] = "fake-otel-secret"
		doc := paramsFixtureDoc(t, "fleet_policy_doc.json")
		require.NoError(t, json.Unmarshal([]byte(otelSections), doc.Data))
		doc.Data.SecretReferences = append(doc.Data.SecretReferences, model.SecretReferencesItems{ID: "fake-secret-id-otel-0001"})
		pp, err := policy.NewParsedPolicy(t.Context(), bulker, doc)
		require.NoError(t, err)
		action, _, err := processPolicy(t.Context(), logger, bulker, &model.Agent{Id: paramsTestAgentID}, pp, true, nil, opts...)
		require.NoError(t, err)
		return policyChangeJSON(t, action)
	}

	t.Run("params: no OTel sections and no secret paths under them", func(t *testing.T) {
		got := run(t, withPolicyFormat(paramsFormat()))
		body, err := json.Marshal(map[string]any{"actions": []any{map[string]any{
			"id": "fake-action-id", "type": string(POLICYCHANGE), "data": map[string]any{"policy": got},
		}}})
		require.NoError(t, err)
		assert.Empty(t, newParamsResponseSchema(t).check(t, body), "matches the contract response schema")
		for _, name := range otelSectionNames {
			assert.NotContains(t, got, name)
		}
		assert.NotContains(t, got, "inputs")
		assert.Contains(t, got, "agentless_params")
		assert.ElementsMatch(t, []any{
			"agentless_params.vars.access_key_id.value",
			"agentless_params.vars.secret_access_key.value",
		}, got["secret_paths"])
	})

	t.Run("no format: OTel sections kept", func(t *testing.T) {
		got := run(t)
		var want map[string]any
		require.NoError(t, json.Unmarshal([]byte(otelSections), &want))
		// The secret is resolved and the exporter gets the API key of its output,
		// as for every compiled policy.
		asMap(t, asMap(t, want["receivers"])["awss3/0"])["secret_key"] = "fake-otel-secret"
		exporter := asMap(t, asMap(t, got["exporters"])["elasticsearch/default"])
		assert.NotEmpty(t, exporter["api_key"])
		asMap(t, asMap(t, want["exporters"])["elasticsearch/default"])["api_key"] = exporter["api_key"]
		for _, name := range otelSectionNames {
			assert.Equal(t, want[name], got[name], name)
		}
		assert.Contains(t, got, "inputs")
		assert.NotContains(t, got, "agentless_params")
		assert.Contains(t, got["secret_paths"], "receivers.awss3/0.secret_key")
	})
}

// paramsPolicySub is a policy subscription that delivers one parsed policy.
type paramsPolicySub struct {
	ch chan *policy.ParsedPolicy
}

func (s *paramsPolicySub) Output() <-chan *policy.ParsedPolicy { return s.ch }

// TestCheckinParamsFormatProcessRequest runs whole check-ins through ProcessRequest,
// with the contract request body, and checks the POLICY_CHANGE in the response body.
func TestCheckinParamsFormatProcessRequest(t *testing.T) {
	verCon := mustBuildConstraints("8.0.0")

	checkin := func(t *testing.T, body string, withParams bool) (map[string]any, []byte) {
		t.Helper()
		bulker := newParamsBulk(t)
		bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
		doc := paramsFixtureDoc(t, "fleet_policy_doc.json")
		if !withParams {
			doc.AgentlessParams = nil
		}
		pp, err := policy.NewParsedPolicy(t.Context(), bulker, doc)
		require.NoError(t, err)

		sub := &paramsPolicySub{ch: make(chan *policy.ParsedPolicy, 1)}
		sub.ch <- pp.Clone()
		pm := &mockPolicyMonitor{}
		pm.On("GetPolicy", mock.Anything, mock.Anything).Return(nil, nil)
		pm.On("LatestRev", mock.Anything, mock.Anything).Return(int64(3))
		pm.On("Subscribe", paramsTestAgentID, doc.PolicyID, mock.Anything).Return(sub, nil)
		pm.On("Unsubscribe", sub).Return(nil)
		gcp := mockmonitor.NewMockMonitor()
		gcp.On("GetCheckpoint").Return(sqn.SeqNo{})

		cfg := &config.Server{Timeouts: config.ServerTimeouts{
			CheckinLongPoll:  time.Minute,
			CheckinTimestamp: time.Minute,
			CheckinMaxPoll:   time.Hour,
		}}
		ct, err := NewCheckinT(verCon, cfg, nil, checkinbulk.NewBulk(nil), pm, gcp, action.NewDispatcher(nil, 0, 0, bulker), bulker)
		require.NoError(t, err)

		agent := &model.Agent{
			Id:            paramsTestAgentID,
			Agent:         &model.AgentMetadata{ID: paramsTestAgentID},
			PolicyID:      doc.PolicyID,
			AgentPolicyID: doc.PolicyID,
			LocalMetadata: json.RawMessage(`{}`),
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/fleet/agents/"+paramsTestAgentID+"/checkin", strings.NewReader(body))
		wr := httptest.NewRecorder()
		require.NoError(t, ct.ProcessRequest(testlog.SetLogger(t), wr, req, time.Now(), agent, ""))
		require.Equal(t, http.StatusOK, wr.Code)

		var resp CheckinResponse
		require.NoError(t, json.Unmarshal(wr.Body.Bytes(), &resp))
		require.Len(t, resp.Actions, 1)
		return policyChangeJSON(t, &resp.Actions[0]), wr.Body.Bytes()
	}

	t.Run("contract request: params, no inputs", func(t *testing.T) {
		_, respBody := checkin(t, string(readParamsFixture(t, "checkin_request_params.json")), true)
		assert.Empty(t, newParamsResponseSchema(t).check(t, respBody), "the response body matches the contract response schema")
		assertFirstActionIsFixture(t, "checkin_response_params.json", respBody)
	})

	t.Run("contract request, doc without params: no params, no inputs", func(t *testing.T) {
		got, respBody := checkin(t, string(readParamsFixture(t, "checkin_request_params.json")), false)
		// The schema requires agentless_params: a client refuses this response.
		assert.Equal(t, []string{`$.actions[0].data.policy: missing "agentless_params"`}, newParamsResponseSchema(t).check(t, respBody))
		assertFirstActionIsFixture(t, "checkin_response_no_params.json", respBody)
		assert.NotContains(t, got, "inputs")
		assert.NotContains(t, got, "agentless_params")
		assert.Contains(t, got, "outputs")
	})

	t.Run("no policy_format: compiled policy, no params", func(t *testing.T) {
		body := strings.Replace(string(readParamsFixture(t, "checkin_request_params.json")), `"policy_format": "params"`, `"ignored": true`, 1)
		require.NotContains(t, body, "policy_format")
		got, _ := checkin(t, body, true)
		assert.Contains(t, got, "inputs")
		assert.NotContains(t, got, "agentless_params")
	})
}

// assertFirstActionIsFixture compares the first action of a check-in response body,
// every field included, with the first action of a contract response fixture.
func assertFirstActionIsFixture(t *testing.T, fixture string, body []byte) {
	t.Helper()
	first := func(b []byte) string {
		var resp struct {
			Actions []json.RawMessage `json:"actions"`
		}
		require.NoError(t, json.Unmarshal(b, &resp))
		require.NotEmpty(t, resp.Actions)
		return string(resp.Actions[0])
	}
	assert.JSONEq(t, first(readParamsFixture(t, fixture)), first(body))
}

// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package policy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
)

const agentlessParamsContractDir = "../api/testdata/agentless_params"

// secretsBulk serves secret values from a fixed map.
type secretsBulk struct {
	*ftesting.MockBulk
	secrets map[string]string
}

func (b *secretsBulk) ReadSecrets(_ context.Context, ids []string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		if v, ok := b.secrets[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

func readAgentlessParamsFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(agentlessParamsContractDir, name))
	require.NoError(t, err)
	return b
}

func agentlessParamsBulk(t *testing.T) *secretsBulk {
	t.Helper()
	var secrets map[string]string
	require.NoError(t, json.Unmarshal(readAgentlessParamsFixture(t, "secrets.json"), &secrets))
	return &secretsBulk{MockBulk: ftesting.NewMockBulk(), secrets: secrets}
}

func agentlessParamsDoc(t *testing.T, name string) model.Policy {
	t.Helper()
	var p model.Policy
	require.NoError(t, json.Unmarshal(readAgentlessParamsFixture(t, name), &p))
	return p
}

func TestNewParsedPolicyAgentlessParams(t *testing.T) {
	t.Run("contract doc: params resolved, compiled policy unchanged", func(t *testing.T) {
		bulker := agentlessParamsBulk(t)
		withParams := agentlessParamsDoc(t, "fleet_policy_doc.json")
		require.NotEmpty(t, withParams.AgentlessParams)

		pp, err := NewParsedPolicy(t.Context(), bulker, withParams)
		require.NoError(t, err)

		assert.NotContains(t, string(pp.AgentlessParams), "$co.elastic.secret{")
		assert.Contains(t, string(pp.AgentlessParams), `"fake-access-key-id"`)
		assert.Contains(t, string(pp.AgentlessParams), `"fake-secret-access-key"`)
		assert.ElementsMatch(t, []string{
			"agentless_params.vars.access_key_id.value",
			"agentless_params.vars.secret_access_key.value",
		}, pp.AgentlessParamsSecretKeys)
		assert.NotContains(t, pp.SecretKeys, "agentless_params.vars.access_key_id.value",
			"params paths are kept apart from the paths of the compiled policy")

		// The same doc without params parses to the same compiled policy.
		withoutParams := agentlessParamsDoc(t, "fleet_policy_doc.json")
		withoutParams.AgentlessParams = nil
		ppWithout, err := NewParsedPolicy(t.Context(), bulker, withoutParams)
		require.NoError(t, err)
		assert.Nil(t, ppWithout.AgentlessParams)
		assert.Empty(t, ppWithout.AgentlessParamsSecretKeys)
		assert.Equal(t, ppWithout.Inputs, pp.Inputs)
		assert.ElementsMatch(t, ppWithout.SecretKeys, pp.SecretKeys)
		assert.Equal(t, ppWithout.Policy.Data, pp.Policy.Data)
	})

	t.Run("doc with overrides, conditions and config: copied as they are", func(t *testing.T) {
		doc := agentlessParamsDoc(t, "fleet_policy_doc_overrides.json")
		pp, err := NewParsedPolicy(t.Context(), agentlessParamsBulk(t), doc)
		require.NoError(t, err)

		var params map[string]any
		require.NoError(t, json.Unmarshal(pp.AgentlessParams, &params))
		assert.Contains(t, params, "overrides")
		assert.Contains(t, params, "condition")
		inputs, ok := params["inputs"].([]any)
		require.True(t, ok)
		input, ok := inputs[0].(map[string]any)
		require.True(t, ok)
		assert.Contains(t, input, "config")
		assert.NotContains(t, string(pp.AgentlessParams), "$co.elastic.secret{")
	})

	t.Run("null params are absent", func(t *testing.T) {
		doc := agentlessParamsDoc(t, "fleet_policy_doc.json")
		doc.AgentlessParams = json.RawMessage(`null`)
		pp, err := NewParsedPolicy(t.Context(), agentlessParamsBulk(t), doc)
		require.NoError(t, err)
		assert.Nil(t, pp.AgentlessParams)
	})

	t.Run("secret missing from .fleet-secrets: placeholder kept", func(t *testing.T) {
		bulker := agentlessParamsBulk(t)
		delete(bulker.secrets, "fake-secret-id-access-key-id-0001")
		pp, err := NewParsedPolicy(t.Context(), bulker, agentlessParamsDoc(t, "fleet_policy_doc.json"))
		require.NoError(t, err)
		assert.Contains(t, string(pp.AgentlessParams), "$co.elastic.secret{fake-secret-id-access-key-id-0001}")
		assert.Equal(t, []string{"agentless_params.vars.secret_access_key.value"}, pp.AgentlessParamsSecretKeys)
	})

	t.Run("params that cannot be processed are dropped, the policy is parsed", func(t *testing.T) {
		doc := agentlessParamsDoc(t, "fleet_policy_doc.json")
		doc.AgentlessParams = json.RawMessage(`{"vars":`)
		pp, err := NewParsedPolicy(t.Context(), agentlessParamsBulk(t), doc)
		require.NoError(t, err)
		assert.Nil(t, pp.AgentlessParams)
		assert.Nil(t, pp.AgentlessParamsSecretKeys)
		assert.NotEmpty(t, pp.Inputs)
	})

	t.Run("clone keeps the params", func(t *testing.T) {
		pp, err := NewParsedPolicy(t.Context(), agentlessParamsBulk(t), agentlessParamsDoc(t, "fleet_policy_doc.json"))
		require.NoError(t, err)
		clone := pp.Clone()
		assert.Equal(t, pp.AgentlessParams, clone.AgentlessParams)
		assert.Equal(t, pp.AgentlessParamsSecretKeys, clone.AgentlessParamsSecretKeys)
	})
}

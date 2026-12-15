// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package secret

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const contractDir = "../api/testdata/agentless_params"

func readContractFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(contractDir, name))
	require.NoError(t, err)
	return b
}

func TestProcessParamsSecrets(t *testing.T) {
	secrets := map[string]string{
		"id-a": "value-a",
		"id-b": "value-b",
	}

	tests := []struct {
		name     string
		params   string
		expected string
		keys     []string
	}{
		{
			name:     "var record at package level",
			params:   `{"vars": {"key": {"type": "password", "value": "$co.elastic.secret{id-a}"}}}`,
			expected: `{"vars": {"key": {"type": "password", "value": "value-a"}}}`,
			keys:     []string{"vars.key.value"},
		},
		{
			name:     "var records inside input and stream lists",
			params:   `{"inputs": [{"vars": {"k": {"value": "$co.elastic.secret{id-a}"}}, "streams": [{"vars": {"k": {"type": "text", "value": "$co.elastic.secret{id-b}"}}}]}]}`,
			expected: `{"inputs": [{"vars": {"k": {"value": "value-a"}}, "streams": [{"vars": {"k": {"type": "text", "value": "value-b"}}}]}]}`,
			keys:     []string{"inputs.0.vars.k.value", "inputs.0.streams.0.vars.k.value"},
		},
		{
			name:     "multi var: list of placeholders",
			params:   `{"vars": {"k": {"type": "password", "value": ["$co.elastic.secret{id-a}", "$co.elastic.secret{id-b}"]}}}`,
			expected: `{"vars": {"k": {"type": "password", "value": ["value-a", "value-b"]}}}`,
			keys:     []string{"vars.k.value.0", "vars.k.value.1"},
		},
		{
			name:     "placeholder inside a longer string",
			params:   `{"vars": {"k": {"value": "user:$co.elastic.secret{id-a}@host"}}}`,
			expected: `{"vars": {"k": {"value": "user:value-a@host"}}}`,
			keys:     []string{"vars.k.value"},
		},
		{
			name:     "unknown ID stays as it is",
			params:   `{"vars": {"k": {"value": "$co.elastic.secret{id-unknown}"}}}`,
			expected: `{"vars": {"k": {"value": "$co.elastic.secret{id-unknown}"}}}`,
		},
		{
			name:     "keys are not replaced",
			params:   `{"vars": {"$co.elastic.secret{id-a}": {"value": "x"}}}`,
			expected: `{"vars": {"$co.elastic.secret{id-a}": {"value": "x"}}}`,
		},
		{
			name:     "a var named secrets is kept",
			params:   `{"vars": {"secrets": {"value": {"id": "id-a"}}, "k": {"value": "$co.elastic.secret{id-a}"}}}`,
			expected: `{"vars": {"secrets": {"value": {"id": "id-a"}}, "k": {"value": "value-a"}}}`,
			keys:     []string{"vars.k.value"},
		},
		{
			name:     "config, condition and overrides are replaced too",
			params:   `{"condition": "$co.elastic.secret{id-a}", "overrides": {"x": "$co.elastic.secret{id-b}"}}`,
			expected: `{"condition": "value-a", "overrides": {"x": "value-b"}}`,
			keys:     []string{"condition", "overrides.x"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, keys, err := ProcessParamsSecrets(json.RawMessage(tc.params), secrets)
			require.NoError(t, err)
			assert.JSONEq(t, tc.expected, string(out))
			assert.ElementsMatch(t, tc.keys, keys)
		})
	}

	t.Run("numbers keep their exact text", func(t *testing.T) {
		out, _, err := ProcessParamsSecrets(json.RawMessage(`{"a": 1000000, "b": 1.50, "c": 12345678901234567890, "k": "$co.elastic.secret{id-a}"}`), secrets)
		require.NoError(t, err)
		assert.Contains(t, string(out), `"a":1000000`)
		assert.Contains(t, string(out), `"b":1.50`)
		assert.Contains(t, string(out), `"c":12345678901234567890`)
	})

	t.Run("HTML characters are not escaped", func(t *testing.T) {
		out, _, err := ProcessParamsSecrets(json.RawMessage(`{"q": "a&b<c>", "k": "$co.elastic.secret{id-a}"}`), secrets)
		require.NoError(t, err)
		assert.Equal(t, `{"k":"value-a","q":"a&b<c>"}`, string(out))
	})

	t.Run("a placeholder after an unknown ID in the same string stays", func(t *testing.T) {
		params := `{"k": "$co.elastic.secret{id-unknown} $co.elastic.secret{id-a}"}`
		out, keys, err := ProcessParamsSecrets(json.RawMessage(params), secrets)
		require.NoError(t, err)
		assert.JSONEq(t, params, string(out))
		assert.Empty(t, keys)
	})

	t.Run("not an object is returned unchanged", func(t *testing.T) {
		for _, params := range []string{`[]`, `"$co.elastic.secret{id-a}"`, `5`, `null`} {
			out, keys, err := ProcessParamsSecrets(json.RawMessage(params), secrets)
			require.NoError(t, err, params)
			assert.Equal(t, params, string(out))
			assert.Empty(t, keys)
		}
	})

	t.Run("no secret values: unchanged", func(t *testing.T) {
		params := `{"vars": {"k": {"value": "$co.elastic.secret{id-a}"}}}`
		out, keys, err := ProcessParamsSecrets(json.RawMessage(params), nil)
		require.NoError(t, err)
		assert.Equal(t, params, string(out))
		assert.Empty(t, keys)
	})

	t.Run("broken JSON is an error", func(t *testing.T) {
		_, _, err := ProcessParamsSecrets(json.RawMessage(`{"vars":`), secrets)
		require.Error(t, err)
	})
}

// TestProcessParamsSecretsContractFixture checks that the params of the contract doc
// fixture, with the fixture secrets, give the params of the contract response fixture.
func TestProcessParamsSecretsContractFixture(t *testing.T) {
	var doc struct {
		AgentlessParams json.RawMessage `json:"agentless_params"`
	}
	require.NoError(t, json.Unmarshal(readContractFixture(t, "fleet_policy_doc.json"), &doc))
	var secrets map[string]string
	require.NoError(t, json.Unmarshal(readContractFixture(t, "secrets.json"), &secrets))
	var resp struct {
		Actions []struct {
			Data struct {
				Policy struct {
					AgentlessParams json.RawMessage `json:"agentless_params"`
					SecretPaths     []string        `json:"secret_paths"`
				} `json:"policy"`
			} `json:"data"`
		} `json:"actions"`
	}
	require.NoError(t, json.Unmarshal(readContractFixture(t, "checkin_response_params.json"), &resp))
	require.Len(t, resp.Actions, 1)
	want := resp.Actions[0].Data.Policy

	out, keys, err := ProcessParamsSecrets(doc.AgentlessParams, secrets)
	require.NoError(t, err)
	assert.JSONEq(t, string(want.AgentlessParams), string(out))

	paths := make([]string, 0, len(keys))
	for _, k := range keys {
		paths = append(paths, "agentless_params."+k)
	}
	assert.ElementsMatch(t, want.SecretPaths, paths)
	assert.NotContains(t, string(out), "$co.elastic.secret{")
}

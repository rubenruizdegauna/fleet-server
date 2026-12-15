// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// paramsSchemaExternalRef is the one reference of the response schema to another
// file. The value is only required to be present: the checker does not follow it.
const paramsSchemaExternalRef = "agentless_params.schema.json"

// paramsSchemaAnnotations are keywords that do not constrain a value.
var paramsSchemaAnnotations = []string{"$schema", "title", "description", "$defs"}

// schemaChecker checks a JSON value against the contract response schema. It knows
// only the keywords that schema uses, and fails on any other keyword, so a schema
// change it does not understand cannot pass unnoticed.
type schemaChecker struct {
	root map[string]any
}

func newParamsResponseSchema(t *testing.T) *schemaChecker {
	t.Helper()
	var root map[string]any
	require.NoError(t, json.Unmarshal(readParamsFixture(t, "checkin_response.schema.json"), &root))
	return &schemaChecker{root: root}
}

// check returns the schema violations of v, one per line, empty when v matches.
func (c *schemaChecker) check(t *testing.T, body []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	require.NoError(t, dec.Decode(&v))
	var errs []string
	c.value(t, "$", c.root, v, &errs)
	return errs
}

func (c *schemaChecker) value(t *testing.T, path string, schema any, v any, errs *[]string) {
	t.Helper()
	fail := func(format string, args ...any) {
		*errs = append(*errs, path+": "+fmt.Sprintf(format, args...))
	}
	switch s := schema.(type) {
	case bool:
		if !s {
			fail("not allowed")
		}
		return
	}
	s := asMap(t, schema)

	if ref, ok := s["$ref"].(string); ok {
		if ref == paramsSchemaExternalRef {
			return
		}
		name, found := strings.CutPrefix(ref, "#/$defs/")
		require.True(t, found, "%s: unknown $ref %q", path, ref)
		defs, _ := c.root["$defs"].(map[string]any)
		def, found := defs[name]
		require.True(t, found, "%s: unknown $ref %q", path, ref)
		c.value(t, path, def, v, errs)
	}

	for key, kv := range s {
		switch key {
		case "$ref", "properties", "additionalProperties", "items", "then":
			// Handled below, with their siblings.
		case "type":
			var types []string
			switch tv := kv.(type) {
			case string:
				types = []string{tv}
			case []any:
				for _, x := range tv {
					types = append(types, schemaString(t, x))
				}
			}
			isNumber := jsonType(v) == "integer" && slices.Contains(types, "number")
			if !slices.Contains(types, jsonType(v)) && !isNumber {
				fail("type %s, want %v", jsonType(v), types)
			}
		case "required":
			m, ok := v.(map[string]any)
			if !ok {
				continue
			}
			required, ok := kv.([]any)
			require.True(t, ok)
			for _, r := range required {
				if _, found := m[schemaString(t, r)]; !found {
					fail("missing %q", r)
				}
			}
		case "const":
			if v != kv {
				fail("%v, want %v", v, kv)
			}
		case "minLength":
			if str, ok := v.(string); ok && float64(len(str)) < schemaNumber(t, kv) {
				fail("shorter than %v", kv)
			}
		case "minimum":
			if n, ok := v.(json.Number); ok {
				f, err := n.Float64()
				require.NoError(t, err)
				if f < schemaNumber(t, kv) {
					fail("less than %v", kv)
				}
			}
		case "minItems", "maxItems":
			a, ok := v.([]any)
			if !ok {
				continue
			}
			limit := int(schemaNumber(t, kv))
			if (key == "minItems" && len(a) < limit) || (key == "maxItems" && len(a) > limit) {
				fail("%d items, %s %d", len(a), key, limit)
			}
		case "minProperties":
			if m, ok := v.(map[string]any); ok && len(m) < int(schemaNumber(t, kv)) {
				fail("fewer than %v properties", kv)
			}
		case "if":
			var ifErrs []string
			c.value(t, path, kv, v, &ifErrs)
			if then, ok := s["then"]; ok && len(ifErrs) == 0 {
				c.value(t, path, then, v, errs)
			}
		default:
			require.Contains(t, paramsSchemaAnnotations, key, "%s: schema keyword %q is not supported by this checker", path, key)
		}
	}

	if m, ok := v.(map[string]any); ok {
		props, _ := s["properties"].(map[string]any)
		for name, pv := range m {
			if ps, found := props[name]; found {
				c.value(t, path+"."+name, ps, pv, errs)
			} else if ap, found := s["additionalProperties"]; found {
				c.value(t, path+"."+name, ap, pv, errs)
			}
		}
	}
	if a, ok := v.([]any); ok {
		if items, found := s["items"]; found {
			for i, iv := range a {
				c.value(t, fmt.Sprintf("%s[%d]", path, i), items, iv, errs)
			}
		}
	}
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	case json.Number:
		if _, err := x.Int64(); err == nil {
			return "integer"
		}
		return "number"
	}
	return fmt.Sprintf("%T", v)
}

// TestParamsResponseSchemaChecker checks the schema checker on the contract fixtures:
// the params response matches, and responses a client must refuse do not.
func TestParamsResponseSchemaChecker(t *testing.T) {
	schema := newParamsResponseSchema(t)

	assert.Empty(t, schema.check(t, readParamsFixture(t, "checkin_response_params.json")))
	// The schema does not look for unresolved secrets.
	assert.Empty(t, schema.check(t, readParamsFixture(t, "checkin_response_unresolved_secret.json")))
	for _, name := range []string{"checkin_response_compiled.json", "checkin_response_both.json", "checkin_response_otel.json", "checkin_response_no_params.json"} {
		assert.NotEmpty(t, schema.check(t, readParamsFixture(t, name)), name)
	}

	refused := map[string]func(t *testing.T, policy map[string]any){
		"no agentless_params": func(_ *testing.T, p map[string]any) { delete(p, "agentless_params") },
		"compiled inputs":     func(_ *testing.T, p map[string]any) { p["inputs"] = []any{map[string]any{"type": "aws-s3"}} },
		"no API key": func(t *testing.T, p map[string]any) {
			delete(asMap(t, asMap(t, p["outputs"])["default"]), "api_key")
		},
	}
	for _, name := range otelSectionNames {
		refused["OTel section "+name] = func(_ *testing.T, p map[string]any) { p[name] = map[string]any{} }
	}
	for name, change := range refused {
		t.Run(name, func(t *testing.T) {
			var resp map[string]any
			require.NoError(t, json.Unmarshal(readParamsFixture(t, "checkin_response_params.json"), &resp))
			change(t, fixturePolicy(t, resp))
			body, err := json.Marshal(resp)
			require.NoError(t, err)
			assert.NotEmpty(t, schema.check(t, body))
		})
	}

	t.Run("inputs null or empty", func(t *testing.T) {
		for _, inputs := range []any{nil, []any{}} {
			var resp map[string]any
			require.NoError(t, json.Unmarshal(readParamsFixture(t, "checkin_response_params.json"), &resp))
			fixturePolicy(t, resp)["inputs"] = inputs
			body, err := json.Marshal(resp)
			require.NoError(t, err)
			assert.Empty(t, schema.check(t, body), "inputs %v", inputs)
		}
	})
}

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	require.True(t, ok, "not an object: %T", v)
	return m
}

// fixturePolicy returns data.policy of the first action of a decoded response.
func fixturePolicy(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	actions, ok := resp["actions"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, actions)
	return asMap(t, asMap(t, asMap(t, actions[0])["data"])["policy"])
}

func schemaString(t *testing.T, v any) string {
	t.Helper()
	str, ok := v.(string)
	require.True(t, ok, "not a string: %T", v)
	return str
}

func schemaNumber(t *testing.T, v any) float64 {
	t.Helper()
	f, ok := v.(float64)
	require.True(t, ok, "not a number: %T", v)
	return f
}

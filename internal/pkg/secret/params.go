// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// ProcessParamsSecrets replaces the inline secret placeholders ($co.elastic.secret{<id>})
// in the agentless params of a policy and returns the resulting params with the
// dot paths of the replaced values.
//
// Placeholders are replaced in every string value, at any depth, inside maps and
// lists. A placeholder whose ID is not in secretValues stays as it is, and so does
// every placeholder after it in the same string. Keys are never replaced.
//
// When a placeholder was replaced, the params are encoded again: numbers keep their
// original text and HTML characters are not escaped, but object keys come out sorted
// and white space is removed. Otherwise the params are returned as they are.
//
// The path format of secret references (a "secrets" map) is not applied: params
// never use it, and it would remove any var named "secrets".
//
// Params that are not a JSON object are returned unchanged with no paths.
func ProcessParamsSecrets(params json.RawMessage, secretValues map[string]string) (json.RawMessage, []string, error) {
	if len(secretValues) == 0 {
		return params, nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return nil, nil, fmt.Errorf("decode agentless params: %w", err)
	}
	m, ok := decoded.(map[string]any)
	if !ok {
		return params, nil, nil
	}

	replaced, keys := replaceInlineSecretRefsInMap(m, secretValues)
	if len(keys) == 0 {
		return params, nil, nil
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(replaced); err != nil {
		return nil, nil, fmt.Errorf("encode agentless params: %w", err)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), keys, nil
}

package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func codexSearchFixture(t *testing.T) {
	t.Helper()
	withTempHome(t)
	runOK(t, "init")
	path := filepath.Join(t.TempDir(), "response.jsonl")
	line := `{"type":"response_item","timestamp":"2026-07-02T00:00:00Z","payload":{"type":"function_call","name":"exec_command","call_id":"fixture-call","arguments":"fixture-private-arguments"}}` + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	runOK(t, "import", "codex", path)

	// Simulate an archived adapter record from before provenance envelopes.
	db := openTestDB(t)
	defer db.Close()
	if _, err := db.Exec(`update items set metadata_json = json_remove(metadata_json, '$.provenance')`); err != nil {
		t.Fatal(err)
	}
}

func searchFixtureSurfaces(t *testing.T, query string, limit int, reference string) map[string]map[string]any {
	t.Helper()
	cliArgs := []string{"search", query, "--limit", strconv.Itoa(limit), "--json"}
	mcpArgs := map[string]any{"query": query, "limit": limit}
	if reference != "" {
		cliArgs = append(cliArgs, "--code-reference", reference)
		var ref map[string]any
		if err := json.Unmarshal([]byte(reference), &ref); err != nil {
			t.Fatal(err)
		}
		mcpArgs["code_reference"] = ref
	}
	mcp, err := callSearchFixtureTool("search_evidence", mcpArgs)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]map[string]any{"cli": runJSON(t, cliArgs...), "mcp": mcpTextPayload(t, mcp)}
}

func callSearchFixtureTool(name string, args map[string]any) (map[string]any, error) {
	request, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	return callMCPTool(request)
}

func TestRankedSearchUntrustedHints(t *testing.T) {
	codexSearchFixture(t)

	cases := []struct {
		name, metadata, trust string
		corrupt               bool
		want                  map[string]any
	}{
		{"patch", `{"payload_type":"custom_tool_call","name":"apply_patch","file_path":"fixtures/private-draft.txt","source_file":"private-draft.txt","arguments":"fixture-private-arguments","call_id":"fixture-private-id"}`, "unknown", false, map[string]any{"tool_kind": "file_edit", "payload_kind": "tool_call"}},
		{"message", `{"payload_type":"message","name":"fixtures/private-draft.txt"}`, "unknown", false, map[string]any{"payload_kind": "message"}},
		{"function-output", `{"payload_type":"function_call_output"}`, "unknown", false, map[string]any{"payload_kind": "tool_result"}},
		{"custom-output", `{"payload_type":"custom_tool_call_output"}`, "unknown", false, map[string]any{"payload_kind": "tool_result"}},
		{"change", `{"payload_type":"file_change","name":["exec_command"]}`, "unknown", false, map[string]any{"payload_kind": "file_change"}},
		{"reasoning", `{"payload_type":"reasoning"}`, "unknown", false, map[string]any{"payload_kind": "reasoning"}},
		{"tool-only", `{"payload_type":42,"name":"exec_command"}`, "unknown", false, map[string]any{"tool_kind": "shell"}},
		{"arbitrary", `{"payload_type":"fixture-private-type","name":"fixtures/private-draft.txt","text":"fixture-private-body","identifier":"fixture-private-id"}`, "unknown", false, nil},
		{"wrong-types", `{"payload_type":{"value":"message"},"name":true}`, "unknown", false, nil},
		{"non-exact", `{"payload_type":"Reasoning","name":"exec_command "}`, "unknown", false, nil},
		{"malformed", `{"payload_type":"message"`, "", false, nil},
		{"malformed-provenance", `{"payload_type":"message","provenance":{"schema":"unsupported"}}`, "", false, nil},
		{"quarantine", `{"payload_type":"message","name":"exec_command"}`, "quarantined", false, nil},
		{"corrupt", `{"payload_type":"message","name":"exec_command"}`, "unknown", true, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			query := "rankedhintfixture " + tc.name
			id := insertHintFixture(t, query, tc.metadata, tc.trust)
			if tc.corrupt {
				forgeItemContentHash(t, id, forgedContentDigest)
			}
			for surface, payload := range searchFixtureSurfaces(t, query, 20, "") {
				assertHintHit(t, surface, payload, id, tc.want, tc.corrupt)
			}
		})
	}
	for surface, payload := range searchFixtureSurfaces(t, "fixture-call", 20, "") {
		hits := payload["results"].([]any)
		if len(hits) != 1 {
			t.Fatalf("%s native fixture hit count = %d, want 1", surface, len(hits))
		}
		id := hits[0].(map[string]any)["id"].(string)
		assertHintHit(t, surface, payload, id, map[string]any{"tool_kind": "shell", "payload_kind": "tool_call"}, false)
	}
}

func assertHintHit(t *testing.T, surface string, payload map[string]any, id string, want map[string]any, corrupt bool) {
	t.Helper()
	for _, value := range payload["results"].([]any) {
		hit := value.(map[string]any)
		if hit["id"] != id {
			continue
		}
		hint, hasHint := hit["untrusted_hint"]
		if hasHint != (want != nil) || (hasHint && !reflect.DeepEqual(hint, want)) {
			t.Errorf("%s hint differs from allowed enum fields", surface)
		}
		if hit["snippet"] != "" || hit["integrity_mismatch"] != corrupt {
			t.Errorf("%s changed snippet eligibility or the mismatch flag", surface)
		}
		raw, err := json.Marshal(hit)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"private-draft.txt", "fixture-private-arguments", "fixture-private-id", "fixture-private-type", "fixture-private-body"} {
			if strings.Contains(string(raw), marker) {
				t.Errorf("%s exposed a private fixture field", surface)
			}
		}
		return
	}
	t.Fatalf("%s omitted the ranked fixture hit", surface)
}

// insertHintFixture assigns controlled adapter metadata to the legacy and
// digested item forms. SQL also lets the tests represent damaged archive rows.
func insertHintFixture(t *testing.T, body, metadata, trust string) string {
	t.Helper()
	var id string
	if trust == "" {
		id = insertLegacyIntegrityItem(t, body)
	} else {
		id = insertCleanIntegrityItem(t, body, trust, "clean")
	}
	db := openTestDB(t)
	defer db.Close()
	if trust != "" {
		if err := db.QueryRow(`select json_patch(metadata_json, ?) from items where id = ?`, metadata, id).Scan(&metadata); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`update items set metadata_json = ? where id = ?`, metadata, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`update sources set kind = 'codex' where id = 'integrity-src'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`update item_fts set source_kind = 'codex' where item_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRankedSearchEncryptedReasoningScope(t *testing.T) {
	withTempHome(t)
	runOK(t, "init")
	const query = "rankedrefillfixture"
	removed := insertHintFixture(t, strings.Repeat(query+" ", 12), `{"event_type":"response_item","payload_type":"reasoning","encrypted":true}`, "")
	metadata := []string{
		`{"event_type":"response_item","payload_type":"reasoning","encrypted":"true"}`,
		`{"event_type":"response_item","payload_type":"reasoning","encrypted":1}`,
		`{"event_type":"response_item","payload_type":"reasoning","encrypted":false}`,
		`{"event_type":"response_item","payload_type":"reasoning","encrypted":{"value":true}}`,
		`{"event_type":"response_item","payload_type":"reasoning"}`,
		`{"event_type":"response_item","payload_type":"message","encrypted":true}`,
		`{"event_type":"event_msg","payload_type":"reasoning","encrypted":true}`,
		`{"event_type":"response_item","payload_type":["reasoning"],"encrypted":true}`,
		`{"event_type":"response_item","payload_type":"Reasoning","encrypted":true}`,
		`{"event_type":"response_item","payload_type":"reasoning","encrypted":true`,
	}
	for i, raw := range metadata {
		insertHintFixture(t, fmt.Sprintf("%s (encrypted_content present) fixture %d", query, i), raw, "")
	}
	other := insertLegacyIntegrityItem(t, query+" another source")
	db := openTestDB(t)
	defer db.Close()
	if _, err := db.Exec(`insert into sources(id, kind, name, created_at, updated_at) values('other-source', 'synthetic', 'Synthetic', '', '');
insert into collections(id, source_id, external_id, kind, name) values('other-collection', 'other-source', 'other-collection', 'agent_session', 'Synthetic');
update items set source_id = 'other-source', collection_id = 'other-collection', metadata_json = ? where id = ?`, `{"event_type":"response_item","payload_type":"reasoning","encrypted":true,"name":"exec_command"}`, other); err != nil {
		t.Fatal(err)
	}
	baseline, err := search(db, SearchOpts{Query: query})
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline) != len(metadata)+2 || baseline[0].ID != removed {
		t.Fatal("fixture must rank the excluded hit first")
	}
	for _, limit := range []int{1, len(baseline)} {
		for surface, payload := range searchFixtureSurfaces(t, query, limit, "") {
			hits := payload["results"].([]any)
			if len(hits) != min(limit, len(baseline)-1) {
				t.Fatalf("%s failed to refill a ranked slot", surface)
			}
			for i, raw := range hits {
				hit := raw.(map[string]any)
				if hit["id"] != baseline[i+1].ID || hit["score"] != baseline[i+1].Score {
					t.Errorf("%s changed retained hit rank or score at offset %d", surface, i)
				}
				if _, ok := hit["untrusted_hint"]; hit["id"] == other && ok {
					t.Errorf("%s projected Codex hints on another source", surface)
				}
			}
		}
	}

	// The exact code-reference query expects valid JSON on scanned rows.
	if _, err := db.Exec(`update items set metadata_json = '{}' where not json_valid(metadata_json)`); err != nil {
		t.Fatal(err)
	}
	ref := `{"schema":"brigade.code-reference.v1","repository":"example/project","revision":{"commit":"` + strings.Repeat("a", 40) + `"},"file_path":"src/demo.go","qualified_name":"demo.Run","symbol_kind":"function","source_span":{"start_line":1,"line_count":1},"change_kind":"changed"}`
	if _, err := db.Exec(`update items set metadata_json = json_set(metadata_json, '$.code_references', json_array(json(?))) where id = ?`, ref, removed); err != nil {
		t.Fatal(err)
	}
	for surface, payload := range searchFixtureSurfaces(t, query, 1, ref) {
		assertHintHit(t, surface+" exact", payload, removed, nil, false)
	}
	bundle := runJSON(t, "evidence", query, "--limit", "1", "--json")
	assertOriginalSearchHit(t, "cli bundle", bundle, evidenceItemStubID(removed))
	mcp, err := callSearchFixtureTool("create_evidence_bundle", map[string]any{"query": query, "limit": 1})
	if err != nil {
		t.Fatal(err)
	}
	assertOriginalSearchHit(t, "mcp bundle", mcpTextPayload(t, mcp), evidenceItemStubID(removed))
	assertOriginalSearchHit(t, "cli explain", map[string]any{"results": runJSON(t, "explain", query, "--limit", "1", "--json")["top_results"]}, removed)
	if runJSON(t, "show", removed, "--json")["integrity_body_omitted"] != true {
		t.Fatal("direct lookup changed body eligibility")
	}
	show, err := callSearchFixtureTool("show_item", map[string]any{"id": removed})
	if err != nil {
		t.Fatal(err)
	}
	if mcpTextPayload(t, show)["integrity_body_omitted"] != true {
		t.Fatal("MCP direct lookup changed body eligibility")
	}
	if runJSON(t, "show", removed, "--forensic-content", "--json")["text"] == nil {
		t.Fatal("forensic lookup lost the archived body")
	}
}

func TestRankedSearchRefillsCandidatePool(t *testing.T) {
	withTempHome(t)
	runOK(t, "init")
	db := openTestDB(t)
	defer db.Close()
	insertSyntheticSearchArchive(t, db, 1001)
	if _, err := db.Exec(`update sources set kind = 'codex' where id = 'source-1';
update items set metadata_json = '{"event_type":"response_item","payload_type":"reasoning","encrypted":true}' where id != 'item-1000';
update item_fts set body = 'needle needle needle needle needle' where item_id != 'item-1000'`); err != nil {
		t.Fatal(err)
	}
	for surface, payload := range searchFixtureSurfaces(t, "needle", 1, "") {
		assertOriginalSearchHit(t, surface, payload, "item-1000")
	}
}

func assertOriginalSearchHit(t *testing.T, surface string, payload map[string]any, id string) {
	t.Helper()
	hits := payload["results"].([]any)
	if len(hits) != 1 || hits[0].(map[string]any)["id"] != id {
		t.Fatalf("%s lost the original top-ranked fixture hit", surface)
	}
	if _, ok := hits[0].(map[string]any)["untrusted_hint"]; ok {
		t.Errorf("%s added a ranked-search hint", surface)
	}
}

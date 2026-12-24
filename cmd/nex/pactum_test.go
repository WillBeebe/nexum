package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/pactum"
)

func TestCLIPactumHelpAndUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runPactum(nil, &stdout, &stderr); code != pactumExitUsage {
		t.Fatalf("empty args: got %d, want %d", code, pactumExitUsage)
	}
	if !strings.Contains(stderr.String(), "nex pactum") {
		t.Fatalf("expected usage on stderr, got %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runPactum([]string{"--help"}, &stdout, &stderr); code != pactumExitOK {
		t.Fatalf("--help: got %d, want %d", code, pactumExitOK)
	}
	if !strings.Contains(stdout.String(), "nex pactum verify-chain") {
		t.Fatalf("expected help text on stdout, got %q", stdout.String())
	}
}

func TestCLIPactumDemoContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runPactum([]string{"demo"}, &stdout, &stderr)
	if code != pactumExitOK {
		t.Fatalf("demo exited %d, stderr=%q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on demo success, got %q", stderr.String())
	}

	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var report struct {
		Schema  string         `json:"schema"`
		Project string         `json:"project"`
		Status  string         `json:"status"`
		Summary string         `json:"summary"`
		Result  map[string]any `json:"result"`
	}
	if err := dec.Decode(&report); err != nil {
		t.Fatalf("decode demo stdout JSON: %v\nstdout=%s", err, stdout.String())
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("expected exactly one JSON object on stdout, found trailing data: %v", extra)
	}

	if report.Schema != "agent-report/v1" {
		t.Fatalf("schema = %q, want agent-report/v1", report.Schema)
	}
	if report.Project != "pactum" {
		t.Fatalf("project = %q, want pactum", report.Project)
	}
	if report.Status != "ok" {
		t.Fatalf("status = %q, want ok", report.Status)
	}
	if report.Summary == "" {
		t.Fatal("summary must be a non-empty human sentence")
	}
	if report.Result["automatic_execution"] != false {
		t.Fatalf("expected automatic_execution=false, got %v", report.Result["automatic_execution"])
	}
	if report.Result["commutativity_verified"] != true {
		t.Fatalf("expected commutativity_verified=true, got %v", report.Result["commutativity_verified"])
	}
	if report.Result["stale_amendment_rejected"] != true {
		t.Fatalf("expected stale_amendment_rejected=true, got %v", report.Result["stale_amendment_rejected"])
	}
}

func TestCLIPactumDemoRejectsFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runPactum([]string{"demo", "--unexpected"}, &stdout, &stderr)
	if code != pactumExitUsage {
		t.Fatalf("expected pactumExitUsage (%d), got %d", pactumExitUsage, code)
	}
}

func TestCLIPactumEndToEndRealFilesAndAmendmentChain(t *testing.T) {
	tmp := t.TempDir()
	examplesDir := filepath.Join("..", "..", "pactum", "examples")
	acmePolicy := filepath.Join(examplesDir, "policy_acme.json")
	novaPolicy := filepath.Join(examplesDir, "policy_nova.json")
	novaAmendPolicy := filepath.Join(examplesDir, "policy_nova_amendment.json")

	acmePriv := filepath.Join(tmp, "acme.priv.json")
	acmePub := filepath.Join(tmp, "acme.pub.json")
	novaPriv := filepath.Join(tmp, "nova.priv.json")
	novaPub := filepath.Join(tmp, "nova.pub.json")

	for _, tc := range []struct{ party, priv, pub string }{
		{"acme-requester", acmePriv, acmePub},
		{"nova-executor", novaPriv, novaPub},
	} {
		var out, errBuf bytes.Buffer
		if code := runPactum([]string{"keygen", "--party", tc.party, "--priv-out", tc.priv, "--pub-out", tc.pub}, &out, &errBuf); code != pactumExitOK {
			t.Fatalf("keygen %s failed (%d): %s", tc.party, code, errBuf.String())
		}
		info, err := os.Stat(tc.priv)
		if err != nil {
			t.Fatalf("stat priv key: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected private key mode 0600, got %o", info.Mode().Perm())
		}
	}

	propV1 := filepath.Join(tmp, "proposal_v1.json")
	var negAB, negBA, errBuf bytes.Buffer
	if code := runPactum([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", novaPolicy, "--out", propV1}, &negAB, &errBuf); code != pactumExitOK {
		t.Fatalf("negotiate v1 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"negotiate", "--policy-a", novaPolicy, "--policy-b", acmePolicy}, &negBA, &errBuf); code != pactumExitOK {
		t.Fatalf("negotiate v1 reversed failed (%d): %s", code, errBuf.String())
	}
	if negAB.String() != negBA.String() {
		t.Fatalf("CLI negotiate not commutative:\nAB=%s\nBA=%s", negAB.String(), negBA.String())
	}

	appAcmeV1 := filepath.Join(tmp, "acme_v1.approval.json")
	appNovaV1 := filepath.Join(tmp, "nova_v1.approval.json")
	agV1 := filepath.Join(tmp, "agreement_v1.json")

	var out bytes.Buffer
	if code := runPactum([]string{"approve", "--proposal", propV1, "--key", acmePriv, "--approved-at", "2026-12-13T18:00:00Z", "--out", appAcmeV1}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("approve acme v1 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"approve", "--proposal", propV1, "--key", novaPriv, "--approved-at", "2026-12-13T18:01:00Z", "--out", appNovaV1}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("approve nova v1 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"bind", "--proposal", propV1, "--approval-a", appAcmeV1, "--approval-b", appNovaV1, "--pub", acmePub, "--pub", novaPub, "--out", agV1}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("bind v1 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"verify", "--agreement", agV1, "--pub", acmePub, "--pub", novaPub}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("verify v1 failed (%d): %s", code, errBuf.String())
	}

	propV2 := filepath.Join(tmp, "proposal_v2.json")
	appAcmeV2 := filepath.Join(tmp, "acme_v2.approval.json")
	appNovaV2 := filepath.Join(tmp, "nova_v2.approval.json")
	agV2 := filepath.Join(tmp, "agreement_v2.json")

	if code := runPactum([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", novaAmendPolicy, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub, "--out", propV2}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("negotiate v2 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"approve", "--proposal", propV2, "--key", acmePriv, "--out", appAcmeV2}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("approve acme v2 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"approve", "--proposal", propV2, "--key", novaPriv, "--out", appNovaV2}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("approve nova v2 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"bind", "--proposal", propV2, "--approval-a", appNovaV2, "--approval-b", appAcmeV2, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub, "--out", agV2}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("bind v2 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"verify", "--agreement", agV2, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("verify v2 failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"verify-chain", "--pub", acmePub, "--pub", novaPub, agV1, agV2}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("verify-chain failed (%d): %s", code, errBuf.String())
	}

	propStale := filepath.Join(tmp, "proposal_stale.json")
	appAcmeStale := filepath.Join(tmp, "acme_stale.approval.json")
	appNovaStale := filepath.Join(tmp, "nova_stale.approval.json")
	agStale := filepath.Join(tmp, "agreement_stale.json")

	if code := runPactum([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", novaPolicy, "--predecessor", agV1, "--out", propStale}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("negotiate stale failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"approve", "--proposal", propStale, "--key", acmePriv, "--out", appAcmeStale}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("approve stale acme failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"approve", "--proposal", propStale, "--key", novaPriv, "--out", appNovaStale}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("approve stale nova failed (%d): %s", code, errBuf.String())
	}
	if code := runPactum([]string{"bind", "--proposal", propStale, "--approval-a", appAcmeStale, "--approval-b", appNovaStale, "--predecessor", agV1, "--pub", acmePub, "--pub", novaPub, "--out", agStale}, &out, &errBuf); code != pactumExitOK {
		t.Fatalf("bind stale failed (%d): %s", code, errBuf.String())
	}

	var staleOut, staleErr bytes.Buffer
	code := runPactum([]string{"verify", "--agreement", agStale, "--current", agV2, "--pub", acmePub, "--pub", novaPub}, &staleOut, &staleErr)
	if code != pactumExitFailure {
		t.Fatalf("expected pactumExitFailure (%d) for stale amendment, got %d", pactumExitFailure, code)
	}
	var verifyResp map[string]any
	if err := json.Unmarshal(staleOut.Bytes(), &verifyResp); err != nil {
		t.Fatalf("decode stale verify response: %v", err)
	}
	if verifyResp["verified"] != false || verifyResp["stale_amendment"] != true {
		t.Fatalf("expected verified=false stale_amendment=true, got %+v", verifyResp)
	}
}

func TestCLIPactumConflictAndFailureExits(t *testing.T) {
	examplesDir := filepath.Join("..", "..", "pactum", "examples")
	acmePolicy := filepath.Join(examplesDir, "policy_acme.json")
	conflictPolicy := filepath.Join(examplesDir, "policy_conflict.json")

	t.Run("policy_conflict_exit_3", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runPactum([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", conflictPolicy}, &stdout, &stderr)
		if code != pactumExitConflict {
			t.Fatalf("expected pactumExitConflict (%d), got %d (stderr=%q)", pactumExitConflict, code, stderr.String())
		}
		var res pactum.NegotiationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("decode conflict JSON: %v", err)
		}
		if res.Feasible || len(res.Conflicts) < 5 {
			t.Fatalf("expected infeasible result with multiple field conflicts, got %+v", res)
		}
	})

	t.Run("missing_value_policy_exit_1", func(t *testing.T) {
		badPath := filepath.Join(t.TempDir(), "missing.json")
		badJSON := []byte(`{"schema":"pactum-policy/v1","party_id":"bad","tools":{"allowed":["go-test"]}}`)
		if err := os.WriteFile(badPath, badJSON, 0o644); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runPactum([]string{"negotiate", "--policy-a", acmePolicy, "--policy-b", badPath}, &stdout, &stderr)
		if code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure (%d), got %d", pactumExitFailure, code)
		}
	})

	t.Run("unknown_command_exit_2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runPactum([]string{"nonexistent"}, &stdout, &stderr); code != pactumExitUsage {
			t.Fatalf("expected pactumExitUsage (%d), got %d", pactumExitUsage, code)
		}
	})

	t.Run("missing_required_flags_exit_2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runPactum([]string{"negotiate", "--policy-a", acmePolicy}, &stdout, &stderr); code != pactumExitUsage {
			t.Fatalf("expected pactumExitUsage (%d), got %d", pactumExitUsage, code)
		}
	})
}

func TestCLIPactumKeygenSafetyRefusesExistingSymlinksAndAliases(t *testing.T) {
	t.Run("preexisting_0644_priv_file_preserved", func(t *testing.T) {
		tmp := t.TempDir()
		priv := filepath.Join(tmp, "priv.json")
		pub := filepath.Join(tmp, "pub.json")
		sentinel := []byte("existing-0644-sentinel\n")
		if err := os.WriteFile(priv, sentinel, 0o644); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := runPactum([]string{"keygen", "--party", "test-party", "--priv-out", priv, "--pub-out", pub}, &stdout, &stderr)
		if code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure (%d) on existing 0644 priv target, got %d", pactumExitFailure, code)
		}
		got, err := os.ReadFile(priv)
		if err != nil {
			t.Fatalf("read preserved priv: %v", err)
		}
		if !bytes.Equal(got, sentinel) {
			t.Fatalf("existing file contents were modified: got %q, want %q", got, sentinel)
		}
		info, _ := os.Stat(priv)
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("existing file mode changed: got %o, want 0644", info.Mode().Perm())
		}
		if _, err := os.Lstat(pub); !os.IsNotExist(err) {
			t.Fatalf("expected pub file not to be created on failure, stat err=%v", err)
		}
	})

	t.Run("preexisting_pub_file_leaves_no_priv_file", func(t *testing.T) {
		tmp := t.TempDir()
		priv := filepath.Join(tmp, "priv.json")
		pub := filepath.Join(tmp, "pub.json")
		sentinel := []byte("existing-pub-sentinel\n")
		if err := os.WriteFile(pub, sentinel, 0o644); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := runPactum([]string{"keygen", "--party", "test-party", "--priv-out", priv, "--pub-out", pub}, &stdout, &stderr)
		if code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure (%d) on existing pub target, got %d", pactumExitFailure, code)
		}
		got, _ := os.ReadFile(pub)
		if !bytes.Equal(got, sentinel) {
			t.Fatalf("existing pub contents were modified")
		}
		if _, err := os.Lstat(priv); !os.IsNotExist(err) {
			t.Fatalf("expected priv file not to exist on failure, stat err=%v", err)
		}
	})

	t.Run("symlinks_live_and_dangling_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		target := filepath.Join(tmp, "target.txt")
		sentinel := []byte("symlink-target-content\n")
		if err := os.WriteFile(target, sentinel, 0o644); err != nil {
			t.Fatal(err)
		}
		liveLink := filepath.Join(tmp, "live-priv.link")
		if err := os.Symlink(target, liveLink); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		danglingLink := filepath.Join(tmp, "dangling-priv.link")
		if err := os.Symlink(filepath.Join(tmp, "does-not-exist"), danglingLink); err != nil {
			t.Fatal(err)
		}
		pub := filepath.Join(tmp, "pub.json")

		var stdout, stderr bytes.Buffer
		if code := runPactum([]string{"keygen", "--party", "test-party", "--priv-out", liveLink, "--pub-out", pub}, &stdout, &stderr); code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure on live symlink priv target, got %d", code)
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, sentinel) {
			t.Fatal("symlink target content was overwritten")
		}
		if code := runPactum([]string{"keygen", "--party", "test-party", "--priv-out", danglingLink, "--pub-out", pub}, &stdout, &stderr); code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure on dangling symlink priv target, got %d", code)
		}
		if _, err := os.Lstat(filepath.Join(tmp, "does-not-exist")); !os.IsNotExist(err) {
			t.Fatal("dangling symlink target was created")
		}
	})

	t.Run("identical_and_aliased_output_paths_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		same := filepath.Join(tmp, "same.json")
		var stdout, stderr bytes.Buffer
		if code := runPactum([]string{"keygen", "--party", "test-party", "--priv-out", same, "--pub-out", same}, &stdout, &stderr); code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure on identical paths, got %d", code)
		}
		if _, err := os.Lstat(same); !os.IsNotExist(err) {
			t.Fatal("expected identical output path not to be created")
		}

		realDir := filepath.Join(tmp, "realdir")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(tmp, "linkdir")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		aliasPriv := filepath.Join(realDir, "k.json")
		aliasPub := filepath.Join(linkDir, "k.json")
		if code := runPactum([]string{"keygen", "--party", "test-party", "--priv-out", aliasPriv, "--pub-out", aliasPub}, &stdout, &stderr); code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure on symlink-aliased paths, got %d", code)
		}
		if _, err := os.Lstat(aliasPriv); !os.IsNotExist(err) {
			t.Fatal("expected aliased private path not to be created")
		}
	})
}

func TestCLIPactumRegressionAstraFindings(t *testing.T) {
	examplesDir := filepath.Join("..", "..", "pactum", "examples")
	acmePath := filepath.Join(examplesDir, "policy_acme.json")
	novaPath := filepath.Join(examplesDir, "policy_nova.json")

	t.Run("case_variant_review_gate_override_rejected", func(t *testing.T) {
		acmeBytes, err := os.ReadFile(acmePath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := bytes.Replace(
			acmeBytes,
			[]byte(`"require_independent_witness": true,`),
			[]byte(`"require_independent_witness": true, "REQUIRE_INDEPENDENT_WITNESS": false,`),
			1,
		)
		badAcme := filepath.Join(t.TempDir(), "acme_case_dup.json")
		if err := os.WriteFile(badAcme, tampered, 0o644); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := runPactum([]string{"negotiate", "--policy-a", badAcme, "--policy-b", novaPath}, &stdout, &stderr)
		if code != pactumExitFailure {
			t.Fatalf("expected pactumExitFailure (%d) on case-variant review gate, got %d (stdout=%s)", pactumExitFailure, code, stdout.String())
		}
	})

	t.Run("bound_agreement_with_removed_or_nulled_require_human_approval_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		acmePriv := filepath.Join(tmp, "acme.priv.json")
		acmePub := filepath.Join(tmp, "acme.pub.json")
		novaPriv := filepath.Join(tmp, "nova.priv.json")
		novaPub := filepath.Join(tmp, "nova.pub.json")
		propPath := filepath.Join(tmp, "prop.json")
		appA := filepath.Join(tmp, "app_a.json")
		appB := filepath.Join(tmp, "app_b.json")
		agPath := filepath.Join(tmp, "ag.json")

		var out, errBuf bytes.Buffer
		if runPactum([]string{"keygen", "--party", "acme-requester", "--priv-out", acmePriv, "--pub-out", acmePub}, &out, &errBuf) != pactumExitOK ||
			runPactum([]string{"keygen", "--party", "nova-executor", "--priv-out", novaPriv, "--pub-out", novaPub}, &out, &errBuf) != pactumExitOK ||
			runPactum([]string{"negotiate", "--policy-a", acmePath, "--policy-b", novaPath, "--out", propPath}, &out, &errBuf) != pactumExitOK ||
			runPactum([]string{"approve", "--proposal", propPath, "--key", acmePriv, "--out", appA}, &out, &errBuf) != pactumExitOK ||
			runPactum([]string{"approve", "--proposal", propPath, "--key", novaPriv, "--out", appB}, &out, &errBuf) != pactumExitOK ||
			runPactum([]string{"bind", "--proposal", propPath, "--approval-a", appA, "--approval-b", appB, "--pub", acmePub, "--pub", novaPub, "--out", agPath}, &out, &errBuf) != pactumExitOK {
			t.Fatalf("setup bound agreement failed: %s", errBuf.String())
		}

		agBytes, err := os.ReadFile(agPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(agBytes, &doc); err != nil {
			t.Fatal(err)
		}

		delete(doc["terms"].(map[string]any)["review"].(map[string]any), "require_human_approval")
		omittedPath := filepath.Join(tmp, "ag_omitted.json")
		omittedBytes, _ := json.MarshalIndent(doc, "", "  ")
		_ = os.WriteFile(omittedPath, omittedBytes, 0o644)

		var vOut, vErr bytes.Buffer
		if code := runPactum([]string{"verify", "--agreement", omittedPath, "--pub", acmePub, "--pub", novaPub}, &vOut, &vErr); code != pactumExitFailure {
			t.Fatalf("expected verify failure when require_human_approval is omitted, got %d", code)
		}

		doc["terms"].(map[string]any)["review"].(map[string]any)["require_human_approval"] = nil
		nulledPath := filepath.Join(tmp, "ag_nulled.json")
		nulledBytes, _ := json.MarshalIndent(doc, "", "  ")
		_ = os.WriteFile(nulledPath, nulledBytes, 0o644)

		vOut.Reset()
		vErr.Reset()
		if code := runPactum([]string{"verify", "--agreement", nulledPath, "--pub", acmePub, "--pub", novaPub}, &vOut, &vErr); code != pactumExitFailure {
			t.Fatalf("expected verify failure when require_human_approval is null, got %d", code)
		}
	})

	t.Run("subsecond_timestamps_preserved_in_negotiate_and_approve", func(t *testing.T) {
		tmp := t.TempDir()
		novaBytes, err := os.ReadFile(novaPath)
		if err != nil {
			t.Fatal(err)
		}
		fracNovaBytes := bytes.Replace(
			novaBytes,
			[]byte(`"2026-12-14T12:00:00Z"`),
			[]byte(`"2026-12-14T12:00:00.900Z"`),
			1,
		)
		fracNovaPath := filepath.Join(tmp, "nova_frac.json")
		if err := os.WriteFile(fracNovaPath, fracNovaBytes, 0o644); err != nil {
			t.Fatal(err)
		}

		var baseOut, fracOut, errBuf bytes.Buffer
		if code := runPactum([]string{"negotiate", "--policy-a", acmePath, "--policy-b", novaPath}, &baseOut, &errBuf); code != pactumExitOK {
			t.Fatalf("baseline negotiate failed: %s", errBuf.String())
		}
		propPath := filepath.Join(tmp, "prop_frac.json")
		if code := runPactum([]string{"negotiate", "--policy-a", acmePath, "--policy-b", fracNovaPath, "--out", propPath}, &fracOut, &errBuf); code != pactumExitOK {
			t.Fatalf("fractional negotiate failed: %s", errBuf.String())
		}

		var baseRes, fracRes pactum.NegotiationResult
		_ = json.Unmarshal(baseOut.Bytes(), &baseRes)
		_ = json.Unmarshal(fracOut.Bytes(), &fracRes)
		if fracRes.Proposal.Terms.CompletionWindow.Earliest != "2026-12-14T12:00:00.9Z" {
			t.Fatalf("expected earliest 2026-12-14T12:00:00.9Z, got %q", fracRes.Proposal.Terms.CompletionWindow.Earliest)
		}
		if fracRes.Proposal.ProposalDigest == baseRes.Proposal.ProposalDigest {
			t.Fatal("sub-second earliest timestamp must produce a different proposal_digest")
		}

		acmePriv := filepath.Join(tmp, "acme.priv.json")
		acmePub := filepath.Join(tmp, "acme.pub.json")
		var keyOut, appOut bytes.Buffer
		if code := runPactum([]string{"keygen", "--party", "acme-requester", "--priv-out", acmePriv, "--pub-out", acmePub}, &keyOut, &errBuf); code != pactumExitOK {
			t.Fatalf("keygen failed: %s", errBuf.String())
		}
		if code := runPactum([]string{"approve", "--proposal", propPath, "--key", acmePriv, "--approved-at", "2026-12-14T12:00:00.900Z"}, &appOut, &errBuf); code != pactumExitOK {
			t.Fatalf("approve failed: %s", errBuf.String())
		}
		var app pactum.Approval
		if err := json.Unmarshal(appOut.Bytes(), &app); err != nil {
			t.Fatalf("unmarshal approval: %v", err)
		}
		if app.ApprovedAt != "2026-12-14T12:00:00.9Z" {
			t.Fatalf("expected CLI approve to preserve 2026-12-14T12:00:00.9Z, got %q", app.ApprovedAt)
		}
	})
}

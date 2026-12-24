package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/WillBeebe/nexum/v3/pactum"
)

const (
	pactumExitOK       = 0
	pactumExitFailure  = 1
	pactumExitUsage    = 2
	pactumExitConflict = 3
)

func runPactum(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printPactumUsage(stderr)
		return pactumExitUsage
	}

	switch args[0] {
	case "demo":
		return runPactumDemo(args[1:], stdout, stderr)
	case "negotiate":
		return runPactumNegotiate(args[1:], stdout, stderr)
	case "keygen":
		return runPactumKeygen(args[1:], stdout, stderr)
	case "approve":
		return runPactumApprove(args[1:], stdout, stderr)
	case "bind":
		return runPactumBind(args[1:], stdout, stderr)
	case "verify":
		return runPactumVerify(args[1:], stdout, stderr)
	case "verify-chain":
		return runPactumVerifyChain(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printPactumUsage(stdout)
		return pactumExitOK
	default:
		fmt.Fprintf(stderr, "nex pactum: unknown command %q\n\n", args[0])
		printPactumUsage(stderr)
		return pactumExitUsage
	}
}

func printPactumUsage(w io.Writer) {
	fmt.Fprint(w, `nex pactum - deterministic two-party policy negotiation engine (no automatic execution)

Usage:
  nex pactum demo
      Run the offline demo and print one agent-report/v1 JSON object on stdout.

  nex pactum negotiate --policy-a <file> --policy-b <file> [--predecessor <agreement.json>] [--pub <pub.json>...] [--keyring <keyring.json>] [--out <proposal.json>]
      Compute deterministic mutually feasible terms with digests, or report field-specific conflicts (exit 3).

  nex pactum keygen --party <party-id> --priv-out <priv.json> --pub-out <pub.json>
      Generate an Ed25519 keypair for signing and pinning party approvals.

  nex pactum approve --proposal <proposal.json> --key <priv.json> [--approved-at <rfc3339>] [--out <approval.json>]
      Sign a party approval bound to exact terms_digest, revision, and predecessor_digest.

  nex pactum bind --proposal <proposal.json> --approval-a <a.json> --approval-b <b.json> (--pub <pub.json>... | --keyring <keyring.json>) [--predecessor <prev.json>] [--out <agreement.json>]
      Bind both parties' verified approvals into a finalized Agreement with agreement_digest.

  nex pactum verify --agreement <agreement.json> (--pub <pub.json>... | --keyring <keyring.json>) [--predecessor <prev.json>] [--current <active.json>]
      Verify digests, term invariants, pinned Ed25519 signatures, and predecessor freshness.

  nex pactum verify-chain (--pub <pub.json>... | --keyring <keyring.json>) <v1.json> [v2.json ...]
      Verify an ordered multi-revision amendment chain from revision 1 onward.

Exit codes:
  0  Success (feasible negotiation / verified agreement / demo ok)
  1  Validation, verification, stale amendment, or I/O failure
  2  CLI usage error
  3  Infeasible policy negotiation (field-specific conflicts emitted as JSON on stdout)
`)
}

func runPactumDemo(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "nex pactum demo: accepts no flags or arguments")
		return pactumExitUsage
	}
	report := pactum.RunDemo()
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(stderr, "nex pactum demo: encode output: %v\n", err)
		return pactumExitFailure
	}
	if report.Status == pactum.StatusError {
		return pactumExitFailure
	}
	return pactumExitOK
}

type pactumStringListFlag []string

func (s *pactumStringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *pactumStringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runPactumNegotiate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("negotiate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyAPath := fs.String("policy-a", "", "path to party A policy JSON file")
	policyBPath := fs.String("policy-b", "", "path to party B policy JSON file")
	predPath := fs.String("predecessor", "", "optional path to predecessor agreement JSON file for an amendment")
	keyringPath := fs.String("keyring", "", "optional keyring JSON file to verify predecessor signatures")
	outPath := fs.String("out", "", "optional output path for the negotiated proposal JSON")
	var pubPaths pactumStringListFlag
	fs.Var(&pubPaths, "pub", "optional public key JSON file to verify predecessor signatures (repeatable)")

	if err := fs.Parse(args); err != nil {
		return pactumExitUsage
	}
	if fs.NArg() != 0 || *policyAPath == "" || *policyBPath == "" {
		fmt.Fprintln(stderr, "nex pactum negotiate: --policy-a and --policy-b are required")
		return pactumExitUsage
	}

	policyA, err := pactum.LoadPolicyFile(*policyAPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum negotiate: %v\n", err)
		return pactumExitFailure
	}
	policyB, err := pactum.LoadPolicyFile(*policyBPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum negotiate: %v\n", err)
		return pactumExitFailure
	}

	var res pactum.NegotiationResult
	if *predPath != "" {
		prev, err := pactum.LoadAgreementFile(*predPath)
		if err != nil {
			fmt.Fprintf(stderr, "nex pactum negotiate: %v\n", err)
			return pactumExitFailure
		}
		if *keyringPath != "" || len(pubPaths) > 0 {
			keys, err := loadPactumTrustedKeys(*keyringPath, pubPaths)
			if err != nil {
				fmt.Fprintf(stderr, "nex pactum negotiate: %v\n", err)
				return pactumExitFailure
			}
			res, err = pactum.NegotiateAmendmentVerified(prev, keys, policyA, policyB)
		} else {
			res, err = pactum.NegotiateAmendment(prev, policyA, policyB)
		}
		if err != nil {
			fmt.Fprintf(stderr, "nex pactum negotiate: %v\n", err)
			return pactumExitFailure
		}
	} else {
		res, err = pactum.Negotiate(policyA, policyB)
		if err != nil {
			fmt.Fprintf(stderr, "nex pactum negotiate: %v\n", err)
			return pactumExitFailure
		}
	}

	if res.Feasible && *outPath != "" {
		if err := writePactumJSONFile(*outPath, res.Proposal, 0o644); err != nil {
			fmt.Fprintf(stderr, "nex pactum negotiate: write proposal: %v\n", err)
			return pactumExitFailure
		}
	}

	if err := writePactumPrettyJSON(stdout, res); err != nil {
		fmt.Fprintf(stderr, "nex pactum negotiate: encode result: %v\n", err)
		return pactumExitFailure
	}
	if !res.Feasible {
		return pactumExitConflict
	}
	return pactumExitOK
}

func runPactumKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	partyID := fs.String("party", "", "party_id for the generated Ed25519 keypair")
	privOut := fs.String("priv-out", "", "output file path for private keypair JSON (mode 0600)")
	pubOut := fs.String("pub-out", "", "output file path for shareable public key JSON (mode 0644)")

	if err := fs.Parse(args); err != nil {
		return pactumExitUsage
	}
	if fs.NArg() != 0 || *partyID == "" || *privOut == "" || *pubOut == "" {
		fmt.Fprintln(stderr, "nex pactum keygen: --party, --priv-out, and --pub-out are required")
		return pactumExitUsage
	}

	kp, err := pactum.GenerateKeypair(*partyID)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum keygen: %v\n", err)
		return pactumExitFailure
	}
	if err := checkDistinctPactumOutputPaths(*privOut, *pubOut); err != nil {
		fmt.Fprintf(stderr, "nex pactum keygen: %v\n", err)
		return pactumExitFailure
	}
	if err := ensurePactumPathDoesNotExist(*privOut); err != nil {
		fmt.Fprintf(stderr, "nex pactum keygen: %v\n", err)
		return pactumExitFailure
	}
	if err := ensurePactumPathDoesNotExist(*pubOut); err != nil {
		fmt.Fprintf(stderr, "nex pactum keygen: %v\n", err)
		return pactumExitFailure
	}
	if err := writePactumJSONFileExclusive(*privOut, kp, 0o600); err != nil {
		fmt.Fprintf(stderr, "nex pactum keygen: write private key: %v\n", err)
		return pactumExitFailure
	}
	if err := writePactumJSONFileExclusive(*pubOut, kp.PublicDoc(), 0o644); err != nil {
		_ = os.Remove(*privOut)
		fmt.Fprintf(stderr, "nex pactum keygen: write public key: %v\n", err)
		return pactumExitFailure
	}

	summary := map[string]string{
		"party_id":   kp.PartyID,
		"public_key": kp.PublicKey,
		"priv_out":   *privOut,
		"pub_out":    *pubOut,
	}
	if err := writePactumPrettyJSON(stdout, summary); err != nil {
		fmt.Fprintf(stderr, "nex pactum keygen: encode output: %v\n", err)
		return pactumExitFailure
	}
	return pactumExitOK
}

func runPactumApprove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	proposalPath := fs.String("proposal", "", "path to proposal JSON file")
	keyPath := fs.String("key", "", "path to party private keypair JSON file")
	approvedAt := fs.String("approved-at", "", "optional RFC3339 timestamp to bind into the approval")
	outPath := fs.String("out", "", "optional output path for the signed approval JSON")

	if err := fs.Parse(args); err != nil {
		return pactumExitUsage
	}
	if fs.NArg() != 0 || *proposalPath == "" || *keyPath == "" {
		fmt.Fprintln(stderr, "nex pactum approve: --proposal and --key are required")
		return pactumExitUsage
	}

	prop, err := pactum.LoadProposalFile(*proposalPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum approve: %v\n", err)
		return pactumExitFailure
	}
	key, err := pactum.LoadKeypairFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum approve: %v\n", err)
		return pactumExitFailure
	}
	app, err := pactum.ApproveProposal(prop, key, *approvedAt)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum approve: %v\n", err)
		return pactumExitFailure
	}

	if *outPath != "" {
		if err := writePactumJSONFile(*outPath, app, 0o644); err != nil {
			fmt.Fprintf(stderr, "nex pactum approve: write approval: %v\n", err)
			return pactumExitFailure
		}
	}
	if err := writePactumPrettyJSON(stdout, app); err != nil {
		fmt.Fprintf(stderr, "nex pactum approve: encode output: %v\n", err)
		return pactumExitFailure
	}
	return pactumExitOK
}

func runPactumBind(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bind", flag.ContinueOnError)
	fs.SetOutput(stderr)
	proposalPath := fs.String("proposal", "", "path to proposal JSON file")
	approvalAPath := fs.String("approval-a", "", "path to first party approval JSON file")
	approvalBPath := fs.String("approval-b", "", "path to second party approval JSON file")
	predPath := fs.String("predecessor", "", "optional path to predecessor agreement JSON file")
	keyringPath := fs.String("keyring", "", "optional path to keyring JSON file")
	outPath := fs.String("out", "", "optional output path for the finalized agreement JSON")
	var pubPaths pactumStringListFlag
	fs.Var(&pubPaths, "pub", "path to a pinned party public key JSON file (repeatable)")

	if err := fs.Parse(args); err != nil {
		return pactumExitUsage
	}
	if fs.NArg() != 0 || *proposalPath == "" || *approvalAPath == "" || *approvalBPath == "" {
		fmt.Fprintln(stderr, "nex pactum bind: --proposal, --approval-a, and --approval-b are required")
		return pactumExitUsage
	}
	if *keyringPath == "" && len(pubPaths) == 0 {
		fmt.Fprintln(stderr, "nex pactum bind: at least one --pub or --keyring must be provided to pin party keys")
		return pactumExitUsage
	}

	keys, err := loadPactumTrustedKeys(*keyringPath, pubPaths)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum bind: %v\n", err)
		return pactumExitFailure
	}
	prop, err := pactum.LoadProposalFile(*proposalPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum bind: %v\n", err)
		return pactumExitFailure
	}
	appA, err := pactum.LoadApprovalFile(*approvalAPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum bind: %v\n", err)
		return pactumExitFailure
	}
	appB, err := pactum.LoadApprovalFile(*approvalBPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum bind: %v\n", err)
		return pactumExitFailure
	}

	var predPtr *pactum.Agreement
	if *predPath != "" {
		pred, err := pactum.LoadAgreementFile(*predPath)
		if err != nil {
			fmt.Fprintf(stderr, "nex pactum bind: %v\n", err)
			return pactumExitFailure
		}
		predPtr = &pred
	}

	agreement, err := pactum.BindApprovals(prop, []pactum.Approval{appA, appB}, keys, predPtr)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum bind: %v\n", err)
		return pactumExitFailure
	}

	if *outPath != "" {
		if err := writePactumJSONFile(*outPath, agreement, 0o644); err != nil {
			fmt.Fprintf(stderr, "nex pactum bind: write agreement: %v\n", err)
			return pactumExitFailure
		}
	}
	if err := writePactumPrettyJSON(stdout, agreement); err != nil {
		fmt.Fprintf(stderr, "nex pactum bind: encode output: %v\n", err)
		return pactumExitFailure
	}
	return pactumExitOK
}

func runPactumVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agreementPath := fs.String("agreement", "", "path to agreement JSON file")
	predPath := fs.String("predecessor", "", "optional path to predecessor agreement JSON file")
	currentPath := fs.String("current", "", "optional path to currently active agreement JSON file (checks for stale amendments)")
	keyringPath := fs.String("keyring", "", "optional path to keyring JSON file")
	var pubPaths pactumStringListFlag
	fs.Var(&pubPaths, "pub", "path to a pinned party public key JSON file (repeatable)")

	if err := fs.Parse(args); err != nil {
		return pactumExitUsage
	}
	if fs.NArg() != 0 || *agreementPath == "" {
		fmt.Fprintln(stderr, "nex pactum verify: --agreement is required")
		return pactumExitUsage
	}
	if *predPath != "" && *currentPath != "" {
		fmt.Fprintln(stderr, "nex pactum verify: specify at most one of --predecessor or --current")
		return pactumExitUsage
	}
	if *keyringPath == "" && len(pubPaths) == 0 {
		fmt.Fprintln(stderr, "nex pactum verify: at least one --pub or --keyring must be provided")
		return pactumExitUsage
	}

	keys, err := loadPactumTrustedKeys(*keyringPath, pubPaths)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum verify: %v\n", err)
		return pactumExitFailure
	}
	agreement, err := pactum.LoadAgreementFile(*agreementPath)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum verify: %v\n", err)
		return pactumExitFailure
	}

	if *currentPath != "" {
		current, err := pactum.LoadAgreementFile(*currentPath)
		if err != nil {
			fmt.Fprintf(stderr, "nex pactum verify: %v\n", err)
			return pactumExitFailure
		}
		err = pactum.VerifyAmendmentAgainstCurrent(agreement, current, keys)
		return emitPactumVerifyOutcome(stdout, stderr, agreement, err)
	}

	var opts pactum.VerifyOptions
	if *predPath != "" {
		prev, err := pactum.LoadAgreementFile(*predPath)
		if err != nil {
			fmt.Fprintf(stderr, "nex pactum verify: %v\n", err)
			return pactumExitFailure
		}
		opts.ExpectedPredecessor = &prev
	}
	err = pactum.VerifyAgreement(agreement, keys, opts)
	return emitPactumVerifyOutcome(stdout, stderr, agreement, err)
}

func emitPactumVerifyOutcome(stdout, stderr io.Writer, agreement pactum.Agreement, err error) int {
	if err != nil {
		outcome := map[string]any{
			"verified":        false,
			"stale_amendment": errors.Is(err, pactum.ErrStaleAmendment),
			"error":           err.Error(),
		}
		_ = writePactumPrettyJSON(stdout, outcome)
		fmt.Fprintf(stderr, "nex pactum verify: %v\n", err)
		return pactumExitFailure
	}
	outcome := map[string]any{
		"verified":           true,
		"revision":           agreement.Revision,
		"parties":            agreement.Terms.Parties,
		"predecessor_digest": agreement.PredecessorDigest,
		"terms_digest":       agreement.TermsDigest,
		"agreement_digest":   agreement.AgreementDigest,
	}
	if err := writePactumPrettyJSON(stdout, outcome); err != nil {
		fmt.Fprintf(stderr, "nex pactum verify: encode output: %v\n", err)
		return pactumExitFailure
	}
	return pactumExitOK
}

func runPactumVerifyChain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyringPath := fs.String("keyring", "", "optional path to keyring JSON file")
	var pubPaths pactumStringListFlag
	fs.Var(&pubPaths, "pub", "path to a pinned party public key JSON file (repeatable)")

	if err := fs.Parse(args); err != nil {
		return pactumExitUsage
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "nex pactum verify-chain: at least one agreement file path is required")
		return pactumExitUsage
	}
	if *keyringPath == "" && len(pubPaths) == 0 {
		fmt.Fprintln(stderr, "nex pactum verify-chain: at least one --pub or --keyring must be provided")
		return pactumExitUsage
	}

	keys, err := loadPactumTrustedKeys(*keyringPath, pubPaths)
	if err != nil {
		fmt.Fprintf(stderr, "nex pactum verify-chain: %v\n", err)
		return pactumExitFailure
	}

	chain := make([]pactum.Agreement, 0, fs.NArg())
	for _, path := range fs.Args() {
		ag, err := pactum.LoadAgreementFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "nex pactum verify-chain: %v\n", err)
			return pactumExitFailure
		}
		chain = append(chain, ag)
	}

	if err := pactum.VerifyChain(chain, keys); err != nil {
		outcome := map[string]any{
			"verified":        false,
			"stale_amendment": errors.Is(err, pactum.ErrStaleAmendment),
			"error":           err.Error(),
		}
		_ = writePactumPrettyJSON(stdout, outcome)
		fmt.Fprintf(stderr, "nex pactum verify-chain: %v\n", err)
		return pactumExitFailure
	}

	latest := chain[len(chain)-1]
	outcome := map[string]any{
		"verified":                true,
		"revisions":               len(chain),
		"parties":                 latest.Terms.Parties,
		"latest_revision":         latest.Revision,
		"latest_terms_digest":     latest.TermsDigest,
		"latest_agreement_digest": latest.AgreementDigest,
	}
	if err := writePactumPrettyJSON(stdout, outcome); err != nil {
		fmt.Fprintf(stderr, "nex pactum verify-chain: encode output: %v\n", err)
		return pactumExitFailure
	}
	return pactumExitOK
}

func loadPactumTrustedKeys(keyringPath string, pubPaths []string) (map[string]string, error) {
	keys := make(map[string]string)
	if keyringPath != "" {
		kr, err := pactum.LoadKeyringFile(keyringPath)
		if err != nil {
			return nil, err
		}
		for k, v := range kr {
			keys[k] = v
		}
	}
	for _, p := range pubPaths {
		doc, err := pactum.LoadPublicKeyFile(p)
		if err != nil {
			return nil, err
		}
		if existing, exists := keys[doc.PartyID]; exists && existing != doc.PublicKey {
			return nil, fmt.Errorf("conflicting pinned public keys supplied for party %q", doc.PartyID)
		}
		keys[doc.PartyID] = doc.PublicKey
	}
	if len(keys) == 0 {
		return nil, errors.New("no pinned public keys loaded")
	}
	return keys, nil
}

func writePactumPrettyJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writePactumJSONFile(path string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, mode)
}

func checkDistinctPactumOutputPaths(privPath, pubPath string) error {
	absPriv, err := filepath.Abs(privPath)
	if err != nil {
		return fmt.Errorf("resolve --priv-out: %w", err)
	}
	absPub, err := filepath.Abs(pubPath)
	if err != nil {
		return fmt.Errorf("resolve --pub-out: %w", err)
	}
	absPriv = filepath.Clean(absPriv)
	absPub = filepath.Clean(absPub)
	if absPriv == absPub {
		return fmt.Errorf("refusing identical --priv-out and --pub-out path %q", privPath)
	}

	canonPrivDir := resolveExistingPactumPrefix(filepath.Dir(absPriv))
	canonPubDir := resolveExistingPactumPrefix(filepath.Dir(absPub))
	if filepath.Join(canonPrivDir, filepath.Base(absPriv)) == filepath.Join(canonPubDir, filepath.Base(absPub)) {
		return fmt.Errorf("refusing aliased --priv-out (%q) and --pub-out (%q)", privPath, pubPath)
	}
	if infoPrivDir, err1 := os.Stat(canonPrivDir); err1 == nil {
		if infoPubDir, err2 := os.Stat(canonPubDir); err2 == nil {
			if os.SameFile(infoPrivDir, infoPubDir) && filepath.Base(absPriv) == filepath.Base(absPub) {
				return fmt.Errorf("refusing aliased --priv-out (%q) and --pub-out (%q)", privPath, pubPath)
			}
		}
	}
	return nil
}

func resolveExistingPactumPrefix(dir string) string {
	dir = filepath.Clean(dir)
	var tail []string
	cur := dir
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return dir
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func ensurePactumPathDoesNotExist(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("refusing to overwrite existing file or symlink %q", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect output path %q: %w", path, err)
	}
	return nil
}

func writePactumJSONFileExclusive(path string, v any, mode os.FileMode) error {
	if err := ensurePactumPathDoesNotExist(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %q exclusively: %w", path, err)
	}
	cleanup := func(cause error) error {
		_ = f.Close()
		_ = os.Remove(path)
		return cause
	}
	if err := f.Chmod(mode); err != nil {
		return cleanup(fmt.Errorf("set permissions on %q: %w", path, err))
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(fmt.Errorf("write %q: %w", path, err))
	}
	if err := f.Sync(); err != nil {
		return cleanup(fmt.Errorf("sync %q: %w", path, err))
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close %q: %w", path, err)
	}
	return nil
}

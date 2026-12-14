package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
)

const maxAppealFileBytes = 10 << 20

func runAppeal(args []string, stdin io.Reader, stdout io.Writer) error {
	usage := errors.New("usage: nex appeal spec <case.json> <handoff.json> | verify <case.json> <accord-head> <proof.json> | authorize <case.json> <accord-head> <proof.json> <binding.json>")
	if len(args) == 0 {
		return usage
	}
	argCount := map[string]int{"spec": 3, "verify": 4, "authorize": 5}
	if argCount[args[0]] != len(args) {
		return usage
	}
	firstStdin := slices.Index(args[1:], "-")
	if firstStdin != -1 && slices.Contains(args[firstStdin+2:], "-") {
		return errors.New("nex appeal: only one input may come from standard input")
	}
	var appeal nex.AppealCase
	if err := readAppealJSON(args[1], stdin, &appeal); err != nil {
		return err
	}
	out := json.NewEncoder(stdout)
	if args[0] == "spec" {
		var handoff nex.TaskHandoff
		if err := readAppealJSON(args[2], stdin, &handoff); err != nil {
			return err
		}
		spec, err := nex.BuildAppealAccordSpec(appeal, handoff)
		if err != nil {
			return err
		}
		return out.Encode(spec)
	}
	var proof nex.AppealProof
	if err := readAppealJSON(args[3], stdin, &proof); err != nil {
		return err
	}
	if args[0] == "verify" {
		decision, err := nex.VerifyAppeal(appeal, proof, args[2])
		if err != nil {
			return err
		}
		return out.Encode(decision)
	}
	var binding nex.OptionBinding
	if err := readAppealJSON(args[4], stdin, &binding); err != nil {
		return err
	}
	decision, err := nex.AuthorizeAppealDisposition(appeal, proof, args[2], binding)
	if err != nil {
		return err
	}
	return out.Encode(decision)
}

func readAppealJSON(path string, stdin io.Reader, target any) error {
	input := stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		input = file
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxAppealFileBytes+1))
	if err != nil {
		return fmt.Errorf("nex appeal: read %q: %w", path, err)
	}
	if len(raw) > maxAppealFileBytes {
		return fmt.Errorf("nex appeal: input %q exceeds %d bytes", path, maxAppealFileBytes)
	}
	if !utf8.Valid(raw) {
		return fmt.Errorf("nex appeal: input %q contains invalid UTF-8", path)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("nex appeal: decode %q: %w", path, err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("nex appeal: input %q must contain exactly one JSON value", path)
	}
	return nil
}

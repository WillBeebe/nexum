// Command contract-review replays public, fixed-time fixtures from
// contract/testdata to demonstrate day-1 independently timestamped historical
// verification (accepting routine rotation as HISTORICAL ONLY, and rejecting
// a later compromise tombstone with -compromise).
//
// These are public test fixtures, not production pins. There is intentionally
// no launch or settlement API here.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

func testdataDir() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return filepath.Join("contract", "testdata")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "contract", "testdata")
}

func readFixture(dir, name string) []byte {
	b, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return b
}

func main() {
	later := flag.Bool("compromise", false, "require the later head that invalidates the old reporter")
	flag.Parse()

	dir := testdataDir()
	var key nex.Public
	var policy attest.TimePolicy
	if json.Unmarshal(readFixture(dir, "root"), &key) != nil || key.ID() != "3b18148bc250cafc8217b71c66a368dcce18b694e0879b92fb522530e3883767" || json.Unmarshal(readFixture(dir, "time-policy"), &policy) != nil {
		fmt.Fprintln(os.Stderr, "fixture pin mismatch")
		os.Exit(1)
	}
	id, err := attest.ProfileID(policy)
	if err != nil || id != "70649e90de31d4e88fcc6bd7280359ee5608f2302d60d3e3360cc8eaa04cfba3" {
		fmt.Fprintln(os.Stderr, "wrong policy")
		os.Exit(1)
	}
	now := time.Date(2026, 12, 20, 12, 40, 0, 0, time.UTC)
	anchor := trust.Anchor{
		Root:   key,
		Domain: "lab.example",
		MaxAge: time.Hour,
		Floor:  trust.Head{Sequence: "4", Hash: "1742d11620e33e81eb05aec216fef3e8bad2ed14e59f1478a7ffc1ae258d23ea"},
	}
	logName := "bundle"
	if *later {
		logName = "later"
		anchor.Floor = trust.Head{Sequence: "5", Hash: "992d654e4a0f3561f251998155bf4cffa4d6d21382cf4adb74f8e1aa853a5ecd"}
	}
	want := attest.Expect{
		Domain:    "lab.example",
		Principal: "speculum",
		Role:      "reporter",
		Kind:      "agent-report/v1",
		Subject:   "speculum",
		Scope:     "repo:demo",
		Audience:  "review.example",
		MaxAge:    time.Minute,
		MaxBytes:  1 << 20,
	}
	pins := attest.TimePins{
		Policy:         policy,
		RootOperator:   "admin",
		SignerOperator: "builder",
		AsOf:           now.Add(-time.Minute),
		MaxAge:         2 * time.Minute,
	}
	in := attest.Archive{
		Log:     readFixture(dir, logName),
		Packet:  readFixture(dir, "archive-packet"),
		Proof:   readFixture(dir, "archive-proof"),
		Payload: readFixture(dir, "report"),
	}
	if fmt.Sprintf("%x", sha256.Sum256(in.Payload)) != "db7e2e070402e8d169fb60f764332a8ea9dcdd4fc1d1439ea9231326368b94e5" {
		fmt.Fprintln(os.Stderr, "unexpected example payload")
		os.Exit(1)
	}
	v, err := attest.VerifyHistorical(in, anchor, pins, want, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "REJECTED:", err)
		os.Exit(1)
	}
	fmt.Printf("HISTORICAL ONLY | %d clocks | [%s, %s] | head %s | no live authority\n",
		v.Witnesses, v.Earliest.Format(time.RFC3339Nano), v.Latest.Format(time.RFC3339Nano), v.CheckedAt.Sequence)
}

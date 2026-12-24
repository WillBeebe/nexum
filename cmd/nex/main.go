// Command nex runs signed agreement and offline appeal workflows.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

func run() error {
	if len(os.Args) >= 2 && os.Args[1] == "appeal" {
		return runAppeal(os.Args[2:], os.Stdin, os.Stdout)
	}
	if len(os.Args) != 2 || os.Args[1] != "demo" {
		return fmt.Errorf("usage: nex demo | nex appeal <spec|verify|authorize> | nex pactum <demo|negotiate|keygen|approve|bind|verify|verify-chain>")
	}
	buyer, err := nex.NewIdentity()
	if err != nil {
		return err
	}
	seller, err := nex.NewIdentity()
	if err != nil {
		return err
	}
	bp, err := buyer.Public()
	if err != nil {
		return err
	}
	sp, err := seller.Public()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	contract, err := nex.New("demo.work", bp, sp, 1, "local fixture", now, now.Add(time.Hour))
	if err != nil {
		return err
	}
	if err = contract.Execute(buyer, "lock", "", now); err != nil {
		return err
	}
	if err = contract.Execute(seller, "agree", "", now); err != nil {
		return err
	}
	if err = contract.Execute(buyer, "settle", "fixture:verified", now); err != nil {
		return err
	}
	if err = contract.VerifyReceipts(); err != nil {
		return err
	}
	if contract.Execute(buyer, "settle", "fixture:verified", now) == nil {
		return fmt.Errorf("duplicate settlement accepted")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": contract.Status(), "receipt_head": contract.Head(), "duplicate_settlement": "refused", "mode": "local demonstration"})
}
func main() {
	if len(os.Args) >= 2 && os.Args[1] == "pactum" {
		os.Exit(runPactum(os.Args[2:], os.Stdout, os.Stderr))
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

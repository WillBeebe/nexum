package adapter

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A StopAdmission whose durable write fails must stay latched in-process.
// Previously the error was dropped and the next gate read (Enqueue /
// AdmissionSealed) overwrote the latch with the stale durable Stopped=false.
func TestOutboxStopAdmissionFailsClosedWhenGateWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("cannot make the vault unwritable as root")
	}
	dir := filepath.Join(t.TempDir(), "outbox-stop-fail")
	o, err := OpenOutbox(dir, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	// Create a durable gate with Stopped=false.
	if err := o.ResumeAdmission(1); err != nil {
		t.Fatal(err)
	}
	if sealed, _, err := o.AdmissionSealed(); err != nil || sealed {
		t.Fatalf("precondition: sealed=%v err=%v", sealed, err)
	}

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	stopErr := o.StopAdmission()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if stopErr == nil {
		t.Skip("filesystem did not reject the gate write; cannot simulate failure")
	}

	// Durable gate still says Stopped=false, but the in-process stop must hold.
	sealed, _, err := o.AdmissionSealed()
	if err != nil {
		t.Fatal(err)
	}
	if !sealed {
		t.Fatal("failed StopAdmission was cleared by the stale durable gate (fail-open)")
	}

	// A retry that persists clears the unpersisted marker; Resume then reopens.
	if err := o.StopAdmission(); err != nil {
		t.Fatalf("retry StopAdmission: %v", err)
	}
	if err := o.ResumeAdmission(2); err != nil {
		t.Fatal(err)
	}
	if sealed, _, err := o.AdmissionSealed(); err != nil || sealed {
		t.Fatalf("after resume: sealed=%v err=%v", sealed, err)
	}
}

// Exercise a lock failure even when running as root, where chmod cannot
// reliably force a write error. Restore the same vault before reading it.
func TestOutboxStopAdmissionLockFailureBlocksEnqueue(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	o, err := OpenOutbox(dir, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.ResumeAdmission(3); err != nil {
		t.Fatal(err)
	}
	item := newStoreWorld(t).enqueueLock(t, o, "admission-check")
	if err := os.Rename(dir, dir+"-paused"); err != nil {
		t.Fatal(err)
	}
	stopErr := o.StopAdmission()
	if err := os.Rename(dir+"-paused", dir); err != nil {
		t.Fatal(err)
	}
	if stopErr == nil {
		t.Fatal("missing vault should prevent stop from persisting")
	}
	if err := o.ResumeAdmission(2); !errors.Is(err, ErrActivation) {
		t.Fatalf("stale resume: %v", err)
	}
	if err := o.Enqueue(item); !errors.Is(err, ErrAdmissionStopped) {
		t.Fatalf("stale gate reopened admission: %v", err)
	}
	if err := o.ResumeAdmission(4); err != nil {
		t.Fatal(err)
	}
	if err := o.Enqueue(item); err != nil {
		t.Fatalf("durable resume: %v", err)
	}
}

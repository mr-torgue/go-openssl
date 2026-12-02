//go:build cgo

package openssl

import (
	"runtime"
	"sync"
	"testing"
)

// These tests check that Go objects which own OpenSSL memory stay alive while
// that memory is used inside a C call. Without a runtime.KeepAlive the GC may
// consider the object dead as soon as its C pointer has been read, run its
// finalizer and free the memory while OpenSSL is still using it.
//
// The bug is timing dependent, so each test hammers the GC from a background
// goroutine while repeating the operation many times. A failure usually shows
// up as a SIGSEGV that aborts the whole test binary, or as a spurious error.
// Both tests are skipped with -short.

const gcLifetimeIterations = 20000

// hammerGC runs the garbage collector in a loop until the returned stop
// function is called.
func hammerGC(t *testing.T) (stop func()) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping GC stress test in short mode")
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				runtime.GC()
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
	}
}

// TestPKeyKeptAliveDuringCCall: the key is not used after
// MarshalPKIXPublicKeyDER, so during the C call (i2d_PUBKEY_bio) the *pKey is
// unreachable and its finalizer can free the EVP_PKEY.
func TestPKeyKeptAliveDuringCCall(t *testing.T) {
	stop := hammerGC(t)
	defer stop()

	// several workers so more C calls overlap with a GC cycle
	workers := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < gcLifetimeIterations/workers; i++ {
				key, err := GenerateED25519Key()
				if err != nil {
					t.Error(err)
					return
				}
				// last use of key: nothing keeps it alive after key.key is read
				if _, err := key.MarshalPKIXPublicKeyDER(); err != nil {
					t.Errorf("iteration %d: %v", i, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// TestBioInputKeptAliveDuringCCall: newBio passes a pointer into the PEM slice
// to OpenSSL without copying it. The slice is not used after the call, so the
// GC may free (and reuse) it while PEM_read_bio_PUBKEY is still parsing it.
func TestBioInputKeptAliveDuringCCall(t *testing.T) {
	key, err := GenerateED25519Key()
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := key.MarshalPKIXPublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}

	stop := hammerGC(t)
	defer stop()

	for i := 0; i < gcLifetimeIterations; i++ {
		// fresh heap copy each iteration, dead once handed to the loader
		buf := append([]byte(nil), pemBlock...)
		if _, err := LoadPublicKeyFromPEM(buf); err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		// allocate garbage so a freed buffer is likely to be overwritten
		_ = make([]byte, len(pemBlock))
	}
}

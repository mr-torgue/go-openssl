// Copyright (C) 2017. See AUTHORS.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build cgo

package openssl

import (
	"fmt"
	"os"
	"testing"
)

// oqsProviderAvailable reports whether the oqs-provider (post-quantum
// cryptography provider) could be activated for the default library context.
var oqsProviderAvailable bool

// TestMain activates the oqs-provider if it is installed (but not enabled via
// the OpenSSL config), warns if it is missing, and then runs the tests.
// Tests that require PQC algorithms from oqs-provider skip themselves when
// the provider is unavailable; see requireOQS and requireAlgorithm.
func TestMain(m *testing.M) {
	oqsProviderAvailable = providerAvailable("oqsprovider")
	if !oqsProviderAvailable {
		fmt.Fprintln(os.Stderr, "WARNING: oqs-provider is not installed or not enabled; PQC tests that require it will be skipped")
	}
	os.Exit(m.Run())
}

// requireOQS skips the test if the oqs-provider is not available.
func requireOQS(t testing.TB) {
	t.Helper()
	if !oqsProviderAvailable {
		t.Skip("oqs-provider not installed or not enabled: skipping PQC test")
	}
}

// requireAlgorithm skips the test if the named PQC algorithm cannot be
// fetched from the active providers.
func requireAlgorithm(t testing.TB, name string) {
	t.Helper()
	if !algorithmAvailable(name) {
		t.Skipf("PQC algorithm %q not available (oqs-provider not installed or not enabled?): skipping test", name)
	}
}

// keyTestResult is a generated key together with the algorithm name used to
// generate it and, optionally, the expected key/signature sizes.
type keyTestResult struct {
	Algorithm string
	PrivKey   PrivateKey
	Err       error
	PubSize   int
	PrivSize  int
	SigSize   int
}

// appendGeneratedKey generates a key for the given algorithm name and appends
// it to results. If the algorithm is not available (e.g. oqs-provider is
// missing), the entry is skipped with a log message instead of failing.
func appendGeneratedKey(t testing.TB, results *[]keyTestResult, name, label string, pubSize, privSize, sigSize int) {
	t.Helper()
	if !algorithmAvailable(name) {
		t.Logf("skipping %s: PQC algorithm %q not available (oqs-provider not installed or not enabled?)", label, name)
		return
	}
	priv, err := GenerateKey(name)
	*results = append(*results, keyTestResult{Algorithm: label, PrivKey: priv, Err: err, PubSize: pubSize, PrivSize: privSize, SigSize: sigSize})
}

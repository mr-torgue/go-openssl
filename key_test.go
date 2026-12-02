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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	pem_pkg "encoding/pem"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestMarshal(t *testing.T) {
	key, err := LoadPrivateKeyFromPEM(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := LoadCertificateFromPEM(certBytes)
	if err != nil {
		t.Fatal(err)
	}

	if !key.Equal(key) {
		t.Fatal("key not equal to itself")
	}

	privateBlock, _ := pem_pkg.Decode(keyBytes)
	key, err = LoadPrivateKeyFromDER(privateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	pem, err := cert.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pem, certBytes) {
		os.WriteFile("generated", pem, 0644)
		os.WriteFile("hardcoded", certBytes, 0644)
		t.Fatal("invalid cert pem bytes")
	}

	der, err := cert.MarshalDER()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(der, certDerBytes) {
		os.WriteFile("generated", der, 0644)
		os.WriteFile("hardcoded", certDerBytes, 0644)
		t.Fatal("invalid cert der bytes")
	}

	pem, err = key.MarshalPKCS1PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pem, keyBytes) {
		os.WriteFile("generated", pem, 0644)
		os.WriteFile("hardcoded", keyBytes, 0644)
		t.Fatal("invalid private key pem bytes")
	}
	tls_cert, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	tls_key, ok := tls_cert.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("FASDFASDF")
	}
	_ = tls_key

	pkcs1Der, err := key.MarshalPKCS1PrivateKeyDER()
	if err != nil {
		t.Fatal(err)
	}
	tls_der := x509.MarshalPKCS1PrivateKey(tls_key)
	if !bytes.Equal(pkcs1Der, tls_der) {
		t.Fatalf("invalid private key der bytes: %s\n v.s. %s\n",
			hex.Dump(pkcs1Der), hex.Dump(tls_der))
	}

	der, err = key.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}
	tls_der, err = x509.MarshalPKIXPublicKey(&tls_key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(der, tls_der) {
		os.WriteFile("generated", []byte(hex.Dump(der)), 0644)
		os.WriteFile("hardcoded", []byte(hex.Dump(tls_der)), 0644)
		t.Fatal("invalid public key der bytes")
	}

	pem, err = key.MarshalPKIXPublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	tls_pem := pem_pkg.EncodeToMemory(&pem_pkg.Block{
		Type: "PUBLIC KEY", Bytes: tls_der})
	if !bytes.Equal(pem, tls_pem) {
		os.WriteFile("generated", pem, 0644)
		os.WriteFile("hardcoded", tls_pem, 0644)
		t.Fatal("invalid public key pem bytes")
	}

	loaded_pubkey_from_pem, err := LoadPublicKeyFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}

	loaded_pubkey_from_der, err := LoadPublicKeyFromDER(der)
	if err != nil {
		t.Fatal(err)
	}

	new_der_from_pem, err := loaded_pubkey_from_pem.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}

	new_der_from_der, err := loaded_pubkey_from_der.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(new_der_from_der, tls_der) {
		os.WriteFile("generated", []byte(hex.Dump(new_der_from_der)), 0644)
		os.WriteFile("hardcoded", []byte(hex.Dump(tls_der)), 0644)
		t.Fatal("invalid public key der bytes")
	}

	if !bytes.Equal(new_der_from_pem, tls_der) {
		os.WriteFile("generated", []byte(hex.Dump(new_der_from_pem)), 0644)
		os.WriteFile("hardcoded", []byte(hex.Dump(tls_der)), 0644)
		t.Fatal("invalid public key der bytes")
	}
}

func TestGenerate(t *testing.T) {
	key, err := GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	_, err = key.MarshalPKIXPublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	_, err = key.MarshalPKCS1PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	_, err = GenerateRSAKeyWithExponent(1024, 65537)
	if err != nil {
		t.Fatal(err)
	}
}

func TestGenerateEC(t *testing.T) {
	key, err := GenerateECKey(Prime256v1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = key.MarshalPKIXPublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	_, err = key.MarshalPKCS1PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
}

func TestGenerateEd25519(t *testing.T) {
	key, err := GenerateED25519Key()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = key.MarshalPKIXPublicKeyPEM(); err != nil {
		t.Fatal(err)
	}
}

func TestSign(t *testing.T) {
	key, _ := GenerateRSAKey(1024)
	data := []byte("the quick brown fox jumps over the lazy dog")
	for _, digestName := range []string{"sha1", "sha256", "sha512"} {
		t.Run(digestName, func(t *testing.T) {
			t.Parallel()
			digest, err := GetDigestByName(digestName, false)
			if err != nil {
				t.Fatal(err)
			}
			result, err := key.SignWithDigest(digest, data)
			if err != nil {
				t.Fatal(err)
			}
			err = key.VerifyWithDigest(digest, data, result)
			if err != nil {
				t.Fatal(err)
			}
		})
	}

	// test without digest
	h := crypto.SHA256.New()
	h.Write(data)
	sig, err := key.Sign(nil, h.Sum(nil), nil)
	assert.NotNil(t, err, "err should not be nil because we did not provide a proper digest")
	sig, err = key.Sign(nil, h.Sum(nil), crypto.SHA256)
	assert.Nil(t, err, "err should be nil")

	// should fail because we don't set opts
	err = key.Verify(h.Sum(nil), sig, nil)
	assert.NotNil(t, err, "should fail because we don't set opts")
	err = key.Verify(h.Sum(nil), sig, crypto.SHA256)
	assert.Nil(t, err, "should not fail")
}

// TestCrossVerifyOpenSSLSigns verifies OpenSSL-generated signatures with the
// go standard library. The pre-hashed crypto.Signer path as well as the raw
// data SignWithDigest path are tested for RSA, ECDSA, and ED25519.
func TestCrossVerifyOpenSSLSigns(t *testing.T) {
	t.Parallel()

	data := []byte("the quick brown fox jumps over the lazy dog")
	digest := sha256.Sum256(data)

	parseStdPublic := func(t *testing.T, key PrivateKey) crypto.PublicKey {
		der, err := key.MarshalPKIXPublicKeyDER()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}

	t.Run("RSA", func(t *testing.T) {
		t.Parallel()
		key, err := GenerateRSAKey(2048)
		if err != nil {
			t.Fatal(err)
		}
		pub := parseStdPublic(t, key).(*rsa.PublicKey)

		// pre-hashed crypto.Signer path
		sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			t.Fatalf("pre-hashed: %v", err)
		}

		sha256Digest, err := GetDigestByName("sha256", false)
		if err != nil {
			t.Fatal(err)
		}
		sig, err = key.SignWithDigest(sha256Digest, data)
		if err != nil {
			t.Fatal(err)
		}
		if err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			t.Fatalf("SignWithDigest: %v", err)
		}
	})

	t.Run("ECDSA", func(t *testing.T) {
		t.Parallel()
		key, err := GenerateECKey(Prime256v1)
		if err != nil {
			t.Fatal(err)
		}
		pub := parseStdPublic(t, key).(*ecdsa.PublicKey)

		sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("pre-hashed: verification failed")
		}

		sha256Digest, err := GetDigestByName("sha256", false)
		if err != nil {
			t.Fatal(err)
		}
		sig, err = key.SignWithDigest(sha256Digest, data)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("SignWithDigest: verification failed")
		}
	})

	t.Run("ED25519", func(t *testing.T) {
		t.Parallel()
		key, err := GenerateED25519Key()
		if err != nil {
			t.Fatal(err)
		}
		pub := parseStdPublic(t, key).(ed25519.PublicKey)

		sig, err := key.Sign(rand.Reader, data, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !ed25519.Verify(pub, data, sig) {
			t.Fatal("verification failed")
		}
	})

	t.Run("MLDSA44", func(t *testing.T) {
		t.Parallel()
		requireAlgorithm(t, "mldsa44")
		key, err := GenerateKey("mldsa44")
		if err != nil {
			t.Fatal(err)
		}
		pub := parseStdPublic(t, key).(*mldsa.PublicKey)
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pub.Bytes())

		sig, err := key.Sign(rand.Reader, data, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = mldsa.Verify(pk, data, sig, nil)
		if err != nil {
			t.Fatal("verification failed")
		}
	})
}

// TestCrossVerifyGoCryptoSigns verifies go standard library signatures with
// OpenSSL.
func TestCrossVerifyGoCryptoSigns(t *testing.T) {
	t.Parallel()

	data := []byte("the quick brown fox jumps over the lazy dog")
	digest := sha256.Sum256(data)

	importPublicKey := func(t *testing.T, pub crypto.PublicKey) PublicKey {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		key, err := LoadPublicKeyFromDER(der)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}

	sha256Digest, err := GetDigestByName("sha256", false)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("RSA", func(t *testing.T) {
		t.Parallel()
		stdPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, stdPriv, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		pub := importPublicKey(t, &stdPriv.PublicKey)
		if err = pub.VerifyWithDigest(sha256Digest, data, sig); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ECDSA", func(t *testing.T) {
		t.Parallel()
		stdPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := ecdsa.SignASN1(rand.Reader, stdPriv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		pub := importPublicKey(t, &stdPriv.PublicKey)
		if err = pub.VerifyWithDigest(sha256Digest, data, sig); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ED25519", func(t *testing.T) {
		t.Parallel()
		stdPub, stdPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(stdPriv, data)
		pub := importPublicKey(t, stdPub)
		if err = pub.VerifyWithDigest(nil, data, sig); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("MLDSA44", func(t *testing.T) {
		t.Parallel()
		requireAlgorithm(t, "mldsa44")
		stdPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		stdPub := stdPriv.PublicKey()
		sig, err := stdPriv.Sign(nil, data, nil)
		pub := importPublicKey(t, stdPub)
		if err = pub.VerifyWithDigest(nil, data, sig); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSignEC(t *testing.T) {
	t.Parallel()

	key, err := GenerateECKey(Prime256v1)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("the quick brown fox jumps over the lazy dog")

	for _, digestName := range []string{"sha1", "sha256", "sha512"} {
		t.Run(digestName, func(t *testing.T) {
			t.Parallel()
			digest, err := GetDigestByName(digestName, false)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := key.SignWithDigest(digest, data)
			if err != nil {
				t.Fatal(err)
			}
			if err = key.VerifyWithDigest(digest, data, sig); err != nil {
				t.Fatal(err)
			}
		})
	}

	// test pre-signed sign and verify
	h := crypto.SHA256.New()
	h.Write(data)
	sig, err := key.Sign(nil, h.Sum(nil), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err = key.Verify(h.Sum(nil), sig, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
}

func TestSignED25519(t *testing.T) {
	t.Parallel()

	key, err := GenerateED25519Key()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("the quick brown fox jumps over the lazy dog")

	sig, err := key.SignWithDigest(nil, data)
	if err != nil {
		t.Fatal(err)
	}

	err = key.VerifyWithDigest(nil, data, sig)
	if err != nil {
		t.Fatal(err)
	}

	sig, err = key.Sign(nil, data, nil)
	if err != nil {
		t.Fatal(err)
	}

	err = key.Verify(data, sig, nil)
	if err != nil {
		t.Fatal(err)
	}

	// we cannot use a hash function for ED25519, but it should be ignored
	sig, err = key.Sign(nil, data, crypto.Hash(1))
	if err != nil {
		t.Fatal(err)
	}
}

func TestSignMLDSA44(t *testing.T) {
	t.Parallel()

	key, err := GenerateKey("mldsa44")
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("the quick brown fox jumps over the lazy dog")

	sig, err := key.SignWithDigest(nil, data)
	if err != nil {
		t.Fatal(err)
	}

	err = key.VerifyWithDigest(nil, data, sig)
	if err != nil {
		t.Fatal(err)
	}

	// test what happens if we send it to the Sign function that assumes pre-hashed
	sig, err = key.Sign(nil, data, nil)
	if err != nil {
		t.Fatal(err)
	}

	err = key.Verify(data, sig, nil)
	if err != nil {
		t.Fatal(err)
	}

	// crypto.Hash(0) should give the same outcome as nil
	sig, err = key.Sign(nil, data, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}

	err = key.Verify(data, sig, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestMarshalEC(t *testing.T) {
	if _, err := LoadPrivateKeyFromPEM(prime256v1KeyBytes); err != nil {
		t.Fatal(err)
	}
	cert, err := LoadCertificateFromPEM(prime256v1CertBytes)
	if err != nil {
		t.Fatal(err)
	}

	privateBlock, _ := pem_pkg.Decode(prime256v1KeyBytes)
	key, err := LoadPrivateKeyFromDER(privateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	pem, err := cert.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pem, prime256v1CertBytes) {
		os.WriteFile("generated", pem, 0644)
		os.WriteFile("hardcoded", prime256v1CertBytes, 0644)
		t.Fatal("invalid cert pem bytes")
	}

	pem, err = key.MarshalPKCS1PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pem, prime256v1KeyBytes) {
		os.WriteFile("generated", pem, 0644)
		os.WriteFile("hardcoded", prime256v1KeyBytes, 0644)
		t.Fatal("invalid private key pem bytes")
	}
	tls_cert, err := tls.X509KeyPair(prime256v1CertBytes, prime256v1KeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	tls_key, ok := tls_cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("FASDFASDF")
	}
	_ = tls_key

	der, err := key.MarshalPKCS1PrivateKeyDER()
	if err != nil {
		t.Fatal(err)
	}
	tls_der, err := x509.MarshalECPrivateKey(tls_key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(der, tls_der) {
		t.Fatalf("invalid private key der bytes: %s\n v.s. %s\n",
			hex.Dump(der), hex.Dump(tls_der))
	}

	der, err = key.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}
	tls_der, err = x509.MarshalPKIXPublicKey(&tls_key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(der, tls_der) {
		os.WriteFile("generated", []byte(hex.Dump(der)), 0644)
		os.WriteFile("hardcoded", []byte(hex.Dump(tls_der)), 0644)
		t.Fatal("invalid public key der bytes")
	}

	pem, err = key.MarshalPKIXPublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	tls_pem := pem_pkg.EncodeToMemory(&pem_pkg.Block{
		Type: "PUBLIC KEY", Bytes: tls_der})
	if !bytes.Equal(pem, tls_pem) {
		os.WriteFile("generated", pem, 0644)
		os.WriteFile("hardcoded", tls_pem, 0644)
		t.Fatal("invalid public key pem bytes")
	}

	loaded_pubkey_from_pem, err := LoadPublicKeyFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}

	loaded_pubkey_from_der, err := LoadPublicKeyFromDER(der)
	if err != nil {
		t.Fatal(err)
	}

	new_der_from_pem, err := loaded_pubkey_from_pem.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}

	new_der_from_der, err := loaded_pubkey_from_der.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(new_der_from_der, tls_der) {
		os.WriteFile("generated", []byte(hex.Dump(new_der_from_der)), 0644)
		os.WriteFile("hardcoded", []byte(hex.Dump(tls_der)), 0644)
		t.Fatal("invalid public key der bytes")
	}

	if !bytes.Equal(new_der_from_pem, tls_der) {
		os.WriteFile("generated", []byte(hex.Dump(new_der_from_pem)), 0644)
		os.WriteFile("hardcoded", []byte(hex.Dump(tls_der)), 0644)
		t.Fatal("invalid public key der bytes")
	}
}

func TestMarshalEd25519(t *testing.T) {
	if _, err := LoadPrivateKeyFromPEM(ed25519KeyBytes); err != nil {
		t.Fatal(err)
	}
	cert, err := LoadCertificateFromPEM(ed25519CertBytes)
	if err != nil {
		t.Fatal(err)
	}

	privateBlock, _ := pem_pkg.Decode(ed25519KeyBytes)
	key, err := LoadPrivateKeyFromDER(privateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	pem, err := cert.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pem, ed25519CertBytes) {
		os.WriteFile("generated", pem, 0644)
		os.WriteFile("hardcoded", ed25519CertBytes, 0644)
		t.Fatal("invalid cert pem bytes")
	}

	// NOTE: Ed25519 cannot be marshalled to PEM.

	if _, err := key.MarshalPKCS1PrivateKeyDER(); err != nil {
		t.Fatal(err)
	}

	der, err := key.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}

	pem, err = key.MarshalPKIXPublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}

	loadedPubkeyFromPem, err := LoadPublicKeyFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}

	loadedPubkeyFromDer, err := LoadPublicKeyFromDER(der)
	if err != nil {
		t.Fatal(err)
	}

	_, err = loadedPubkeyFromPem.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}

	_, err = loadedPubkeyFromDer.MarshalPKIXPublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}
}

// TestSetRSAKeygenPubExpLifetime is a regression test for a use-after-free:
// the public exponent BIGNUM handed to OpenSSL must stay alive until
// EVP_PKEY_generate has run, even under GC pressure between setting the
// exponent and generating the key. On affected builds this test crashes
// with SIGSEGV inside EVP_PKEY_generate instead of failing cleanly.
func TestSetRSAKeygenPubExpLifetime(t *testing.T) {
	t.Parallel()
	for i := 0; i < 32; i++ {
		ctx, err := NewPKeyGenerationContextFromKeyType(KeyTypeRSA)
		if err != nil {
			t.Fatal(err)
		}
		if err = ctx.SetRSAKeygenBits(1024); err != nil {
			t.Fatal(err)
		}
		if err = ctx.SetRSAKeygenPubExp(65537); err != nil {
			t.Fatal(err)
		}
		runtime.GC() // force finalisers into the crash window
		time.Sleep(time.Millisecond)
		key, err := ctx.Generate()
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if key.KeyType() != KeyTypeRSA {
			t.Fatalf("iteration %d: expected RSA key, got %v", i, key.KeyType())
		}
	}
}

// TestKeygenContextsSurviveGC is a regression test for the use-after-free
// where the pkeyGenCtx/pkeyParamGenCtx/pkeyDeriveCtx wrappers embedded the
// pkeyCtx by value: the heap-allocated pkeyCtx carrying the finaliser that
// frees the C EVP_PKEY_CTX became unreachable as soon as the constructors
// returned, so a GC cycle before the first use left the wrapper with a
// dangling context pointer. Each subtest forces the garbage collector into
// the window between construction and use; on affected builds these
// subtests crash inside OpenSSL instead of failing cleanly.
func TestKeygenContextsSurviveGC(t *testing.T) {
	t.Parallel()

	forceGC := func() {
		// finalisers run on a dedicated goroutine and may need a second
		// collection cycle to actually fire
		runtime.GC()
		time.Sleep(time.Millisecond)
		runtime.GC()
		time.Sleep(time.Millisecond)
	}

	t.Run("KeygenFromKeyType", func(t *testing.T) {
		t.Parallel()
		for i := 0; i < 8; i++ {
			ctx, err := NewPKeyGenerationContextFromKeyType(KeyTypeRSA)
			if err != nil {
				t.Fatal(err)
			}
			forceGC()
			if err = ctx.SetRSAKeygenBits(1024); err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			key, err := ctx.Generate()
			if err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			if key.KeyType() != KeyTypeRSA {
				t.Fatalf("iteration %d: expected RSA key, got %v", i, key.KeyType())
			}
		}
	})

	t.Run("KeygenFromKey", func(t *testing.T) {
		t.Parallel()
		template, err := GenerateECKey(Prime256v1)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 8; i++ {
			ctx, err := NewPKeyGenerationContextFromKey(template)
			if err != nil {
				t.Fatal(err)
			}
			forceGC()
			key, err := ctx.Generate()
			if err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			if key.KeyType() != KeyTypeEC {
				t.Fatalf("iteration %d: expected EC key, got %v", i, key.KeyType())
			}
		}
	})

	t.Run("ParamGeneration", func(t *testing.T) {
		t.Parallel()
		for i := 0; i < 8; i++ {
			ctx, err := NewPKeyParamGenerationCtx(KeyTypeEC)
			if err != nil {
				t.Fatal(err)
			}
			forceGC()
			if err = ctx.SetECParamGenCurveNID(Prime256v1); err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			params, err := ctx.Generate()
			if err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			if params.KeyType() != KeyTypeEC {
				t.Fatalf("iteration %d: expected EC params, got %v", i, params.KeyType())
			}
		}
	})

	t.Run("Derive", func(t *testing.T) {
		t.Parallel()
		priv, err := GenerateECKey(Prime256v1)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := GenerateECKey(Prime256v1)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 8; i++ {
			ctx, err := NewPKeyDeriveContextFromKey(priv)
			if err != nil {
				t.Fatal(err)
			}
			forceGC()
			if err = ctx.SetPeer(peer); err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			secret, err := ctx.Derive()
			if err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			if len(secret) == 0 {
				t.Fatalf("iteration %d: derived empty secret", i)
			}
			// same two keys must always derive the same shared secret
			again, err := NewPKeyDeriveContextFromKey(priv)
			if err != nil {
				t.Fatal(err)
			}
			if err = again.SetPeer(peer); err != nil {
				t.Fatal(err)
			}
			other, err := again.Derive()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(secret, other) {
				t.Fatalf("iteration %d: derive is not deterministic across contexts", i)
			}
		}
	})

	t.Run("PubExpBignumLifetime", func(t *testing.T) {
		t.Parallel()
		for i := 0; i < 8; i++ {
			key, err := GenerateRSAKeyWithExponent(1024, 65537)
			if err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			forceGC()
			pub := key.Public().(PublicKey)
			hashed := sha256.Sum256([]byte("the quick brown fox"))
			sig, err := key.Sign(rand.Reader, hashed[:], crypto.SHA256)
			if err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
			if err = pub.Verify(hashed[:], sig, crypto.SHA256); err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
		}
	})
}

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

package openssl

/*
#include <stdlib.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
*/
import "C"

import "unsafe"

// providerAvailable reports whether the named provider is active in the
// default library context. If the provider is installed but not enabled via
// the OpenSSL config, it is loaded explicitly.
func providerAvailable(name string) bool {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	if C.OSSL_PROVIDER_available(nil, cname) == 1 {
		return true
	}
	provider := C.OSSL_PROVIDER_load(nil, cname)
	if provider == nil {
		C.ERR_clear_error()
		return false
	}
	return true
}

// algorithmAvailable reports whether an EVP_PKEY algorithm with the given
// name can be fetched from the active providers (e.g. mldsa44 is provided by
// the OpenSSL 3.5+ default provider, while falconpadded512 requires the
// oqs-provider). It uses the same lookup as GenerateKey.
func algorithmAvailable(name string) bool {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	ctx := C.EVP_PKEY_CTX_new_from_name(nil, cname, nil)
	if ctx == nil {
		C.ERR_clear_error()
		return false
	}
	C.EVP_PKEY_CTX_free(ctx)
	return true
}

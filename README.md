# OpenSSL bindings for Go

Forked from https://github.com/libp2p/openssl (archived)

---

Please see http://godoc.org/github.com/mr-torgue/go-openssl for more info

---

> [!NOTE]
> This version introduces functionality for generating signatures in a more flexible manner.
> Look at openssl-patch.go for the main changes. Other than that, just some slight tweaks compared to the original.

### Requirements

- **CGO**: this package requires cgo and a C compiler. Build with `CGO_ENABLED=1`.
  If CGO is disabled, importing the package fails at startup with a clear error
  (`... requires CGO (CGO_ENABLED=1) ...`) instead of a list of `undefined:` symbols.
- **OpenSSL 3.x**: requires OpenSSL >= 3.0 development files, located via `pkg-config`
  (`libssl`, `libcrypto`).
  - Debian/Ubuntu: `apt install pkg-config libssl-dev`
  - Fedora/RHEL: `dnf install pkg-config openssl-devel`
  - If the OpenSSL headers are older than 3.0, compilation fails with a clear `#error`;
    if the linked library is older than 3.x, the package panics at startup with a clear
    error naming the detected version.
- **oqs-provider (optional, PQC tests only)**: some tests use post-quantum algorithms
  (e.g. FALCON, SPHINCS+) that are provided by the
  [oqs-provider](https://github.com/open-quantum-safe/oqs-provider). If oqs-provider is
  not installed or not enabled in the OpenSSL config, `go test` prints a warning and skips
  the PQC tests that require it. PQC algorithms natively supported by OpenSSL itself
  (e.g. ML-DSA/ML-KEM on OpenSSL 3.5+) still run.

### License

Copyright (C) 2017. See AUTHORS.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

### Using on macOS
1. Install [homebrew](http://brew.sh/)
2. `$ brew install openssl` or `$ brew install openssl@3`

### Using on Windows
1. Install [mingw-w64](http://mingw-w64.sourceforge.net/)
2. Install [pkg-config-lite](http://sourceforge.net/projects/pkgconfiglite)
3. Build (or install precompiled) openssl for mingw32-w64
4. Set __PKG\_CONFIG\_PATH__ to the directory containing openssl.pc
   (i.e. c:\mingw64\mingw64\lib\pkgconfig)

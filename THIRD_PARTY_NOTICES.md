# Third-party notices

Secure Executor itself is licensed under Apache-2.0 (`LICENSE`). The release binaries statically link the Go modules below, which are vendored in `vendor/` unmodified. Their license texts (and `NOTICE` files, where a module has one) are in `vendor/<module>/` and are copied into every release package under `licenses/`.

| Module | Version | License | Notes |
|---|---|---|---|
| github.com/jackc/pgx/v5 | v5.14.1 | MIT | Copyright (c) 2013-2021 Jack Christensen |
| github.com/jackc/pgpassfile | v1.0.0 | MIT | Copyright (c) 2019 Jack Christensen |
| github.com/jackc/pgservicefile | v0.0.0-20240606120523-5a60cdf6a761 | MIT | Copyright (c) 2020 Jack Christensen |
| github.com/sijms/go-ora/v3 | v3.0.1 | MIT | Copyright (c) 2020 Samy Sultan. Contains `network/security/md4/` copied from the Go standard library (BSD-3-Clause, Copyright 2009 The Go Authors; see the golang.org/x/text license text, which is the same Go BSD license) |
| github.com/emersion/go-imap/v2 | v2.0.0-beta.10 | MIT | IMAP client of the mail connector; its in-memory server is used only by tests |
| github.com/emersion/go-message | v0.18.2 | MIT | |
| github.com/emersion/go-sasl | v0.0.0-20241020182733-b788ff22d5a6 | MIT | |
| golang.org/x/net | v0.65.0 | BSD-3-Clause | Only `html`. Copyright 2009 The Go Authors; the Go patent grant (`PATENTS`) is distributed with it |
| golang.org/x/text | v0.45.0 | BSD-3-Clause | Copyright 2009 The Go Authors; the Go patent grant (`PATENTS`) is distributed with it |
| go.yaml.in/yaml/v3 | v3.0.6 | MIT and Apache-2.0 | Used only by the `ws` launcher (project manifests). Copyright 2011-2016 Canonical Ltd.; its `NOTICE` is distributed with it |

The Go toolchain and standard library (BSD-3-Clause) are used to build the binaries and are linked into them; their notice is in the Go distribution (`$GOROOT/LICENSE`).

No dependency is modified. See `docs/opensource/LICENSE-AUDIT.md` for the compliance review.

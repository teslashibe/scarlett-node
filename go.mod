module github.com/teslashibe/scarlett-node

go 1.26.12

require (
	filippo.io/edwards25519 v1.1.0
	github.com/google/uuid v1.6.0
	github.com/ncruces/go-sqlite3 v0.34.4
	github.com/teslashibe/reddit-go v1.11.2-0.20261220054840-bf601314fccf
	github.com/teslashibe/x-go v1.18.8
	go.yaml.in/yaml/v2 v2.4.2
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.64.0
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
)

require (
	github.com/andybalholm/brotli v1.2.7 // indirect
	github.com/dlclark/regexp2/v2 v2.2.1 // indirect
	github.com/dop251/goja v0.0.0-20260607120635-348e6bea910d // indirect
	github.com/go-sourcemap/sourcemap v2.1.3+incompatible // indirect
	github.com/google/pprof v0.0.0-20230207041349-798e818bf904 // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/kr/pretty v0.3.1 // indirect
	github.com/ncruces/go-sqlite3-wasm/v2 v2.6.35302 // indirect
	github.com/ncruces/julianday v1.0.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	github.com/rogpeppe/go-internal v1.10.0 // indirect
	github.com/teslashibe/impersonate-go v0.2.1 // indirect
	golang.org/x/text v0.44.0 // indirect
	gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c // indirect
)

// Private runtime snapshots; source hashes are in third_party/x-go/UPSTREAM.json,
// third_party/reddit-go/UPSTREAM.json and third_party/impersonate-go/UPSTREAM.json.
replace github.com/teslashibe/x-go v1.18.8 => ./third_party/x-go

replace github.com/teslashibe/reddit-go v1.11.2-0.20261220054840-bf601314fccf => ./third_party/reddit-go

replace github.com/teslashibe/impersonate-go v0.2.1 => ./third_party/impersonate-go

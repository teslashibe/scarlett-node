module github.com/teslashibe/scarlett-node

go 1.26.11

require (
	filippo.io/edwards25519 v1.1.0
	github.com/google/uuid v1.6.0
	github.com/ncruces/go-sqlite3 v0.34.4
	github.com/teslashibe/open-agent-api v0.1.32
	github.com/teslashibe/reddit-go v1.11.2-0.20261219211049-2eea7110c14d
	github.com/teslashibe/x-go v1.18.8
	go.yaml.in/yaml/v2 v2.4.2
	golang.org/x/crypto v0.56.0
	golang.org/x/net v0.57.0
	golang.org/x/sys v0.47.0
	golang.org/x/term v0.45.0
)

require (
	github.com/andybalholm/brotli v1.2.7 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dlclark/regexp2/v2 v2.2.1 // indirect
	github.com/dop251/goja v0.0.0-20260607120635-348e6bea910d // indirect
	github.com/go-sourcemap/sourcemap v2.1.3+incompatible // indirect
	github.com/google/pprof v0.0.0-20230207041349-798e818bf904 // indirect
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4 // indirect
	github.com/joho/godotenv v1.5.1 // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/ncruces/go-sqlite3-wasm/v2 v2.6.35302 // indirect
	github.com/ncruces/julianday v1.0.0 // indirect
	github.com/prometheus/client_golang v1.23.2 // indirect
	github.com/prometheus/client_model v0.6.2 // indirect
	github.com/prometheus/common v0.66.1 // indirect
	github.com/prometheus/procfs v0.17.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	github.com/teslashibe/impersonate-go v0.2.1 // indirect
	golang.org/x/text v0.41.0 // indirect
	google.golang.org/protobuf v1.36.8 // indirect
)

// Private runtime snapshots; source hashes are in third_party/x-go/UPSTREAM.json,
// third_party/reddit-go/UPSTREAM.json and third_party/impersonate-go/UPSTREAM.json.
replace github.com/teslashibe/x-go v1.18.8 => ./third_party/x-go

replace (
	github.com/teslashibe/reddit-go v1.11.2-0.20261219211049-2eea7110c14d => ./third_party/reddit-go
	github.com/teslashibe/reddit-go v1.11.2-0.20261219231815-b6cf7f1c693c => ./third_party/reddit-go
)

replace github.com/teslashibe/impersonate-go v0.2.1 => ./third_party/impersonate-go

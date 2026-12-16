module github.com/richardnorthcott/fsagent

// Go 1.27 provides crypto/mldsa (hybrid ML-DSA-65 + Ed25519 request signing) and, through this
// go line, post-quantum TLS key exchange (X25519MLKEM768) by default. See pq.go and main.go.
go 1.27

# Contributing

Issues and pull requests are welcome.

Before submitting a change:

```sh
gofmt -w *.go
go test ./...
go test -race ./...
go vet ./...
```

Keep the public agent read-only. Changes that add arbitrary command execution,
remote service mutation, reboot, self-update, commercial licensing, or embedded
credentials are outside this repository's scope.

Do not include production configuration, tokens, certificates, private keys,
customer data, or log samples containing identifying information.

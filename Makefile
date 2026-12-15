.PHONY: test vet build

test:
	go test -race ./...

vet:
	go vet ./...

build:
	xcaddy build --with github.com/Berylsoft/caddy-ip-guard=.

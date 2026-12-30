.PHONY: build build-cli test test-cover vet clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/lockboxd ./cmd/lockboxd
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/lockbox ./cmd/lockbox

build-cli:
	mkdir -p dist/cli
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/cli/lockbox-linux-amd64  ./cmd/lockbox
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/cli/lockbox-linux-arm64  ./cmd/lockbox
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/cli/lockbox-darwin-amd64 ./cmd/lockbox
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/cli/lockbox-darwin-arm64 ./cmd/lockbox

vet:
	go vet ./...

test:
	go test -race ./...
	npm --prefix web test

test-cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 15
	npm --prefix web run test:coverage

clean:
	rm -rf bin dist coverage.out

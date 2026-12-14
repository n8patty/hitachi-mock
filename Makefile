BINARY := hitachi-mock

.PHONY: all build test race bench vet clean

all: vet test build

build:
	go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/hitachi-mock

test:
	go test -v ./...

race:
	go test -race ./...

bench:
	go test -bench=. -benchmem -run=^$$ ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY)

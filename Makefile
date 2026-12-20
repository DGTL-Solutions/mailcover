# Common tasks. `make check` runs what CI runs.
.PHONY: build test race lint vuln check release verify shortcuts

build:
	CGO_ENABLED=0 go build -trimpath -o mailcover ./cmd/mailcover

test:
	go test -count=1 ./...

race:
	go test -race -count=1 ./...

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

check: lint race vuln
	deploy/fcos/test/mc-update-test.sh

# Reproducible release build into dist/, see deploy/release.sh
release:
	deploy/release.sh dist

# Rebuild a tagged release and compare it with GitHub: make verify TAG=v2.0.5
verify:
	deploy/release.sh --check $(TAG)

# Apple Shortcuts for the website: plist sources in deploy/ios, signed files in site/dl (macOS, signed into iCloud)
shortcuts:
	python3 deploy/ios/build.py --sign

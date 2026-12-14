# Build Windows binaries from Linux or macOS. On Windows use build.ps1.
VERSION ?= dev
LDFLAGS := -s -w -X steadfast/internal/service.Version=$(VERSION)

.PHONY: all windows test vet dev lists clean

all: test windows

windows:
	mkdir -p dist
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/steadfast.exe .
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/steadfast-arm64.exe .
	cd dist && sha256sum *.exe > SHA256SUMS.txt && cat SHA256SUMS.txt

test: vet
	go test ./internal/...

vet:
	go vet ./...
	GOOS=windows go vet ./...

# Run the filter in the foreground without changing the system:
# DNS on 127.0.0.1:5353, dashboard on http://127.0.0.1:8484
dev:
	go run . dev

# Rebuild the embedded blocklists. K9 = path to a K9-Web-Protection checkout.
lists:
	curl -fsSL -o /tmp/hagezi-nsfw.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt
	curl -fsSL -o /tmp/stevenblack-porn.txt https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts
	go run ./tools/buildlists -src $(K9)/lists/categories \
		-extra pornography=/tmp/hagezi-nsfw.txt -extra pornography=/tmp/stevenblack-porn.txt -out assets/lists

clean:
	rm -rf dist devdata

#!/usr/bin/env bash
set -e
echo "🔨 Compiling Pulse-tg-proxy for Windows (x64)..."
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-H windowsgui -s -w" -o pulse-tg-proxy-win.exe .

echo "🔨 Compiling for macOS (Apple Silicon & Intel universal)..."
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -ldflags="-s -w" -o pulse-tg-proxy-macos-arm64 .
GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o pulse-tg-proxy-macos-intel .

echo "✅ Build complete. Binaries ready in ./dist/"
mkdir -p dist
mv *.exe *.macos* dist/ 2>/dev/null || true

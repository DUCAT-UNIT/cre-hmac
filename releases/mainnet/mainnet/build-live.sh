#!/bin/sh
# The November release used go build -trimpath with Go's VCS stamp enabled.
# Replay ONLY the recorded inputs to Go's two VCS metadata queries in a
# temporary copy. The parent console revision does not identify this source.
set -eu
cd ..
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/.git" "$tmp/bin"
cp -R go.mod go.sum crypto datafeed internal shared "$tmp/"
mkdir "$tmp/mainnet"
cp mainnet/*.go "$tmp/mainnet/"
cat > "$tmp/bin/git" <<'GIT'
#!/bin/sh
case "$*" in
  'status --porcelain') echo '?? mainnet/' ;;
  '-c log.showsignature=false log -1 --format=%H:%ct')
    echo 'f305d5d254852d1f79adadf2bb7f1eb613d1b6db:1793393919' ;;
  *) echo "Unexpected metadata request: $*" >&2; exit 1 ;;
esac
GIT
chmod 700 "$tmp/bin/git"
(
  cd "$tmp"
  export GOENV=off GOWORK=off GOFLAGS='' GOTOOLCHAIN=go1.27.3
  export GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0
  PATH="$tmp/bin:$PATH" go build -mod=readonly -trimpath -o workflow.wasm ./mainnet
)
mkdir -p mainnet/wasm
cp "$tmp/workflow.wasm" mainnet/wasm/workflow.wasm

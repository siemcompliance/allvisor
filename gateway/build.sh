#!/bin/bash
# build.sh OUTPUT: the program, with the change in rclone/ applied on its published version (go.sum checks that it is that one)
set -euo pipefail
cd "$(dirname "$0")"; OUT=$(realpath -m "$1"); T=.work; rm -rf $T; mkdir $T; trap 'chmod -R u+w .work; rm -rf .work' EXIT
go mod download github.com/rclone/rclone; D=$(go list -m -f '{{.Dir}}' github.com/rclone/rclone)
cp -r "$D" "$T/rclone"; chmod -R u+w "$T/rclone"; for p in rclone/*.patch; do patch -s -p1 -d "$T/rclone" < "$p"; done
cp go.mod "$T/gw.mod"; cp go.sum "$T/gw.sum"; go mod edit -replace "github.com/rclone/rclone=./$T/rclone" "$T/gw.mod"
CGO_ENABLED=0 go build -modfile="$T/gw.mod" -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$OUT" .

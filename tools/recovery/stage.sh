#!/usr/bin/env bash
# Stage test media from two local commits. Keep the lab outside the checkout.
set -euo pipefail
umask 077
out=$1
mkdir "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
docker=(docker --context colima)
test "$("${docker[@]}" info --format '{{.Name}}')" = colima
for pair in "previous:$2" "current:$3"; do
    name=${pair%%:*}
    rev=$(git rev-parse --verify "${pair#*:}^{commit}")
    echo "Building $name $rev"
    mkdir "$work/$name"
    git archive "$rev" Dockerfile .dockerignore Cargo.toml Cargo.lock src static templates |
        tar -x -C "$work/$name"
    version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$work/$name/Cargo.toml" | head -1)
    "${docker[@]}" image ls -aq --no-trunc > "$work/existing"
    "${docker[@]}" build --iidfile "$work/id" --build-arg "VERSION=$version" \
        --build-arg "VCS_REF=$rev" "$work/$name"
    id=$(cat "$work/id")
    "${docker[@]}" image save -o "$out/$name.tar" "$id"
    printf '%s\n%s\n' "$rev" "$id" > "$out/$name.id"
    if ! grep -Fxq "$id" "$work/existing"; then
        "${docker[@]}" image rm "$id"
    fi
done
cp tools/recovery/{drill,standins}.py "$out/"
(cd "$out" && python3 -B drill.py configure && shasum -a 256 -- *.tar *.id *.env *.py > SHA256SUMS)
echo 'Staged both test images and configurations'

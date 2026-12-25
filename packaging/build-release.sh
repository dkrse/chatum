#!/bin/sh
# Creates target/dist/chatum-<version>-<system>.tar.gz: on Linux for x86_64 and aarch64 with glibc
# 2.27 or newer (Ubuntu 18.04, Debian 10, Fedora, Arch, ...), on FreeBSD for that computer.
set -eu
cd "$(dirname "$0")/.."
glibc=2.27
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
mkdir -p target/dist

# pack <name> <directory with programs> <system> <processor> <what it needs>
pack() {
    name=chatum-$version-$1
    dir=$(mktemp -d)
    mkdir "$dir/$name"
    install -m755 "$2/chatum" "$2/chatumd" "$dir/$name"
    install -m644 README.md CHANGELOG.md LICENSE systemd/chatumd.service "$dir/$name"
    sed "s/@OS@/$3/; s/@ARCH@/$4/; s/@NEEDS@/$5/" packaging/install.sh > "$dir/$name/install.sh"
    chmod 755 "$dir/$name/install.sh"
    tar -czf "target/dist/$name.tar.gz" $owner -C "$dir" "$name"
    rm -r "$dir"
    echo "target/dist/$name.tar.gz"
}

if [ "$(uname -s)" = FreeBSD ]; then
    cargo build --release --locked
    owner="--uid 0 --gid 0"
    pack "freebsd-$(uname -m)" target/release FreeBSD "$(uname -m)" \
        "FreeBSD $(uname -r | cut -d. -f1) or newer"
    exit
fi
cargo zigbuild --release --locked \
    --target "x86_64-unknown-linux-gnu.$glibc" --target "aarch64-unknown-linux-gnu.$glibc"
owner="--owner=0 --group=0"
for arch in x86_64 aarch64; do
    pack "$arch" "target/$arch-unknown-linux-gnu/release" Linux "$arch" \
        "Linux with glibc $glibc or newer"
done

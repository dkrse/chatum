#!/bin/sh
# Tests the archive for this computer from target/dist: install, install again, remove.
# Everything runs in a sandbox without the real home, processes and network, because the installer
# stops every chatumd of the user. Needs bwrap (package bubblewrap) and bash.
#   packaging/test-install.sh [older archive to upgrade from]
set -eu
if [ "${1:-}" != inside ]; then
    cd "$(dirname "$0")/.."
    version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
    new=target/dist/chatum-$version-$(uname -m).tar.gz
    old=${1:-$new}
    for with in without-systemd with-systemd; do
        # The home is small, so that it can be filled.
        timeout 100 bwrap --ro-bind / / --tmpfs /run --tmpfs /tmp --size 60000000 --tmpfs /home \
            --dev /dev --proc /proc --unshare-pid --unshare-net --die-with-parent --clearenv \
            --setenv PATH /usr/bin:/bin --setenv HOME /home/t \
            --ro-bind "$new" /tmp/new.tar.gz --ro-bind "$old" /tmp/old.tar.gz \
            --ro-bind packaging/test-install.sh /tmp/test.sh sh /tmp/test.sh inside "$with"
        echo "ok: $with"
    done
    exit
fi

bad() { echo "FAILED: $*" >&2; exit 1; }
unpack() { mkdir -p "/tmp/$1" && tar -xzf "/tmp/$1.tar.gz" -C "/tmp/$1" --strip-components=1; }
mkdir -p "$HOME/dotfiles"
cd "$HOME"
if [ "$2" = with-systemd ]; then
    # Stands for systemd: writes down what it is asked for, and runs the daemon.
    mkdir /tmp/fake
    cat > /tmp/fake/systemctl <<'END'
#!/bin/sh
echo "$*" >> /tmp/calls
case "$*" in
    *restart*) "$HOME/.local/bin/chatumd" > /tmp/daemon.log 2>&1 & ;;
esac
END
    printf '#!/bin/sh\necho "loginctl $*" >> /tmp/calls\n' > /tmp/fake/loginctl
    chmod 755 /tmp/fake/*
    PATH=/tmp/fake:$PATH
fi
unpack old
unpack new

# The settings are a link, as many people have them, with their own permissions.
echo "alias mine='true'" > dotfiles/bashrc
chmod 640 dotfiles/bashrc
ln -s dotfiles/bashrc .bashrc
cp dotfiles/bashrc /tmp/before

/tmp/old/install.sh > /tmp/log 2>&1 || bad "install: $(cat /tmp/log)"
id=$(.local/bin/chatum id)
.local/bin/chatum list > /dev/null || bad "the daemon does not answer"
/tmp/new/install.sh > /tmp/log 2>&1 || bad "install again: $(cat /tmp/log)"
.local/bin/chatum list > /dev/null || bad "the daemon does not answer after the upgrade"
[ "$(.local/bin/chatum id)" = "$id" ] || bad "another ID"
[ "$(.local/bin/chatum version)" = "$(/tmp/new/chatum version)" ] || bad "old version"
[ "$(grep -c "added by chatum" .bashrc)" = 1 ] || bad "PATH is not set exactly once"
if [ "$2" = with-systemd ]; then
    [ -f .config/systemd/user/chatumd.service ] || bad "no service"
    grep -q "enable chatumd" /tmp/calls || bad "the service is not enabled"
    grep -q "loginctl enable-linger" /tmp/calls || bad "no linger"
else
    [ -f .config/autostart/chatumd.desktop ] || bad "no autostart"
fi

# A full disk, and somebody who takes everything that is freed: settings must survive.
i=0
while [ $i -lt 20000 ]; do echo "# my setting $i"; i=$((i + 1)); done >> dotfiles/bashrc
cp dotfiles/bashrc /tmp/full
dd if=/dev/zero of=fill bs=64k 2> /dev/null || true
(while :; do dd if=/dev/zero bs=4k >> fill2 2> /dev/null || true; done) &
eater=$!
/tmp/new/install.sh remove > /tmp/log 2>&1 || true
kill $eater
wait $eater 2> /dev/null || true
cmp /tmp/full dotfiles/bashrc || {
    grep -v "added by chatum" /tmp/full | cmp - dotfiles/bashrc || bad "settings of the shell are damaged"
}
rm -f fill fill2

/tmp/new/install.sh remove > /tmp/log 2>&1 || bad "remove: $(cat /tmp/log)"
[ -L .bashrc ] || bad ".bashrc is not a link any more"
[ "$(stat -c %a dotfiles/bashrc)" = 640 ] || bad "other permissions of .bashrc"
! grep -q "added by chatum" .bashrc || bad "PATH stays"
[ "$(head -1 .bashrc)" = "$(cat /tmp/before)" ] || bad "own settings are lost"
[ "$(ls -A dotfiles)" = bashrc ] || bad "something is left: $(ls -A dotfiles)"
for f in .local/bin/chatum .local/bin/chatumd .config/systemd/user/chatumd.service \
    .config/autostart/chatumd.desktop; do
    [ ! -e "$f" ] || bad "$f stays"
done
for p in /proc/[0-9]*; do
    [ "$(cat "$p/comm" 2> /dev/null)" != chatumd ] || readlink "$p/exe" > /dev/null 2>&1 &&
        [ "$(cat "$p/comm" 2> /dev/null)" = chatumd ] && bad "chatumd still runs"
done
[ -f .local/share/chatum/identity.key ] && [ -f .local/share/chatum/chatum.db ] || bad "no history"

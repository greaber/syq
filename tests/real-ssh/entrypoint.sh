#!/bin/sh
set -eu

endpoint() {
    test -r /run/lab/authorized_keys
    # The mounted key keeps the host account's UID, which may belong to any
    # account in this image. sshd's StrictModes accepts a root-owned copy.
    install -m 0644 -o root -g root /run/lab/authorized_keys /etc/ssh/lab_authorized_keys
    install -d -m 0700 -o syq -g syq /home/syq/.ssh
    # Give the second test account its own correctly owned copy as well.
    long_home=$(getent passwd longhome | cut -d: -f6)
    install -d -m 0700 -o longhome -g syq "$long_home/.ssh"
    install -m 0600 -o longhome -g syq /run/lab/authorized_keys "$long_home/.ssh/authorized_keys"
    install -d -m 0755 /run/sshd
    ssh-keygen -q -t ed25519 -N '' -f /run/sshd/ssh_host_ed25519_key
    # A second host key type: a client that knows only this one must still
    # be offered it.
    ssh-keygen -q -t ecdsa -b 256 -N '' -f /run/sshd/ssh_host_ecdsa_key
    if [ -n "${SYQ_REAL_SSH_BLOCKED_TCP_PORT:-}" ]; then
        iptables -w -A INPUT -p tcp \
            --dport "$SYQ_REAL_SSH_BLOCKED_TCP_PORT" \
            -j REJECT --reject-with tcp-reset
        iptables -w -C INPUT -p tcp \
            --dport "$SYQ_REAL_SSH_BLOCKED_TCP_PORT" \
            -j REJECT --reject-with tcp-reset
    fi
    if [ -n "${SYQ_REAL_SSH_GUARDED_PORTS:-}" ]; then
        # As where only SSH is open: nothing gets in but answers to what this
        # host has sent.
        for protocol in tcp udp; do
            iptables -w -A INPUT -p "$protocol" \
                --dport "$SYQ_REAL_SSH_GUARDED_PORTS" \
                -m conntrack ! --ctstate ESTABLISHED -j DROP
        done
    fi
    if [ "${SYQ_REAL_SSH_RETURN_FORWARDING:-0}" = 1 ]; then
        # OpenSSH 7.8 and later gate remote Unix sockets on TCP forwarding as well.
        # Only the source needs return forwarding; the destination keeps it disabled.
        printf 'AllowTcpForwarding remote\nAllowStreamLocalForwarding remote\n' > /etc/ssh/sshd_config.d/00-return.conf
    fi
    if [ "${SYQ_REAL_SSH_ROOT_LOGIN:-0}" = 1 ]; then
        # A root download needs a real root enrollment, so this endpoint alone
        # lets root log in with the lab key. sshd keeps the first
        # PermitRootLogin it reads, which applies to any user ID 0, and
        # AllowUsers lines add to each other.
        printf 'PermitRootLogin prohibit-password\nAllowUsers root toor\n' > /etc/ssh/sshd_config.d/00-root.conf
        # toor is another name for user ID 0, listed after root, so user ID
        # 0 is still called root. Its key login comes from the lab's shared
        # authorized keys.
        if ! getent passwd toor >/dev/null; then
            useradd --non-unique --uid 0 --gid 0 --no-create-home --home-dir /home/toor --shell /bin/sh toor
            # Locked to passwords (as root is) but not to keys: `*` keeps su
            # from accepting an empty password.
            usermod -p '*' toor
        fi
        install -d -m 0700 -o root -g root /home/toor
        test "$(getent passwd 0 | cut -d: -f1)" = root
    fi
    /usr/sbin/sshd -t -f /etc/ssh/sshd_config
    if [ -n "${SYQ_REAL_SSH_EXPECT_MAX_SESSIONS:-}" ]; then
        effective_max_sessions=$(
            /usr/sbin/sshd -T -f /etc/ssh/sshd_config |
                awk '$1 == "maxsessions" { print $2 }'
        )
        test "$effective_max_sessions" = "$SYQ_REAL_SSH_EXPECT_MAX_SESSIONS"
    fi
    exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
}

runner() {
    if [ "${SYQ_REAL_SSH_SUITE:-core}" = core ] && [ "${SYQ_REAL_SSH_ROOT_SECURITY:-1}" = 1 ]; then
        python3 /usr/local/libexec/syq-test-root-security.py
    fi
    test -r /run/lab/id_ed25519
    install -d -m 0700 -o syq -g syq /home/syq/.ssh
    install -m 0600 -o syq -g syq /run/lab/id_ed25519 /home/syq/.ssh/id_ed25519
    # Bind-mounted ownership comes from the runner host and may match another
    # container account. Only root may traverse the original private-key mount;
    # the laptop account uses its correctly owned installed copy above.
    chown root:root /run/lab
    chmod 0700 /run/lab
    if [ "${SYQ_REAL_SSH_SUITE:-core}" = core ]; then
        # A separate unprivileged requester on the runner gives bridge tests
        # four roles without another container or access to the laptop's key.
        install -d -m 0755 /run/sshd
        ssh-keygen -y -f /home/syq/.ssh/id_ed25519 > /etc/ssh/lab_authorized_keys
        chmod 0644 /etc/ssh/lab_authorized_keys
        ssh-keygen -q -t ed25519 -N '' -f /run/sshd/ssh_host_ed25519_key
        ssh-keygen -q -t ecdsa -b 256 -N '' -f /run/sshd/ssh_host_ecdsa_key
        sed 's/ListenAddress 0.0.0.0/ListenAddress 127.0.0.1/' \
            /etc/ssh/sshd_config > /run/sshd/requester_config
        printf 'AllowTcpForwarding remote\nAllowStreamLocalForwarding remote\n' \
            > /etc/ssh/sshd_config.d/00-return.conf
        /usr/sbin/sshd -t -f /run/sshd/requester_config
        /usr/sbin/sshd -e -f /run/sshd/requester_config
    fi
    exec runuser -u syq -- env \
        HOME=/home/syq \
        LOGNAME=syq \
        PATH=/usr/local/bin:/usr/bin:/bin \
        USER=syq \
        SYQ_TEST_SSH_SCRIPT=1 \
        /usr/local/libexec/syq-real-ssh-scenarios
}

case "${1:-}" in
    endpoint) endpoint ;;
    runner) runner ;;
    *)
        echo 'usage: syq-real-ssh-entrypoint endpoint|runner' >&2
        exit 2
        ;;
esac

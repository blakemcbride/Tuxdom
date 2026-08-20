#
# tuxdom client package.
#
# Installing this package puts the software on a computer.  It deliberately does
# NOT change how the computer authenticates -- that happens only when an
# administrator runs "tuxdom join", and is undone by "tuxdom
# leave".  Installing a package should never be able to lock anyone out, so the
# scriptlets here touch nothing in /etc/pam.d or /etc/nsswitch.conf.
#
# The one exception is the sudoers drop-in, which is safe by construction: it
# references a group that does not resolve until an agent is running and
# serving policy, so on an unjoined machine it grants nobody anything.
#

%global tux_version 0.1.0
%global debug_package %{nil}

Name:           tuxdom-client
Version:        %{tux_version}
Release:        1%{?dist}
Summary:        Domain services for Linux - client for managed computers

License:        Apache-2.0
URL:            https://example.com/tuxdom
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pam-devel
BuildRequires:  openssl-devel
BuildRequires:  libcurl-devel
BuildRequires:  jansson-devel
BuildRequires:  libargon2-devel
BuildRequires:  libselinux-devel
BuildRequires:  selinux-policy-devel
BuildRequires:  systemd-rpm-macros

#  Kerberos.  Declared rather than installed on demand: a machine that
#  fetches a policy naming a realm must be able to act on it immediately,
#  and discovering a missing package at that moment would mean the
#  organization's authentication silently does not reach this computer.
Requires:       krb5-workstation
Requires:       pam_krb5
Requires:       authselect
Requires:       pam
Requires:       openssl-libs
Requires:       libcurl
Requires:       jansson
Requires:       libargon2
Requires:       sudo
Requires(post): policycoreutils
Requires(postun): policycoreutils

%description
Lets a Linux computer authenticate and authorize users defined on a central
Tuxdom server, with an offline credential cache so laptops keep working
away from the network.

Installing this package does not change how the computer authenticates.  Run
"tuxdom join <server>" to do that, and "tuxdom leave" to undo it.

%prep
%autosetup -n %{name}-%{version}

%build
make -C client %{?_smp_mflags}
make -C client/selinux -f /usr/share/selinux/devel/Makefile tuxdom.pp

%install
# Fedora 42 merged /usr/sbin into /usr/bin, so %{_sbindir} and %{_bindir} are the
# same directory here.  Pass both explicitly rather than letting the Makefile
# derive "sbin" from PREFIX, which lands the agent somewhere %files cannot see.
make -C client install DESTDIR=%{buildroot} PREFIX=%{_prefix} LIBDIR=%{_libdir} \
     SBINDIR=%{_sbindir} BINDIR=%{_bindir} SECDIR=%{_libdir}/security

install -d %{buildroot}%{_datadir}/selinux/packages
install -m 0644 client/selinux/tuxdom.pp %{buildroot}%{_datadir}/selinux/packages/


%post
%systemd_post tuxdom-agent.service

# Restart sshd so it picks up the AuthorizedKeysCommand drop-in.
#
# A reload is NOT enough -- it was tried, and sshd went on refusing central keys
# with no message saying why, while "sshd -T" happily printed the new setting.
# That combination is the worst kind of failure to debug: the configuration
# looks applied and the behaviour is unchanged.
#
# Restart rather than fail if sshd is absent or not running -- a package must
# not fail to install because a machine has no ssh server, and must not start
# one that was deliberately switched off.
if [ -x /usr/bin/systemctl ] && /usr/bin/systemctl is-active --quiet sshd 2>/dev/null; then
    /usr/bin/systemctl restart sshd >/dev/null 2>&1 || :
fi

# Load the SELinux policy and label the files it covers.  Without this the agent
# starts and unconfined shells work, but every confined login path -- sshd,
# sudo, gdm, logind -- is denied when it tries to reach the agent socket, which
# is the kind of failure that looks like "login is broken on some machines".
#
# semodule's failure is reported, not swallowed.  A module that fails to load
# leaves the machine with no policy at all rather than a partial one, and the
# install otherwise succeeds in silence -- the package looks fine and every
# confined login is denied.  The install is still allowed to complete (an
# unloadable policy must not strand a half-installed package), but the reason
# is printed where an administrator will see it.
if [ -x /usr/sbin/semodule ]; then
    if ! semodule_out=$(/usr/sbin/semodule -i %{_datadir}/selinux/packages/tuxdom.pp 2>&1); then
        echo "warning: tuxdom SELinux policy failed to load:" >&2
        echo "$semodule_out" >&2
        echo "warning: central logins will be denied on this computer until it loads." >&2
        echo "warning: run: semodule -i %{_datadir}/selinux/packages/tuxdom.pp" >&2
    fi
    # Label the agent by both names.  On a merged-usr system %{_sbindir} is a
    # symlink to %{_bindir} and the two restorecon calls address the same file;
    # on a system with a real /usr/sbin only one of them exists.
    /sbin/restorecon -F %{_bindir}/tuxdom-agent 2>/dev/null || :
    /sbin/restorecon -F %{_sbindir}/tuxdom-agent 2>/dev/null || :
    /sbin/restorecon -R /var/lib/tuxdom /run/tuxdom 2>/dev/null || :
fi

%preun
%systemd_preun tuxdom-agent.service

# A package removal must not leave the machine wired to a module that is about
# to disappear.  Unwire first; this is a no-op on a computer that never joined.
if [ $1 -eq 0 ]; then
    if [ -x %{_bindir}/tuxdom ] && [ -f /etc/tuxdom/agent.conf ]; then
        %{_bindir}/tuxdom leave >/dev/null 2>&1 || :
    fi
    if [ -x %{_libexecdir}/tuxdom/tuxdom-pam-wire ]; then
        %{_libexecdir}/tuxdom/tuxdom-pam-wire disable >/dev/null 2>&1 || :
    fi
fi

%postun
%systemd_postun_with_restart tuxdom-agent.service

if [ $1 -eq 0 ]; then
    if [ -x /usr/sbin/semodule ]; then
        /usr/sbin/semodule -r tuxdom 2>/dev/null || :
    fi
    rm -rf /var/lib/tuxdom /run/tuxdom 2>/dev/null || :
fi

%files
%{_sbindir}/tuxdom-agent
%{_bindir}/tuxdom
%{_libdir}/libnss_tuxdom.so.2
%{_libdir}/security/pam_tuxdom.so
%dir %{_libexecdir}/tuxdom
%{_libexecdir}/tuxdom/tuxdom-pam-wire
%{_libexecdir}/tuxdom/tuxdom-authselect
%{_libexecdir}/tuxdom/tuxdom-pam-auth-update
%{_unitdir}/tuxdom-agent.service
%{_tmpfilesdir}/tuxdom.conf
%config(noreplace) %attr(0440,root,root) /etc/sudoers.d/50-tuxdom
#  The sshd drop-in.  noreplace for the same reason as the others: an
#  administrator who has edited it meant to.
%config(noreplace) /etc/ssh/sshd_config.d/60-tuxdom.conf
# Ships on Fedora too, where nothing loads it.  Keeping one install path for
# both distributions is worth more than saving a 1.7 KB file that no AppArmor
# on this system will ever read.
%dir /etc/apparmor.d/local
%config(noreplace) /etc/apparmor.d/local/unix-chkpwd
%{_datadir}/selinux/packages/tuxdom.pp
%{_mandir}/man8/tuxdom.8*

%changelog
* Wed Aug 12 2026 tuxdom <noreply@example.com> - 0.1.0-1
- Phase 2: join starts the agent, so enrolling a computer is one command.
- Package installs the SELinux policy module and unwires cleanly on removal.

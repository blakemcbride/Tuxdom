#
# tuxdom server package.
#
# Installing this package puts the software on a machine and does nothing else.
# It creates no database, generates no keys, and starts nothing --- that is
# "tuxdom-server setup", one command, run when the administrator is ready.
# A package install that silently created a database and generated the secret
# which grants root across the whole organization would be a surprising thing
# for "dnf install" to do, and it would fail outright on the ordinary machine
# whose PostgreSQL lives somewhere else.
#
# Tomcat is bundled rather than taken from the distribution.  Kiss requires
# Servlet 6.1 (Jakarta EE 11), which is Tomcat 11; Fedora 44 ships Tomcat 10.1
# (Servlet 6.0), so the packaged Tomcat is not merely preferred here, it is the
# only one the application can run on.  Only bin/, lib/ and conf/ are shipped:
# Tomcat's own webapps --- docs, examples, and the manager application --- are
# left out deliberately, since a management console reachable on the same port
# as the identity server is an attack surface with no purpose here.
#

%global tux_version 0.1.0
%global debug_package %{nil}
%global __jar_repack %{nil}
%global tux_share %{_datadir}/tuxdom-server
%global tux_state /var/lib/tuxdom-server
%global tux_log   /var/log/tuxdom-server
%global tux_backup /var/backups/tuxdom

Name:           tuxdom-server
Version:        %{tux_version}
Release:        1%{?dist}
Summary:        Domain services for Linux - central server

License:        Apache-2.0
URL:            https://example.com/tuxdom
Source0:        %{name}-%{version}.tar.gz
Source1:        tuxdom-server.sysusers

BuildArch:      noarch
BuildRequires:  systemd-rpm-macros

# Java 21 is the floor Kiss builds against.  Fedora 44 ships 25; the dependency
# is expressed as a version rather than a package name so a machine with any
# supported JDK satisfies it.
Requires:       java-headless >= 1:21
Requires:       postgresql
#  Kerberos.  Declared here rather than installed on demand so that a
#  server which can be asked to create a realm always can -- an
#  administrator pressing the button should not discover a missing package.
Requires:       krb5-server
Requires:       krb5-workstation
# The client tools (psql, pg_dump) are always needed -- backup and restore use
# them even against a remote database.  The server is only needed for the usual
# case of a database on this machine, so it is recommended rather than required:
# a deployment pointing at a database elsewhere should not be made to install one
# here it will never start.
Recommends:     postgresql-server
Requires:       openssl
Requires:       curl
%{?sysusers_requires_compat}
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
The central server for Tuxdom: a web console for managing users, groups,
computers and access rules, and the machine-facing API that managed computers
authenticate against.

Installing this package does not configure anything.  Run
"tuxdom-server setup" to create the database, generate this server's
keys, and start it.

%prep
%autosetup -n %{name}-%{version}

%build
# Nothing is compiled here.  The application is built by build-server-rpm.sh
# before the tarball is staged, because building it requires the Kiss "bld"
# tool, a JDK, and network access to fetch the framework's dependencies --- none
# of which belong inside an rpmbuild, and the last of which is not available in
# a clean build root at all.

%install
install -d %{buildroot}%{tux_share}
install -d %{buildroot}%{tux_share}/tomcat
install -d %{buildroot}%{_sysconfdir}/tuxdom/tomcat
install -d %{buildroot}%{tux_state}/tomcat/webapps
install -d %{buildroot}%{tux_state}/tomcat/work
install -d %{buildroot}%{tux_state}/tomcat/temp
install -d %{buildroot}%{tux_state}/tls
install -d %{buildroot}%{tux_log}
install -d %{buildroot}%{tux_backup}
install -d %{buildroot}%{_bindir}
install -d %{buildroot}%{_unitdir}
install -d %{buildroot}%{_mandir}/man8
install -d %{buildroot}%{_sysusersdir}

# The application and the things setup needs to build a configuration from.
install -m 0644 stage/tuxdom.war      %{buildroot}%{tux_share}/tuxdom.war
install -m 0644 admin/schema.sql             %{buildroot}%{tux_share}/schema.sql
install -m 0644 packaging/server-files/server.ini.template %{buildroot}%{tux_share}/server.ini.template

# CATALINA_HOME: read-only, package-owned, replaced wholesale on upgrade.
cp -a stage/tomcat/bin %{buildroot}%{tux_share}/tomcat/
cp -a stage/tomcat/lib %{buildroot}%{tux_share}/tomcat/
chmod 0755 %{buildroot}%{tux_share}/tomcat/bin/*.sh

# CATALINA_BASE's configuration lives in /etc, where configuration belongs, and
# is reached through a symlink because Tomcat insists on $CATALINA_BASE/conf.
cp -a stage/tomcat/conf/web.xml              %{buildroot}%{_sysconfdir}/tuxdom/tomcat/
cp -a stage/tomcat/conf/catalina.properties  %{buildroot}%{_sysconfdir}/tuxdom/tomcat/
cp -a stage/tomcat/conf/context.xml          %{buildroot}%{_sysconfdir}/tuxdom/tomcat/
# Tomcat's stock logging configuration is kept as-is.  It writes to
# ${catalina.base}/logs, which is a symlink to %{tux_log}, so the files land in
# the right place without the file having to know that.
cp -a stage/tomcat/conf/logging.properties   %{buildroot}%{_sysconfdir}/tuxdom/tomcat/
install -m 0644 packaging/server-files/server.xml  %{buildroot}%{_sysconfdir}/tuxdom/tomcat/server.xml
ln -s %{_sysconfdir}/tuxdom/tomcat    %{buildroot}%{tux_state}/tomcat/conf
ln -s %{tux_log}                              %{buildroot}%{tux_state}/tomcat/logs

install -m 0755 admin/bin/tuxdom-server %{buildroot}%{_bindir}/tuxdom-server
install -d -m 0755 %{buildroot}%{_libexecdir}/tuxdom-server
install -m 0700 packaging/server-files/tuxdom-kerberos %{buildroot}%{_libexecdir}/tuxdom-server/tuxdom-kerberos
install -m 0644 packaging/server-files/tuxdom-kerberosd.socket %{buildroot}%{_unitdir}/tuxdom-kerberosd.socket
install -m 0644 packaging/server-files/tuxdom-kerberosd@.service %{buildroot}%{_unitdir}/tuxdom-kerberosd@.service
install -m 0644 packaging/server-files/tuxdom-server.service %{buildroot}%{_unitdir}/tuxdom-server.service
install -m 0644 packaging/server-files/tuxdom-server-backup.service %{buildroot}%{_unitdir}/tuxdom-server-backup.service
install -m 0644 packaging/server-files/tuxdom-server-backup.timer   %{buildroot}%{_unitdir}/tuxdom-server-backup.timer
install -m 0644 docs/tuxdom-server.8  %{buildroot}%{_mandir}/man8/tuxdom-server.8
install -m 0644 %{SOURCE1} %{buildroot}%{_sysusersdir}/tuxdom-server.conf

%pre
%sysusers_create_compat %{SOURCE1}

%post
%systemd_post tuxdom-server.service tuxdom-server-backup.timer

# Deploy the application into this instance.
#
# The service is stopped first and started again afterwards, rather than
# replaced underneath and restarted.  Replacing a 60 MB WAR under a running
# Tomcat gives two failures at once: the running instance loses the files it is
# serving from, and the instance that starts next can read a WAR that is still
# being written ("zip END header not found").  Stopping first removes the window
# entirely, and costs a few seconds of downtime during an upgrade that was going
# to restart the service anyway.
#
# Both the exploded directory and the WAR are removed before copying. Tomcat
# deploys a directory in preference to a WAR of the same name, so a deploy that
# failed halfway leaves a partial ROOT/ that every later start serves instead of
# the real application -- 404 on every request, while the log says "startup in
# 70 milliseconds" and the service reports active.  That failure is silent and
# survives restarts, which makes it worth two lines here.
tux_was_active=0
if systemctl is-active --quiet tuxdom-server 2>/dev/null; then
    tux_was_active=1
    systemctl stop tuxdom-server >/dev/null 2>&1 || :
fi

rm -rf %{tux_state}/tomcat/webapps/ROOT %{tux_state}/tomcat/webapps/ROOT.war
rm -rf %{tux_state}/tomcat/work/* 2>/dev/null || :
cp -f %{tux_share}/tuxdom.war %{tux_state}/tomcat/webapps/ROOT.war
chown -R tuxdom:tuxdom %{tux_state} %{tux_log} 2>/dev/null || :

# Only restart what was already running.  A fresh install still starts nothing.
if [ "$tux_was_active" -eq 1 ]; then
    systemctl start tuxdom-server >/dev/null 2>&1 || :
fi

if [ $1 -eq 1 ]; then
    cat <<'EOF'

  tuxdom server installed.  It is not configured or running yet.

  To create the database, generate this server's keys and start it:

      tuxdom-server setup --organization "Your Organization"

EOF
fi

%preun
%systemd_preun tuxdom-server.service tuxdom-server-backup.timer

%postun
%systemd_postun_with_restart tuxdom-server.service

# A removal leaves the database, the configuration, and above all the policy
# signing key alone.  Deleting the signing key would force every enrolled
# computer in the organization to re-enroll, which is not a thing "dnf remove"
# should be able to do; an administrator who genuinely wants it gone can delete
# the directory, having been told what is in it.
if [ $1 -eq 0 ]; then
    rm -rf %{tux_state}/tomcat/webapps/ROOT %{tux_state}/tomcat/webapps/ROOT.war
    rm -rf %{tux_state}/tomcat/work/* %{tux_state}/tomcat/temp/* 2>/dev/null || :
    echo "tuxdom-server: %{tux_state} has been left in place."
    echo "  It holds the policy signing key.  Deleting it means every enrolled"
    echo "  computer must re-enroll."
fi

%files
%dir %{tux_share}
%{tux_share}/tuxdom.war
%{tux_share}/schema.sql
%{tux_share}/server.ini.template
%{tux_share}/tomcat
%{_bindir}/tuxdom-server
%dir %{_libexecdir}/tuxdom-server
%attr(0700,root,root) %{_libexecdir}/tuxdom-server/tuxdom-kerberos
%{_unitdir}/tuxdom-kerberosd.socket
%{_unitdir}/tuxdom-kerberosd@.service
%{_unitdir}/tuxdom-server.service
%{_unitdir}/tuxdom-server-backup.service
%{_unitdir}/tuxdom-server-backup.timer
%{_mandir}/man8/tuxdom-server.8*
%{_sysusersdir}/tuxdom-server.conf

%dir %attr(0750,root,tuxdom) %{_sysconfdir}/tuxdom
%dir %attr(0750,root,tuxdom) %{_sysconfdir}/tuxdom/tomcat
%config(noreplace) %{_sysconfdir}/tuxdom/tomcat/server.xml
%config(noreplace) %{_sysconfdir}/tuxdom/tomcat/web.xml
%config(noreplace) %{_sysconfdir}/tuxdom/tomcat/catalina.properties
%config(noreplace) %{_sysconfdir}/tuxdom/tomcat/context.xml
%config(noreplace) %{_sysconfdir}/tuxdom/tomcat/logging.properties

%dir %attr(0750,tuxdom,tuxdom) %{tux_state}
%dir %attr(0750,tuxdom,tuxdom) %{tux_state}/tomcat
%dir %attr(0750,tuxdom,tuxdom) %{tux_state}/tomcat/webapps
%dir %attr(0750,tuxdom,tuxdom) %{tux_state}/tomcat/work
%dir %attr(0750,tuxdom,tuxdom) %{tux_state}/tomcat/temp
%dir %attr(0750,root,tuxdom) %{tux_state}/tls
%{tux_state}/tomcat/conf
%{tux_state}/tomcat/logs
%dir %attr(0750,tuxdom,tuxdom) %{tux_log}
# Root only: every file here holds the policy signing key and the database
# password.  Owned by the package so the backup unit's ProtectSystem=strict
# namespace can always be set up -- a ReadWritePaths that does not exist
# makes the unit fail to start at all, before it can create it.
%dir %attr(0700,root,root) %{tux_backup}

%changelog
* Thu Aug 13 2026 tuxdom <noreply@example.com> - 0.1.0-1
- First server package: bundled Tomcat 11, systemd unit, and one-command setup.

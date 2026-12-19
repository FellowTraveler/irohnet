%undefine dist
%global debug_package %{nil}

Name:           irohnet
Version:        %{irohnet_version}
Release:        1
Summary:        Private deny-by-default mesh VPN over iroh QUIC and EasyTier
License:        LGPL-3.0-only
URL:            https://github.com/FellowTraveler/irohnet

Source0:        irohnet
Source1:        irohnet.service
Source2:        irohnet@.service
Source3:        irohnet.sysusers
Source4:        LICENSE
Source5:        README.md
Source6:        OPERATIONS.md

BuildRequires:  systemd-rpm-macros
%{?systemd_requires}
%{?sysusers_requires_compat}

%description
Private, deny-by-default IPv4 mesh VPN pairing EasyTier TUN/routing with
iroh QUIC (post-quantum hybrid X25519MLKEM768 key exchange) and an
offline-admin-signed membership and policy trust boundary.

%prep
%setup -c -T
cp -p %{SOURCE4} LICENSE
cp -p %{SOURCE5} README.md
cp -p %{SOURCE6} OPERATIONS.md

%build
# Binary is built outside rpmbuild so one glibc-compatible artifact serves
# Fedora 44, Fedora 45, and other recent RPM distributions.

%install
install -D -m 0755 %{SOURCE0} %{buildroot}%{_bindir}/irohnet
ln -s irohnet %{buildroot}%{_bindir}/meshctl

install -d -m 0755 %{buildroot}%{_unitdir}
sed 's|/usr/local/bin/irohnet|%{_bindir}/irohnet|g' %{SOURCE1} \
    > %{buildroot}%{_unitdir}/irohnet.service
sed 's|/usr/local/bin/irohnet|%{_bindir}/irohnet|g' %{SOURCE2} \
    > %{buildroot}%{_unitdir}/irohnet@.service
chmod 0644 %{buildroot}%{_unitdir}/irohnet.service %{buildroot}%{_unitdir}/irohnet@.service

install -D -m 0644 %{SOURCE3} %{buildroot}%{_sysusersdir}/irohnet.conf

install -d -m 0750 %{buildroot}%{_sysconfdir}/irohnet
install -d -m 0750 %{buildroot}%{_sharedstatedir}/irohnet

%pre
%{?sysusers_create_compat:%sysusers_create_compat %{SOURCE3}}

%post
%systemd_post irohnet.service

%preun
%systemd_preun irohnet.service
if [ $1 -eq 0 ] && [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl --no-reload disable --now 'irohnet@*.service' >/dev/null 2>&1 || :
fi

%postun
%systemd_postun_with_restart irohnet.service
if [ $1 -ge 1 ] && [ -x /usr/bin/systemctl ]; then
    /usr/bin/systemctl try-restart 'irohnet@*.service' >/dev/null 2>&1 || :
fi

%files
%license LICENSE
%doc README.md OPERATIONS.md
%{_bindir}/irohnet
%{_bindir}/meshctl
%{_unitdir}/irohnet.service
%{_unitdir}/irohnet@.service
%{_sysusersdir}/irohnet.conf
%dir %attr(0750,root,irohnet) %{_sysconfdir}/irohnet
%dir %attr(0750,irohnet,irohnet) %{_sharedstatedir}/irohnet

%changelog
* Sat Dec 19 2026 FellowTraveler <https://github.com/FellowTraveler/irohnet> - %{irohnet_version}-1
- Official irohnet RPM release packaging (/usr/bin/irohnet, systemd units, sysusers.d)

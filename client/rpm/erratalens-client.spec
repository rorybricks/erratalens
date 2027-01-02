Name: erratalens-client
Version: 0.1.0
Release: 12%{?dist}
Summary: ErrataLens inventory agent
License: Apache-2.0
Source0: %{name}-%{version}.tar.gz
BuildArch: noarch
%if 0%{?suse_client}
Requires: python3, rpm, zypper, systemd, ca-certificates
%else
Requires: python3, rpm, dnf, systemd, zstd
Recommends: dnf-plugins-core
%endif
%description
Read-only enterprise Linux inventory agent.
%prep
%setup -q
%install
install -Dm755 client/erratalens-client.py %{buildroot}%{_bindir}/erratalens-client
install -Dm600 client/client.conf %{buildroot}%{_sysconfdir}/erratalens/client.conf
install -Dm644 client/systemd/erratalens-client.service %{buildroot}%{_unitdir}/erratalens-client.service
install -Dm644 client/systemd/erratalens-client.timer %{buildroot}%{_unitdir}/erratalens-client.timer
%files
%license LICENSE
%{_bindir}/erratalens-client
%dir %{_sysconfdir}/erratalens
%config(noreplace) %{_sysconfdir}/erratalens/client.conf
%{_unitdir}/erratalens-client.service
%{_unitdir}/erratalens-client.timer

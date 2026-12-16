%global srcname corvus-agent

Name:           corvus-agent
Version:        %{?_version:%{_version}}%{!?_version:1.0.0}
Release:        1%{?dist}
Summary:        Security-hardened host credential rotation agent for Corvus

License:        MIT
URL:            https://github.com/mhahl/corvus
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  python3-pip
BuildRequires:  python3-setuptools
%if !(0%{?rhel} && 0%{?rhel} < 10)
BuildRequires:  python3-wheel
%endif
BuildRequires:  systemd-rpm-macros

Requires:       python3
%if 0%{?rhel} && 0%{?rhel} < 10
Requires:       python3-tomli
%endif
Requires:       openssh
Requires:       shadow-utils
%{?systemd_requires}

%description
corvus-agent automates periodic rotation of root and local user passwords
and SSH keys on Linux and FreeBSD hosts, escrowing new credentials to a
Corvus secrets vault via MachineAccount or Personal Access Tokens.

%prep
%autosetup -n %{name}-%{version}
%if 0%{?rhel} && 0%{?rhel} < 10
rm -f pyproject.toml
cat > setup.py << 'EOF'
from setuptools import find_packages, setup

setup(
    name="corvus-agent",
    version="%{version}",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    entry_points={"console_scripts": ["corvus-agent=corvus_agent.cli:main"]},
)
EOF
%endif

%build
%if 0%{?rhel} && 0%{?rhel} < 10
%{__python3} setup.py build
%else
%{__python3} -m pip wheel --no-deps --no-build-isolation --wheel-dir dist .
%endif

%install
%if 0%{?rhel} && 0%{?rhel} < 10
%{__python3} setup.py install --single-version-externally-managed --root=%{buildroot} --prefix=%{_prefix} --record=INSTALLED_FILES
%else
%{__python3} -m pip install --no-deps --no-index --find-links dist --root=%{buildroot} --prefix=%{_prefix} corvus-agent
%endif

install -d -m 0750 %{buildroot}%{_sysconfdir}/corvus
install -m 0600 packaging/config.toml.example %{buildroot}%{_sysconfdir}/corvus/config.toml

install -d -m 0700 %{buildroot}%{_sharedstatedir}/corvus-agent

install -d -m 0755 %{buildroot}%{_unitdir}
install -m 0644 packaging/systemd/corvus-agent.service %{buildroot}%{_unitdir}/corvus-agent.service
install -m 0644 packaging/systemd/corvus-agent.timer %{buildroot}%{_unitdir}/corvus-agent.timer

install -d -m 0755 %{buildroot}%{_mandir}/man8
install -d -m 0755 %{buildroot}%{_mandir}/man5
install -m 0644 packaging/man/corvus-agent.8 %{buildroot}%{_mandir}/man8/corvus-agent.8
install -m 0644 packaging/man/corvus-agent.toml.5 %{buildroot}%{_mandir}/man5/corvus-agent.toml.5

%post
%systemd_post corvus-agent.timer corvus-agent.service

%preun
%systemd_preun corvus-agent.timer corvus-agent.service

%postun
%systemd_postun_with_restart corvus-agent.timer

%files
%license LICENSE
%doc README.md packaging/config.toml.example
%{_bindir}/corvus-agent
%{python3_sitelib}/corvus_agent/
%if 0%{?rhel} && 0%{?rhel} < 10
%{python3_sitelib}/corvus_agent-*.egg-info/
%else
%{python3_sitelib}/corvus_agent-*.dist-info/
%endif
%dir %attr(0750,root,root) %{_sysconfdir}/corvus
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/corvus/config.toml
%dir %attr(0700,root,root) %{_sharedstatedir}/corvus-agent
%{_unitdir}/corvus-agent.service
%{_unitdir}/corvus-agent.timer
%{_mandir}/man8/corvus-agent.8*
%{_mandir}/man5/corvus-agent.toml.5*

%changelog
* Thu Dec 17 2026 Corvus Maintainers <security@corvus.local> - 1.0.0-1
- Corvus 1.0.0 stable release

* Mon Dec 14 2026 Corvus Maintainers <security@corvus.local> - 0.1.0-1
- Initial release of corvus-agent for RHEL 9/10 and Fedora

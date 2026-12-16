%global srcname corvus-cli

Name:           corvus-cli
Version:        %{?_version:%{_version}}%{!?_version:1.0.0}
Release:        1%{?dist}
Summary:        Command-line interface for managing Corvus secrets, RBAC, and platform settings

License:        MIT
URL:            https://github.com/mhahl/corvus
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  python3-pip
BuildRequires:  python3-setuptools
BuildRequires:  python3-wheel
BuildRequires:  python3-click
BuildRequires:  python3-pyyaml

Requires:       python3
Requires:       python3-click
Requires:       python3-pyyaml

%description
corvus-cli provides the corvus and corvus-cli commands for managing Corvus
secrets, directories, trash, RBAC roles and bindings, machine accounts,
personal access tokens, secret types, audit logs, YAML manifests, and
runtime platform settings. Supports OIDC browser device-flow login.

%prep
%autosetup -n %{name}-%{version}

%build
%{__python3} -m pip wheel --no-deps --no-build-isolation --wheel-dir dist .

%install
%{__python3} -m pip install --no-deps --no-index --find-links dist --root=%{buildroot} --prefix=%{_prefix} corvus-cli

# Generate shell completions for corvus and corvus-cli
install -d -m 0755 %{buildroot}%{_datadir}/bash-completion/completions
install -d -m 0755 %{buildroot}%{_datadir}/zsh/site-functions
install -d -m 0755 %{buildroot}%{_datadir}/fish/vendor_completions.d

PYTHONPATH=%{buildroot}%{python3_sitelib} _CORVUS_COMPLETE=bash_source %{buildroot}%{_bindir}/corvus \
  > %{buildroot}%{_datadir}/bash-completion/completions/corvus
PYTHONPATH=%{buildroot}%{python3_sitelib} _CORVUS_CLI_COMPLETE=bash_source %{buildroot}%{_bindir}/corvus-cli \
  > %{buildroot}%{_datadir}/bash-completion/completions/corvus-cli

PYTHONPATH=%{buildroot}%{python3_sitelib} _CORVUS_COMPLETE=zsh_source %{buildroot}%{_bindir}/corvus \
  > %{buildroot}%{_datadir}/zsh/site-functions/_corvus
PYTHONPATH=%{buildroot}%{python3_sitelib} _CORVUS_CLI_COMPLETE=zsh_source %{buildroot}%{_bindir}/corvus-cli \
  > %{buildroot}%{_datadir}/zsh/site-functions/_corvus-cli

PYTHONPATH=%{buildroot}%{python3_sitelib} _CORVUS_COMPLETE=fish_source %{buildroot}%{_bindir}/corvus \
  > %{buildroot}%{_datadir}/fish/vendor_completions.d/corvus.fish
PYTHONPATH=%{buildroot}%{python3_sitelib} _CORVUS_CLI_COMPLETE=fish_source %{buildroot}%{_bindir}/corvus-cli \
  > %{buildroot}%{_datadir}/fish/vendor_completions.d/corvus-cli.fish

# Install man pages
install -d -m 0755 %{buildroot}%{_mandir}/man1
install -m 0644 packaging/man/corvus.1 %{buildroot}%{_mandir}/man1/corvus.1
install -m 0644 packaging/man/corvus-cli.1 %{buildroot}%{_mandir}/man1/corvus-cli.1

%files
%license LICENSE
%doc README.md
%{_bindir}/corvus
%{_bindir}/corvus-cli
%{python3_sitelib}/corvus_cli/
%{python3_sitelib}/corvus_cli-*.dist-info/
%{_datadir}/bash-completion/completions/corvus
%{_datadir}/bash-completion/completions/corvus-cli
%{_datadir}/zsh/site-functions/_corvus
%{_datadir}/zsh/site-functions/_corvus-cli
%{_datadir}/fish/vendor_completions.d/corvus.fish
%{_datadir}/fish/vendor_completions.d/corvus-cli.fish
%{_mandir}/man1/corvus.1*
%{_mandir}/man1/corvus-cli.1*

%changelog
* Thu Dec 17 2026 Corvus Maintainers <security@corvus.local> - 1.0.0-1
- Corvus 1.0.0 stable release

* Wed Dec 16 2026 Corvus Maintainers <security@corvus.local> - 0.1.0-1
- Initial release of corvus-cli for RHEL 10 and Fedora

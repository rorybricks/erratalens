# Signed EL9, SUSE, Debian and Ubuntu repositories

## One-time setup

From a trusted Linux workstation with GnuPG and GitHub CLI authenticated
as a repository admin, review and run the following from the project root
before merging. This configures GitHub Pages for Actions deployments,
which replace the entire Pages site for this repository. Do not use this
workflow alongside another Pages site.

```bash
bash packaging/setup-pages.sh
```

The script creates a dedicated unencrypted RSA signing key in
`~/.erratalens-signing` on first use. Keep this directory private, back it
up encrypted offline and protect the revocation certificate. The private key
is also stored as the Actions environment secret `ERRATALENS_SIGNING_KEY`
in `rpm-signing`, restricted to the main branch. Protect main and review
workflow changes. The script refuses to replace an existing signing secret.
The public fingerprint is stored in the repository variable
`ERRATALENS_SIGNING_FINGERPRINT`. Distribute it to administrators separately.

A push to main runs tests and a disposable signing and DNF installation check.
When the fingerprint is configured, CI signs the tested RPM, generates
repository metadata and signs repomd.xml. A missing secret or fingerprint
mismatch fails signing. Pages serves the current EL9 build at
`https://rorybricks.github.io/erratalens/el9/`. If setup happens after merge,
the next push to main activates deployment. Bump the RPM release or version
when changing the client so DNF can detect upgrades. Historical GitHub release
RPMs remain unsigned. Use Pages for signed packages.

## Client installation

Use the [Ansible collection](../ansible/README.md) or install manually.
Replace the fingerprint below with the uppercase fingerprint supplied
independently by the administrator. Keep both RPM and metadata signature
checks enabled. If `dnf config-manager` is unavailable, install it with
`sudo dnf install dnf-plugins-core`.

```bash
(
  set -eu
  expected=REPLACE_WITH_40_HEX_DIGITS
  key=$(mktemp)
  trap 'rm -f "$key"' EXIT
  curl -fsSL https://rorybricks.github.io/erratalens/el9/RPM-GPG-KEY-ErrataLens -o "$key"
  actual=$(gpg --batch --show-keys --with-colons "$key" | awk -F: '$1=="fpr"{print $10}')
  test "$actual" = "$expected"
  sudo install -m 0644 "$key" /etc/pki/rpm-gpg/RPM-GPG-KEY-ErrataLens
  sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-ErrataLens
  sudo dnf config-manager --add-repo https://rorybricks.github.io/erratalens/el9/erratalens.repo
  sudo dnf install erratalens-client
)
```

Rocky Linux 9/10 and CentOS Stream 9/10 use the same DNF4 commands.
Fedora 42+ uses the same signed noarch package from the `el9` path.
On Fedora install `dnf5-plugins` and replace the two DNF commands above
with the following after verifying and importing the key.

```bash
sudo dnf5 config-manager addrepo --from-repofile=https://rorybricks.github.io/erratalens/el9/erratalens.repo
sudo dnf5 install erratalens-client
```

Check [repository scope and metadata availability](../client/README.md#dnf).
Follow the [client enrollment guide](../client/README.md) after installation.

Both the [Pages homepage](https://rorybricks.github.io/erratalens/) and
[EL9 repository](https://rorybricks.github.io/erratalens/el9/) list the
current signed package, public key, and metadata. The signing job generates
both pages from the files in the same deployment.

## SLES and openSUSE Leap

The SUSE RPM uses Zypper. Install curl, GnuPG and awk first, then replace
the placeholder with the administrator's independently verified fingerprint.

```bash
(
  set -eu
  expected=REPLACE_WITH_40_HEX_DIGITS
  repo=https://rorybricks.github.io/erratalens/suse
  key=$(mktemp)
  trap 'rm -f "$key"' EXIT
  curl -fsSL "$repo/RPM-GPG-KEY-ErrataLens" -o "$key"
  actual=$(gpg --batch --show-keys --with-colons "$key" | awk -F: '$1=="fpr"{print $10}')
  test "$actual" = "$expected"
  sudo rpm --import "$key"
  sudo zypper addrepo --refresh --gpgcheck-strict "$repo/" erratalens
  sudo zypper refresh erratalens
  sudo zypper install --from erratalens erratalens-client
)
```

Use [the host's update aliases](../client/README.md#sles-and-opensuse-leap)
for enrollment. The `erratalens` repository distributes the client only.

<a id="debian"></a>

## Debian and Ubuntu LTS

The same Pages deployment publishes a flat APT repository for Debian 12
and 13 and Ubuntu 22.04, 24.04 and 26.04 LTS. APT verifies the signed InRelease file, package index and package
hashes. The signing environment and fingerprint are shared with EL9.
Install `curl`, `gpg` and `ca-certificates` first. Use the fingerprint
provided separately by the administrator to replace the placeholder.

```bash
(
  set -eu
  expected=REPLACE_WITH_40_HEX_DIGITS
  key=$(mktemp)
  trap 'rm -f "$key"' EXIT
  curl -fsSL https://rorybricks.github.io/erratalens/apt/erratalens.asc -o "$key"
  actual=$(gpg --batch --show-keys --with-colons "$key" | awk -F: '$1=="fpr"{print $10}')
  test "$actual" = "$expected"
  sudo install -Dm644 "$key" /etc/apt/keyrings/erratalens.asc
  echo 'deb [signed-by=/etc/apt/keyrings/erratalens.asc] https://rorybricks.github.io/erratalens/apt/ ./' |
    sudo tee /etc/apt/sources.list.d/erratalens.list
  sudo apt update
  sudo apt install erratalens-client
)
```

The ErrataLens archive distributes the client. Keep the official Debian or Ubuntu
security repository enabled separately. Enroll with `ubuntu-security` on Ubuntu or `debian-security` on Debian.
See [APT collection](../client/README.md#debian-and-ubuntu-lts)
and [automatic enrollment](../client/README.md#automatic-enrollment).

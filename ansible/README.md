# ErrataLens deployment

Use an Ansible Core 2.18 controller with SSH and sudo access to one EL9
Podman 5 server and EL9 clients. The roles use built-in modules. Install the
collection from the CI artifact or build from the repository root.

```bash
bash ansible/check.sh
ansible-galaxy collection install dist/rorybricks-erratalens-*.tar.gz
cp ansible/inventory.example.yml inventory.yml
ansible-vault create credentials.yml
```

Store `erratalens_admin_password` in the vault as a quoted random string of
at least 16 printable ASCII characters without spaces. Keep vault and real
inventory files outside Git. Set the inventory hostnames, HTTPS endpoint,
and the signing fingerprint provided by the repository administrator.
Set `erratalens_repos` to the actual enabled repository IDs on each client.
The default is AlmaLinux 9 BaseOS, AppStream and Extras. The RHEL example
assumes x86_64 and an active subscription.

```bash
ansible-playbook -i inventory.yml --ask-vault-pass -e @credentials.yml \
  rorybricks.erratalens.deploy --limit erratalens_servers
# Configure a trusted HTTPS reverse proxy to 127.0.0.1:8000 on the server.
ansible-playbook -i inventory.yml --ask-vault-pass -e @credentials.yml \
  rorybricks.erratalens.deploy
```

The server uses a dedicated rootless user with lingering, a persistent
Podman volume and a loopback-only listener. Use a fresh account or ensure
the existing user has subordinate UID/GID mappings. The default image is
GHCR latest. Set `erratalens_image` to a new commit tag to roll out an
update. The role leaves an unchanged running service in place.

Clients verify the pinned key, RPM and repository metadata. For upgrades
set `erratalens_package_state: latest`. A client without local state receives
a one-use token from the controller. The controller calls
`POST /api/v1/enrollments` over verified HTTPS using the admin password
from Vault. Upgrade the server first and ensure the controller trusts its
certificate. Enrollment alone requires no SSH access to the Podman host.
The token is removed
after the registration attempt. The role enables the hourly timer and submits an initial report
when no upload has been recorded. A later run retries a failed first upload
without issuing a new credential. Existing
registrations keep their server and checked repositories. If registration
fails after token issuance, inspect and revoke the unused enrollment on the
server before retrying. Back up existing configuration before adopting a
manually provisioned installation.

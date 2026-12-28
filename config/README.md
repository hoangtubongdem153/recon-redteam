# Optional OSINT provider credentials

Place ProjectDiscovery-compatible provider configuration files here when you have API keys:

- `subfinder-provider.yaml`
- `urlfinder-provider.yaml`

The worker mounts this directory read-only and passes each file only to its matching tool. Both YAML files are ignored by Git. Do not put credentials in scan reports or commit them. Provider availability, quotas, and program rules still determine effective coverage.

<div align="center">

# 🔁 akv-to-op

**Sync Azure Key Vault secrets into 1Password: every secret becomes a field of the right item.**

[![CI](https://github.com/olohmann/akv-to-op/actions/workflows/ci.yml/badge.svg)](https://github.com/olohmann/akv-to-op/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/olohmann/akv-to-op)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

`akv-to-op` reads every enabled secret from an **Azure Key Vault** and writes it as a field of an item in a **1Password** vault. Key Vault is the single source of truth.

It is the reverse of [**op-to-akv**](https://github.com/olohmann/op-to-akv) and follows its naming convention, so you can sync in either direction without spurious changes:

```mermaid
flowchart LR
    OP["🔐 1Password vault<br/><code>myapp / db-password</code>"]
    AKV["☁️ Azure Key Vault<br/><code>myapp-db-password</code>"]
    OP -- "op-to-akv" --> AKV
    AKV -- "akv-to-op" --> OP
```

## ✨ Features

- 🧭 **Smart mapping**: flat Key Vault names are resolved against the existing 1Password items, sections and fields.
- 👀 **Preview first**: `map`, `--dry-run` and a masked `--diff` show exactly what will change before anything is written.
- ✅ **Confirmation prompt**: nothing is applied without `y/N`, unless you pass `--force`.
- 🪞 **Mirror mode**: optionally removes fields that no longer exist in Key Vault and archives emptied items (recoverable).
- 🔒 **Secure defaults**: values are masked in all output, new secret fields are concealed, and you get a warning if your config file is readable by others.
- 🔠 **Case-insensitive matching**, like Key Vault itself (`MyApp-DB-Password` updates `myapp/db-password`).
- ⚡ **Fast and rate-limit friendly**: 1Password items are read in batches and Key Vault values are fetched in parallel.

## 🚀 Quick start

```bash
# 1. Install
go install github.com/olohmann/akv-to-op@latest

# 2. Authenticate
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."   # 1Password service account (read + write)
az login                                    # or AZURE_CLIENT_ID / AZURE_CLIENT_SECRET / AZURE_TENANT_ID

# 3. See where each secret would go
akv-to-op map --akv-name my-keyvault --op-vault my-vault

# 4. Preview, then sync
akv-to-op sync --akv-name my-keyvault --op-vault my-vault --diff
akv-to-op sync --akv-name my-keyvault --op-vault my-vault
```

## 📦 Installation

| Method | Command |
|---|---|
| Go | `go install github.com/olohmann/akv-to-op@latest` |
| From source | `git clone https://github.com/olohmann/akv-to-op && cd akv-to-op && make install` |

`make install` builds a version-stamped binary and installs it into `~/.local/bin`. To install somewhere else, use `make install PREFIX=/usr/local` or `make install INSTALL_DIR=~/bin`. `make uninstall` removes it again.

Requires Go 1.27.5 or later; older Go versions download a matching toolchain automatically. Check the installed version with `akv-to-op --version`.

## 🧭 Naming convention

Key Vault secret names are flat, so each name is resolved against the items already in the 1Password vault. The first rule that matches wins:

| # | Rule | Example (Key Vault → 1Password) |
|:-:|---|---|
| 1 | The name equals what `op-to-akv` produces for an existing field (`item[-section]-label`): **that field is updated** | `postgres-azure-storage-account` → `postgres/AZURE/storage-account` |
| 2 | The name equals an item name: **its `credential`, `password` or `value` field is updated** (a `password` field is added if none exists) | `backup-encryption-key` → `backup-encryption-key/credential` |
| 3 | The name starts with an existing item name + `-` (longest match wins): **the rest becomes a new field** | `myapp-jwt-secret` → `myapp/jwt-secret` |
| 4 | Otherwise **a new Server item is created**, split on the first `-` (no dash: item = name, field `password`) | `webapp-admin-password` → `webapp/admin-password` |

- Matching is case-insensitive. New items and fields keep the casing of the secret name.
- New fields are **concealed**, except labels ending in `username`, `user`, `email`, `host`, `hostname`, `url`, `endpoint` or `id`, which are plain text. Existing fields keep their type.
- Secrets that are **disabled**, **managed** (backing a certificate) or **empty** are skipped with a warning.

Because of rule 1, running a sync and then `op-to-akv` (or `akv-to-op` again) is **stable**: it produces no spurious changes.

## ⚙️ Configuration

### Config file

Create `~/.config/akv-to-op/config.yaml` (or pass a path with `--config`):

```yaml
# Authentication (optional; environment variables take precedence)
op-service-account-token: "ops_..."
azure-client-id: "00000000-0000-0000-0000-000000000000"
azure-client-secret: "..."
azure-tenant-id: "00000000-0000-0000-0000-000000000000"

# Defaults for --op-vault and --akv-name
op-vault: "my-vault"
akv-name: "my-keyvault"
```

> [!IMPORTANT]
> This file holds credentials. Keep it private with `chmod 600 ~/.config/akv-to-op/config.yaml`; akv-to-op warns if other users can read it.

Flags take precedence over the config file.

### Environment variables

| Variable | Description |
|---|---|
| `OP_SERVICE_ACCOUNT_TOKEN` | 1Password [service account](https://developer.1password.com/docs/service-accounts/) token |
| `AZURE_CLIENT_ID` | Azure service principal client ID |
| `AZURE_CLIENT_SECRET` | Azure service principal client secret |
| `AZURE_TENANT_ID` | Azure tenant ID |

Azure authentication uses [`DefaultAzureCredential`](https://learn.microsoft.com/azure/developer/go/azure-sdk-authentication), so `az login`, managed identity and workload identity all work too.

### Required permissions

| System | Permission |
|---|---|
| Azure Key Vault | Read secrets: RBAC role **Key Vault Secrets User**, or access policy `get` + `list` |
| 1Password | Service account with **read and write** access to the target vault |

## 🛠️ Usage

### `sync`

Without `--force`, a preview is shown and you confirm with `y/N`:

```bash
akv-to-op sync --akv-name my-keyvault --op-vault my-vault
akv-to-op sync --akv-name my-keyvault --op-vault my-vault --force   # no prompt, e.g. for CI
```

| Flag | Description |
|---|---|
| `--dry-run` | List what would be created, changed or deleted, then exit |
| `--diff` | Show a detailed, read-only diff (values masked) |
| `--show-values` | With `--diff`, print values in clear text |
| `--mirror` | Also delete 1Password fields that have no Key Vault secret |
| `--force` | Apply without confirmation |

### 🔍 Dry run

```console
$ akv-to-op sync --dry-run
  myapp-db-password        → myapp/db-password         [changed]
  myapp-jwt-secret         → myapp/jwt-secret          [new]
  webapp-admin-password    → webapp/admin-password     [new item]

Summary: 1 new, 1 changed, 0 unchanged, 0 delete, 0 archive
```

### 🧾 Diff

Values are masked, and only their length is shown, so the output is safe to paste into logs:

```console
$ akv-to-op sync --diff
~ myapp/db-password   (from AKV "myapp-db-password")
      value: ******** (10 chars) → ******** (16 chars)
+ webapp/admin-password   (new field in new item, from AKV "webapp-admin-password")
      value: ******** (24 chars)
```

Add `--show-values` to see old and new values in clear text.

### 🪞 Mirror

`--mirror` makes the 1Password vault an exact mirror of Key Vault:

- Syncable fields (non-empty, not one-time passwords) without a matching secret are **deleted**.
- Items left without any such field are **archived**, so they can still be recovered in 1Password.

Preview first:

```bash
akv-to-op sync --mirror --diff
```

### 🗺️ `map`

Print where each secret would go. Nothing is written and no values are printed:

```bash
akv-to-op map --akv-name my-keyvault --op-vault my-vault
```

## 🧑‍💻 Development

```bash
make          # fmt, vet, lint, test, vuln, build
make test     # tests with the race detector
make build    # version-stamped binary (from git describe)
make install  # build and install to ~/.local/bin
make lint     # golangci-lint (pinned, via go run; nothing to install)
make vuln     # govulncheck (pinned, via go run)
make fmt      # gofumpt + goimports
```

On every push and pull request, CI runs vet, tests, golangci-lint and govulncheck. Dependabot keeps Go modules and GitHub Actions up to date.

## 📄 License

[MIT](LICENSE)

# Marina MariaDB plugin - mariadb-plugin-marina

![mariadb-plugin-marina](logo/marina_logo.png)

`marina` is the self-service MariaDB plugin of Marina. It reads one or more
signed plugin catalogs, shows them in `INFORMATION_SCHEMA.MARINA_CATALOG`, and
lets a privileged user install, update, and uninstall plugins from SQL:

```sql
SELECT NAME, PLUGIN_VERSION, INSTALLED, COMPATIBLE FROM information_schema.MARINA_CATALOG;
SELECT marina_install('disk_size_info');
```

Every catalog is verified with Minisign against a public key you trust locally,
and every download is checked against the SHA-256 recorded in that signed
catalog. The server never writes into its plugin directory itself: a small
installer, `marina_tool`, verifies the build's own signature and installs all
of it, so the plugin directory stays root-owned and read-only for `mariadbd`
(see [The installer](#the-installer-marina_tool)).

Marina has two MariaDB modules:

| Module | Use it when | Catalogs come from |
| --- | --- | --- |
| `marina` (this plugin) | the server manages its own plugins | `[marina:name]` sections in the server's option files |
| `marina_agent` | servers are managed centrally from Marina Server | assignments made in Marina Server |

The two modules are mutually exclusive on a server: both register
`INFORMATION_SCHEMA.MARINA_CATALOG`.

Catalogs are typically published by Marina Server,
but any HTTP or HTTPS location serving a signed `catalog.json` works: the
signature, not the transport, is what Marina trusts.

> **Status:** beta (`0.1.1`). Only MariaDB builds from a catalog are
> used; entries built for MySQL are ignored.

## Quick start

1. **Install the plugin library and its installer.** Download the build for
   your MariaDB version from the releases, copy `marina.so` into the server's
   plugin directory, and `marina_tool` into a `marina_tool_dir` directory there,
   set-user-ID root, in a directory only the server's user can enter:

   ```sql
   SELECT @@plugin_dir;
   ```

   ```sh
   PLUGIN_DIR=/usr/lib64/mysql/plugin   # the value of @@plugin_dir
   sudo install -o root -g root -m 0755 marina.so "$PLUGIN_DIR/"
   sudo install -d -o mysql -g root -m 0700 "$PLUGIN_DIR/marina_tool_dir"
   sudo install -o root -g root -m 4755 marina_tool "$PLUGIN_DIR/marina_tool_dir/"
   ```

   With systemd, also let the installer write the plugin directory (see
   [systemd](#systemd-selinux-and-apparmor)).

2. **Trust a catalog.** Obtain the catalog's Minisign public key through a
   channel you trust, and install it where only root can change it:

   ```sh
   sudo install -d -o root -g root -m 0755 /etc/marina
   sudo install -o root -g root -m 0644 catalog.pub /etc/marina/community.pub
   ```

3. **Declare the repository** in a file the server reads, for example
   `/etc/my.cnf.d/marina.cnf`:

   ```ini
   [marina:community]
   catalog_url=https://marina.example.com/catalog.json
   trusted_key_file=/etc/marina/community.pub
   ```

4. **Load the plugin**, either once from SQL:

   ```sql
   INSTALL SONAME 'marina';
   ```

   or permanently from the server configuration:

   ```ini
   [mariadb]
   plugin_load_add=marina
   ```

5. **Browse and install:**

   ```sql
   SHOW STATUS LIKE 'marina_message';
   SELECT NAME, CATALOG, PLUGIN_VERSION, PLUGIN_TYPES, COMPATIBLE
     FROM information_schema.MARINA_CATALOG
    WHERE COMPATIBLE = 'YES';
   SELECT marina_install('disk_size_info');            -- a verified build
   SELECT marina_install('disk_size_info@community');  -- any label
   ```

## Configuring repositories

Each repository is a `[marina:NAME]` section. `NAME` becomes the value of the
`CATALOG` column and the optional repository argument of the SQL functions.

| Option | Required | Meaning |
| --- | --- | --- |
| `catalog_url` | yes | `http://` or `https://` URL of `catalog.json`. The signature is fetched from the same URL with `.minisig` appended. |
| `trusted_key_file` | yes, unless built in | Absolute path of the Minisign public key that must have signed this catalog. Without it, the catalog is verified with the MariaDB key built into Marina (see `MARINA_BUILTIN_KEY_FILE` in [Building](#building-from-source-or-using-the-foundry)). |
| `license_key_file` | no | Absolute path of the license key for this catalog's encrypted builds (see [Encrypted builds](#encrypted-builds)). |
| `enabled` | no | `1`/`on`/`true`/`yes` (default) or `0`/`off`/`false`/`no`. Disabled repositories are skipped. |

Several repositories can be configured side by side, each with its own key:

```ini
[marina:community]
catalog_url=https://marina.mariadb.org:8443/catalog.json
trusted_key_file=/etc/marina/community.pub

[marina:internal]
catalog_url=https://plugins.corp.example/catalog.json
trusted_key_file=/etc/marina/internal.pub
enabled=1
```

Sections are read from the same option files as the server: the file given
with `--defaults-file` when one is used, otherwise the system `my.cnf`,
`$MARIADB_HOME/my.cnf` (or `$MYSQL_HOME/my.cnf`), the `--defaults-extra-file`,
and `~/.my.cnf`. `!include` and `!includedir` are followed; included
directories are read in name order and only `*.cnf` files are used. Like the
server itself, Marina skips world-writable option files. Unknown
options inside a `[marina:...]` section are rejected so typos are not silently
ignored. Nothing is read when the server runs with `--no-defaults`.

Sections are kept in the order they are first read; this order is what
`marina_catalog_conflict=FIRST` uses. Repository files are read on every refresh, so a new or changed repository
takes effect after the next `SET GLOBAL marina_refresh=ON`.

### Federated catalogs

A signed catalog can list other catalogs in a `federation` list, each with its
URL and Minisign public key. On refresh, Marina reads those catalogs
live, from their own URLs, and verifies each one with the key that the listing
catalog signed. No key file is configured for them. Their builds appear in the
catalog `<name>/<member>`: with `[marina:community]` configured and
`community` federating `lefred`, lefred's plugins are in `community/lefred`.
Federated catalogs can federate others in turn (`community/lefred/x`), up to
three levels and 32 catalogs below one configured catalog; a catalog already on
the path is not followed again.

A catalog name selects that catalog only, not the catalogs it federates:
`marina_install('vmstat', 'community')` considers only `community`'s own builds,
and `marina_install('vmstat', 'community/lefred')` only lefred's. Without a
catalog, every catalog is considered (`marina_catalog_conflict` decides between them).
A name matching the end of exactly one federated catalog (`lefred`, or
`lefred/x`) stands for it; when it matches several, the error lists them.

When a federated catalog cannot be downloaded or fails verification, the refresh
still succeeds: its builds from the previous refresh are kept and the message
says which catalog could not be read. A failure of a configured catalog behaves
as before.

```sql
SELECT marina_install('vmstat', 'community/lefred');
SELECT marina_install('vmstat@1.2', 'lefred');
```

#### Trust is decided locally

Every build carries a trust label set by its catalog's staff: `verified`,
`screened`, `community`, or `commercial`. A label is its publisher's
suggestion. It counts only as far as you, the administrator, trust the key
that signed the catalog:

- A configured catalog's labels count up to the trust of its
  `trusted_key_file`: `verified`, unless a `.trust` file next to it lowers it
  (see below). With `screened` in `/etc/mysql/catalog.trust`, next to
  `/etc/mysql/catalog.pub`, its `verified` builds count as `screened`.
- A federated catalog's labels count only when its own Minisign public key is
  in `marina_trusted_keys_dir` (default `/etc/mariadb/marina/trusted.d`, the
  same folder `marina_agent` uses), up to the trust that key is given there.
  The key listed by the federating catalog proves that a federated build
  really comes from that catalog; it does not mean you accept that catalog's
  judgement of what is verified.

A build counts as the lower of its label and its key's trust, in the `TRUST`
column and when installing: a federated `verified` build whose key you don't
trust counts as `community`, and needs `@community`. Only the catalog that set
the label matters: for `community/lefred/partner`, partner's key is enough.
With `marina_federated_trust=NONE`, no federated catalog's labels count.

To accept partner's labels, install its public key next to the others, with
the same ownership rules as `trusted_key_file`, then refresh. A `<name>.trust`
file next to `<name>.pub`, containing `verified`, `screened`, or `community`,
sets how far the key is trusted; without one, it is trusted as `verified`:

```sh
sudo install -d -o root -g root -m 0755 /etc/mariadb/marina/trusted.d
sudo install -o root -g root -m 0644 partner.pub /etc/mariadb/marina/trusted.d/partner.pub
echo screened | sudo tee /etc/mariadb/marina/trusted.d/partner.trust
```

A federated catalog whose key you have not installed has no builds
`marina_tool` will install, unless the key of the `[marina:NAME]` catalog
above it opts in: a second line `federated community` in that key's `.trust`
file lets every catalog it federates, at any depth, install its builds as
`community`, whatever their label, with the limits of a build below
`verified`. The tool then verifies the chain of signed catalogs from that key
down to the build's catalog itself. Install them with `@community`, as any
community build (`marina_install('vmstat@1.2@community')`). For a section
whose `trusted_key_file` is `/etc/mysql/catalog.pub`:

```sh
printf 'verified\nfederated community\n' | sudo tee /etc/mysql/catalog.trust
```

```sql
SET GLOBAL marina_refresh=ON;
SELECT CATALOG, NAME, TRUST, DECLARED_TRUST FROM information_schema.MARINA_CATALOG;
```

The directory is read at each refresh: every `*.pub` file in it counts, by its
key, whatever its name. A key file, or its `.trust` file, that is not
root-owned, or is group- or world-writable, is skipped and named in
`marina_message`; so is a key whose `.trust` file holds anything else. The
MariaDB key built into Marina, if any, counts as installed there, as
`verified`.

#### Commercial builds

A `commercial` label always counts, whatever the key's trust or
`marina_federated_trust` says,
and limits who can install the build: only servers where the public key of
its catalog is present. A configured catalog's key always is (its
`trusted_key_file`); a federated catalog's key must be in
`marina_trusted_keys_dir`. Without it, `marina_install` and `marina_update`
fail:

```text
'disks' is commercial: the public key of catalog 'community/lefred/partner' is not present in /etc/mariadb/marina/trusted.d
```

The vendor gives its customers that key; install it as shown above, then
refresh. The key is not a secret, though: the federating catalog lists it,
so anyone who looks it up can install it. It makes installing a commercial
build a deliberate choice, not a licence check. A name without a label
accepts commercial builds; `@verified` and `@screened` never pick one.

#### Encrypted builds

A vendor can also encrypt a commercial build (`encryption`, `key_id` and
`plain_sha256` in its catalog entry). Installing or updating it then needs the
vendor's license key: a file of 64 hexadecimal digits, root-owned and closed
to other users (mode `0640` or stricter). The module looks for it in the
catalog's `license_key_file`, then as `<key_id>.key` in `marina_license_dir`:

```bash
install -o root -g mysql -m 0640 disks.key /etc/mariadb/marina/license.d/da19e532a98f8a52.key
```

The module checks the encrypted file's `sha256`, decrypts it in memory with
AES-256-GCM, which rejects a wrong key or a modified file, checks
`plain_sha256`, and installs the plugin as usual. Without the key:

```text
License key da19e532a98f8a52 of 'disks' is not present: add /etc/mariadb/marina/license.d/da19e532a98f8a52.key
```

A federated catalog has no `[marina:NAME]` section, so its keys go in
`marina_license_dir`. The key is never an SQL argument, so it stays out of the logs. See
[Encrypted commercial plugins](https://github.com/MariaDB/marina-server/blob/main/docs/encrypted-plugins.md) for the vendor side and the file format.

## The installer, `marina_tool`

`mariadbd` must never be able to write into its plugin directory: anyone who
took control of the server, through SQL or a bug, could otherwise plant a
library that every later start would load. So the plugin directory stays owned
by root and read-only for the server's user, and the only part of Marina that
writes there is `marina_tool`, a small executable started by the plugin with
`posix_spawn()`, in the same way `auth_pam` starts `auth_pam_tool`. The same
tool serves the other Marina modules (`marina_agent`, `component_marina`, and
`component_marina_agent`), which build it from an identical copy in their
`tool/` directory:

| Path | Owner and mode |
| --- | --- |
| `<plugin_dir>` | `root:root`, `0755` |
| `<plugin_dir>/marina_tool_dir` | the server's user (`mysql`), `0700`: no other user can run the tool |
| `<plugin_dir>/marina_tool_dir/marina_tool` | `root:root`, `4755` (set-user-ID root) |

The plugin downloads the build, checks its `sha256`, and decrypts it when it
is encrypted. It leaves the file and the build's `build_signature` from the
catalog in `marina_tool_dir`, and runs

```sh
marina_tool install FILE KEY SIGNATURE --catalog=NAME
```

(`update` for an update; `restore`, `commit`, and `uninstall` take the
soname). `KEY` is the key of the catalog that lists the build: the
`trusted_key_file` of its `[marina:NAME]` section, the key file of a federated
catalog in `marina_trusted_keys_dir`, `builtin:` for the built-in key, or the
name of a key in `/etc/marina/trusted.d`. The tool takes nothing the server
says on trust:

- It reads the file and the signature with the permissions of the user that
  started it, and the key only from a file only root could have put there:
  under `/etc` (or, for a tarball install whose plugin directory is
  `<basedir>/lib/plugin`, under `<basedir>/etc`), root-owned, in directories
  only root can change.
- A `build_signature` is a statement, one line naming the build's name,
  version, soname, checksums, archive member, and suggested trust, then the
  Minisign signature of that line made with the catalog's key. The tool
  verifies it, then checks the file's SHA-256 against the statement
  (`plain_sha256` for an encrypted build). A catalog published before builds
  were signed has no `build_signature`: its Marina Server must publish it
  again.
- It works out the build's trust itself: the trust the statement suggests, as
  far as the key's `.trust` file goes (`verified` without one; see
  [Trust is decided locally](#trust-is-decided-locally)). `marina_federated_trust`
  plays no part.
- A federated catalog's builds install with the key of that catalog in
  `marina_trusted_keys_dir`. Without it, the plugin names the key of the
  configured catalog instead, and gives the signed catalogs down to the
  federated one's parent (`--via=CATALOG:SIGNATURE`). The tool accepts them
  only when that key's `.trust` file has the line `federated community`: it
  verifies each catalog with the key its parent lists, takes the federated
  catalog's key from its parent, and installs the build as `community`,
  whatever its label.
- It installs the whole build. A library is written as `<soname>`. A `tar.gz`
  whose top (or single top directory) has `lib/plugin/<soname>` (or
  `lib/mariadb/plugin/`, `lib/mysql/plugin/`, `lib64/...`) is laid out like a
  tarball install of the server, and every file of it is installed:
  `lib/plugin/...` in the plugin directory, `etc/...` in `/etc` (or
  `<basedir>/etc`), `root/...` at that path from `/`, and `bin/`, `sbin/`,
  `lib/`, `lib64/`, `libexec/`, `include/`, and `share/` in the basedir, what
  the plugin directory's `lib` or `lib64` directory is in (`/usr` for
  `/usr/lib64/mysql/plugin`). Other files, such as a `README` at the top, are
  left out with a warning. A `tar.gz` without that layout installs only the
  library its statement names, as before.
- The `.cnf` that Foundry's `MARIADB_ADD_PLUGIN` writes for a plugin that
  names no `CONFIG`, which only says `[mariadb]` and
  `plugin-load-add=<soname>`, is left out: `INSTALL SONAME` already loads the
  plugin at every start. A `.cnf` with anything else in it is installed.
- A build below `verified` may install only in the plugin directory,
  `<basedir>/share/mariadb/<name>/`, and `/etc/mariadb/<name>/`, and no
  set-user-ID or set-group-ID file: the install fails, listing what it
  refused. A `verified` build may install anywhere, set-user-ID files
  included.
- An archive may hold only regular files and directories: no links or
  special files. The tool creates the directories it needs, root-owned, and
  follows no symbolic link on the way to a file.
- It never replaces a file it did not install: the install fails, listing
  them. A configuration file (under `/etc` or `<basedir>/etc`) that exists
  already is kept, and the new one written next to it as `<file>.marinanew`;
  the result of `marina_install` or `marina_update` lists each one.
- It lists every file it installed, with its checksum, in
  `<soname>.marina.files` next to `<soname>.marina.meta`. Uninstall removes
  exactly those files and the directories the install created, but keeps a
  configuration file you changed as `<file>.marinasave`. Update moves the
  previous version's files aside as `<file>.marina.backup` until it succeeds,
  and puts them back if the new version does not load.
- Any version its catalog signed can be installed, an older one included.
- The plugin directory is the parent of the tool's own directory, never a
  path the server passes, and must be owned by root (or, in a tarball install
  run by its own user without set-user-ID, by that user) and closed to others.

The tool does not check dependencies, and runs no script from a build; the
plugin checks dependencies.

### systemd, SELinux, and AppArmor

`mariadb.service` sets `ProtectSystem=full`, which makes `/usr` and `/etc`
read-only for the server and every process it starts, the tool included. The
RPM and DEB packages install a drop-in, `mariadb.service.d/marina.conf`, that
allows writes to the plugin directory and to the server's configuration
directory (`/etc/my.cnf.d` or `/etc/mysql/mariadb.conf.d`), where builds put
their `.cnf` files. Elsewhere, or for other directories your builds install
in, allow writes yourself; file ownership still keeps the server's user out:

```sh
sudo systemctl edit mariadb
```

```ini
[Service]
ReadWritePaths=/usr/lib64/mysql/plugin /etc/my.cnf.d
```

Under SELinux, the tool runs in the server's `mysqld_t` domain, which may not
write `lib_t` files: give it a domain that can, or label the plugin directory
for it. Under AppArmor, the `mysqld` profile needs an exec rule for the tool
with the same rights. A file system mounted `nosuid`, which is the default for
removable media and for many container volumes, and a container that sets
`no-new-privileges` both ignore the set-user-ID bit: the tool then says it is
not running as the owner of the plugin directory. Keep the plugin directory on
a file system that allows set-user-ID programs, or, in a container that
forbids them, install plugins when the image is built.

### Testing the installer

`tests/tool.py` drives `marina_tool` as the plugin does, without a server, in
a temporary tarball install. Run as a regular user, the tool trusts files owned
by that user as well as by root:

```sh
python3 tests/tool.py build/plugin/marina/marina_tool
```

## SQL reference

### `INFORMATION_SCHEMA.MARINA_CATALOG`

One row per build in the loaded catalogs.

| Column | Description |
| --- | --- |
| `NAME` | Plugin name, as used by the SQL functions. |
| `CATALOG` | Repository (`[marina:NAME]`) the build comes from. |
| `ORIGIN` | For a build this catalog copied from another Marina catalog through a Proxy or Cherry pick source: the source's name and the origin's URL, as `partner (https://partner.example/)`. Empty for the catalog's own builds. |
| `REPOSITORY` | Source repository URL of the plugin. |
| `PLUGIN_VERSION` | Version published in the catalog. |
| `INSTALLED` | `YES` when the library exists in the plugin directory. |
| `LOADED` | `YES` when the server has loaded all the plugins of the library. `NO` for an installed library that is partly loaded: `marina_install` loads the rest. |
| `INSTALLED_VERSION` | Version recorded at installation, or reported by the loaded plugin. |
| `INSTALLED_BUILD` | `YES` on the one entry Marina installed the library from: same catalog, version, and SHA-256. Entries that share the library file show `INSTALLED` = `YES` but `NO` here. Always `NO` for a library Marina did not install. |
| `PLUGIN_TYPES` | Plugin types; taken from the loaded plugin when it is loaded. |
| `LICENSE`, `MATURITY` | From the loaded plugin when loaded, otherwise from the catalog. |
| `DESCRIPTION` | Catalog description. |
| `MARIADB_VERSION` | MariaDB version the build targets, or `any`. |
| `ARCHITECTURE` | CPU architecture the build targets, or `any`. |
| `SONAME` | Library file name in the plugin directory. |
| `DOWNLOAD_URL`, `SHA256` | Where the build is downloaded from and its expected checksum. |
| `ARCHIVE_TYPE`, `ARCHIVE_MEMBER` | For `tar.gz` builds, the library's path inside the archive. |
| `DEPENDENCIES` | Runtime dependencies to install separately. A catalog plugin named here must be loaded first (see [Dependencies](#how-operations-work)). |
| `COMPATIBLE` | `YES` when the build matches this server (see below). |
| `SOURCE_REVISION` | Server source commit the build was compiled against, when the catalog provides it; otherwise `NULL`. |
| `TRUST` | `verified`, `screened`, `community`, or `commercial`: the build's trust label as it counts on this server: no higher than the local trust of the key that signed its catalog, and `community` for a federated catalog whose key is not in `marina_trusted_keys_dir`. `commercial` always counts. See [Trust is decided locally](#trust-is-decided-locally). |
| `DECLARED_TRUST` | The label the build's own catalog gives: `verified` (staff reviewed the code and tested the build), `screened` (automated checks passed), `community` (no review, and the default), or `commercial` (installs only where the catalog's key is present; see [Commercial builds](#commercial-builds)). Catalogs that predate the field say `certification`: `certified` reads as `verified`, anything else as `community`. |
| `FOUNDRY_BUILD` | `YES` when MariaDB Foundry compiled the build from source. |
| `RESTART_REQUIRED` | `YES` when the server still runs the previous build of the library, and loads the installed one at its next start (see [Updates that need a restart](#updates-that-need-a-restart)). |

A build is **compatible** when its architecture is `any` or the server's
architecture, and its `MARIADB_VERSION` is `any` or a prefix of the running
server version (`11.4` matches `11.4.5`). A build the catalog marks with a TLS
library (`tls_library`: `openssl` or `wolfssl`) must also match the library the
server was built with: such a build calls the server's TLS functions, so it
loads only into a server with the same library. MariaDB's binary tarballs
bundle WolfSSL; distribution packages and MariaDB's own rpm and deb packages
use the system OpenSSL. The plugin tells them apart by the functions the
running server provides, and offers every build when it finds neither. Only
compatible builds can be installed.

### Functions

All three functions require the `SUPER` privilege. They return a message on
success; on failure they raise an error (`MARINA: ...`) and return `NULL`. The
last result is also kept in the `marina_message` status variable.

| Function | Effect |
| --- | --- |
| `marina_install(name[@version][@label] [, catalog])` | Download, verify, write, and load the plugin. Only a `verified` (or `commercial`) build, unless a label says otherwise. |
| `marina_update(name[@version][@label] [, catalog])` | Replace an installed plugin with the catalog's build. With a version, this can also downgrade. Same labels as `marina_install`. |
| `marina_uninstall(name [, catalog])` | Unload the plugin and remove its library. The catalog is not needed: the library is found from any catalog that lists `name`. When given, only a plugin installed from that catalog is removed. |

The `catalog` argument is needed only when more than one repository offers a
compatible build with the same name. It can name a federated catalog, as in
`community/lefred` (see [Federated catalogs](#federated-catalogs)). Without a
catalog, `marina_update` stays in the catalog the plugin was installed from.

Without a version, each catalog offers its highest compatible
`PLUGIN_VERSION`. Append `@version` to the name to choose a specific build
instead, with or without a catalog. The version must match `PLUGIN_VERSION`
exactly (`1.2` does not match `1.2.0`). When several catalogs publish that
version, `marina_catalog_conflict` decides as usual; `NEWEST` then picks the
first configured catalog. `marina_install` does not replace an installed
version; use `marina_update` to move to another version, including an older
one. A later `marina_update` without a version moves to the newest build again.
`marina_uninstall` does not take a version.

By default `marina_install` and `marina_update` accept only builds whose
`TRUST` is `verified`, or `commercial`, so a build nobody reviewed is never
installed by accident. A trust label at the end of the name changes that:

| Label | Accepts |
| --- | --- |
| none | `verified` and `commercial` |
| `@verified` | `verified` only (`@certified` is the older spelling) |
| `@screened` | `screened` and `verified` |
| `@community` | any label |

The label comes after the version when both are given: `vmstat@1.2.0@community`.
Without a version, the highest compatible build that the label accepts is
chosen. When no build of the plugin qualifies, the call fails with
`No build of 'vmstat' is verified: add @community to the name to accept any label`;
when some do but none is compatible (or none is in the given catalog), it says
so. With a version, a build below the label fails with
`'vmstat' 1.2.0 is community, not verified: use 'vmstat@1.2.0@community' to install it`.
An update asks again: a plugin installed with `@community` is updated with
`marina_update('vmstat@community')`.

```sql
SELECT marina_install('vmstat');
SELECT marina_install('vmstat@screened');
SELECT marina_install('vmstat@community');
SELECT marina_install('vmstat@1.2.0@community');
SELECT marina_update('vmstat@1.1.0', 'internal');
SELECT marina_install('vmstat', 'internal');
SELECT marina_update('vmstat', 'internal');
SELECT marina_uninstall('vmstat', 'internal');
```

### System variables

| Variable | Default | Description |
| --- | --- | --- |
| `marina_auto_refresh` | `ON` | Refresh the catalogs when the plugin is loaded. Changing it at runtime only affects the next load. |
| `marina_refresh_interval` | `0` | Also refresh the catalogs in the background every this many seconds, counted from the previous automatic refresh. `0` turns it off; values from 1 to 59 count as 60. Takes effect at once when changed. Like `marina_refresh`, a failed refresh keeps the previous catalog and reports the error in the status message. |
| `marina_refresh` | `OFF` | `SET GLOBAL marina_refresh=ON` refreshes the catalogs now. Requires `SUPER`. |
| `marina_connect_timeout` | `10` | HTTP(S) connect timeout, in seconds (1-300). |
| `marina_transfer_timeout` | `120` | HTTP(S) transfer timeout, in seconds (1-3600). |
| `marina_catalog_conflict` | `NEWEST` | What `marina_install` and `marina_update` do when called without a catalog and the plugin (or the requested `name@version`) has a compatible build in more than one catalog. `ERROR` fails and lists the catalogs, `NEWEST` picks the highest `PLUGIN_VERSION` (the first configured catalog wins a tie), and `FIRST` picks the catalog whose `[marina:NAME]` section appears first in the option files. |
| `marina_federated_trust` | `LOCAL_KEYS` | Whose trust labels federated catalogs keep: `LOCAL_KEYS` as far as the local trust of the catalog's key in `marina_trusted_keys_dir` goes, `NONE` never. A label not kept counts as `community`. Takes effect at once. Requires `SUPER`. |
| `marina_trusted_keys_dir` | `/etc/mariadb/marina/trusted.d` | Directory of Minisign public keys (`*.pub`, root-owned), each trusted as its `.trust` file says (`verified` without one), whose federated catalogs keep their trust labels that far under `LOCAL_KEYS`. Read at each refresh; set it in the option file. Empty means none. |
| `marina_download_tracking` | `ON` | Identify this server to the catalogs that announce a download tracker, and report each install and update to them; see [Download tracking](#download-tracking). `OFF` sends nothing. Takes effect at once. |
| `marina_license_dir` | `/etc/mariadb/marina/license.d` | Directory of license keys for encrypted builds, one `<key_id>.key` file each (root-owned, closed to other users). Read at each install or update; set it in the option file. |

With `NEWEST`, any trusted catalog can take over a plugin name by publishing a
higher version. Use `ERROR` or `FIRST` when catalogs from different publishers
are configured side by side, or pass the catalog explicitly.

### Status variables

| Variable | Description |
| --- | --- |
| `marina_message` | Result of the last refresh or plugin operation. |

## Download tracking

A catalog can ask to count its installs: its signed catalog then names a
`download_tracker`. Only such a catalog gets anything; the others never see
more than an anonymous download.

- **At each refresh,** the request for that catalog's `catalog.json` carries
  the server's identity in `Marina-*` headers: `@@server_uid`, the flavor, the
  server version (`11.8.3`), the operating system, the architecture
  and the module's version. The first refresh after a catalog announces a
  tracker is still anonymous. The hostname is never sent.
- **After each install and update** that succeeds, the module posts a report
  to the tracker of the catalog the build came from: the operation, the
  build (name, version, library, SHA-256), the version it replaced, and the
  same identity. A reinstall is reported too.

A report never changes the result of the install: it is sent in the
background (2 s to connect, 5 s in all, no redirect, no retry), and a
failure is a warning in the error log. The tracker also sees the address the
requests come from.

### Privacy

What a tracker learns is about the database server, not about its users:
the module never sends a hostname, a user name, a schema, or any data from
the database. But the server's ID (`@@server_uid`) identifies the machine, and the
address the requests come from can identify a person or an organization:
in some jurisdictions (the GDPR in the European Union, for example), both
are personal data.

The tracker belongs to the catalog's owner, who decides what it keeps. When
it is Marina Server's `downloads` module:

| Data | Contents | Kept |
|---|---|---|
| Install counters | one count per plugin, version, flavor, server version, operating system, architecture and operation: no server ID, no address | forever |
| Reports | each install and update: the build, the server's ID and details, and the address | 3 years, then deleted |
| Servers | each server seen: its ID, latest details and address, first and last seen | 3 years after it was last seen, then deleted |

Visitors of the catalog see only each plugin's total installs; the details
are for the catalog's staff.

To send nothing, turn it off with `marina_download_tracking=OFF`: the module then sends neither the headers nor
the reports, to any catalog. The protocol is in Marina Server's *Catalog
protocol* page.

## How operations work

**Refresh.** Each enabled repository is fetched and verified on its own: the
catalog, its `.minisig` signature, and the repository's trusted key. A
repository that fails (network, key, signature, or parse error) is skipped and
reported in `marina_message`; the others remain usable. If every repository
fails, the refresh fails and the previously loaded catalog is kept.

**Install.** The build is downloaded, its SHA-256 compared with the signed
catalog, and decrypted when it is encrypted. `marina_tool` verifies its
`build_signature` and installs it, all of a `tar.gz` with Marina's layout,
before `INSTALL SONAME` loads it, with the installed version, checksum, and
catalog in `<soname>.marina.meta` and its files in `<soname>.marina.files`. If
a file of the build already exists and Marina did not install it,
installation stops instead of overwriting it.

**Update.** Only a plugin Marina installed can be updated. The new build is
downloaded and verified while the current version keeps running. The old
library is then unloaded, its files moved aside as `<file>.marina.backup`, and
the new build installed and loaded. A storage engine, or a plugin in use, is
not unloaded: the new build is loaded at the next start (see
[Updates that need a restart](#updates-that-need-a-restart)). If writing or loading the new version fails, the
previous files are restored and the library loaded again. A plugin that was
not loaded before the update stays unloaded. Configuration files are never
replaced: a new one is written as `<file>.marinanew`.

**Uninstall.** Only a plugin Marina installed can be uninstalled: the plugin
is unloaded if it is loaded, then the files its install listed and its
metadata are removed; a configuration file you changed is kept as
`<file>.marinasave`. A library installed by other means is left to whoever
installed it. A plugin that connections still use stays in memory until they
close, and cannot be installed again before that. The tables of a storage
engine are not checked: they cannot be read until it is installed again.

**Dependencies.** `marina_install` and `marina_update` refuse a build while a
catalog plugin named in its `DEPENDENCIES` is not loaded, or is loaded in a
version that doesn't match, before anything is downloaded, for example
`profiler_memory requires profiler, which is not installed: install profiler
first` or `profiler_new requires profiler>0.1.0, but profiler 0.1.0 is
installed: update profiler first`. Marina does not install dependencies
itself. The comma-separated items of `DEPENDENCIES` that are plugin names
count, each with an optional constraint: `profiler`, `profiler>0.1.0`,
`profiler>=0.1.0`, `profiler<2.1.0`, `profiler<=2.1.0`, or `profiler=0.1.0`.
Repeat a name for a range (`profiler>=0.1.0, profiler<2.0`). The version
checked is the one Marina recorded at install, else the loaded library's.
Other text, such as `libcurl 7.68 or later`, and names no catalog lists, such
as a plugin the server ships, are not checked. `marina_uninstall` is
refused while a loaded plugin requires the one being removed.

### Updates that need a restart

Updating a library that has a storage engine only replaces its files:

```text
Updated duckdb to 2.0; restart MariaDB to load it: the server still runs the previous build
```

The previous version keeps running, and its tables stay available, until the
restart. Unloading an engine would make its tables fail during the update,
connections that used it keep it in memory, and the server can keep running
the old code after loading the library again. For the same reasons, an update
ends this way for any other plugin that is in use, or whose old code stays in
memory once unloaded. So does installing another build of a library that was
uninstalled since the server started.

Until the restart, `RESTART_REQUIRED` is `YES` and the plugin cannot be updated
again. Then run `marina_install('duckdb')` once: it loads the plugins the new
build added to the library, if any, and removes the backup of the previous
version. The next update or uninstall removes it too.

If the new version does not work, restore the previous one as root, before or
after the restart, then restart MariaDB:

```sh
/usr/lib/mysql/plugin/marina_tool_dir/marina_tool restore ha_duckdb.so
```

The plugin's install and usage messages from the catalog are appended to the
result of `marina_install` and `marina_update`. Marina never manages
`marina.so` or `marina_agent.so` themselves.

## Security model

- Catalogs are trusted only through the locally configured Minisign public key
  of their repository; a catalog URL alone grants nothing.
- A federated catalog is trusted only through the public key listed by the
  signed catalog that federates it, so trusting a catalog also trusts the
  catalogs it federates. Their trust labels are a separate matter: they count
  only when the federated catalog's own key is in `marina_trusted_keys_dir`,
  which only root can change.
- Trust is decided locally: a label counts only up to the trust root gives the
  key that signed it, and `marina_tool` works it out again, from the build's
  own signature, before writing.
- Catalogs, signatures, and downloads may use `http://` or `https://`: they
  are verified by signature and SHA-256, not by the transport. Use HTTPS to
  keep what a server installs private.
- Downloads must match the SHA-256 in the signed catalog.
- The server cannot write into its plugin directory; `marina_tool` writes
  there, and wherever a build installs, after verifying the build's signature
  itself. Only a `verified` build may install outside the plugin directory and
  the plugin's own `share` and `etc` directories, or install a set-user-ID
  file (see [The installer](#the-installer-marina_tool)).
- Archive members must be safe relative paths to regular files or
  directories; links, special files, and path traversal are refused.
- Size limits: catalog 32 MiB, signature 16 KiB, public key 4 KiB, download
  256 MiB, archive 1 GiB once extracted.
- Installing, updating, uninstalling, and refreshing require `SUPER`.

Anyone who can change the server's option files or the trusted key files can
choose which catalogs are trusted, so keep them root-owned and not writable by
the `mysql` user; `marina_tool` ignores the ones that are not.

## Building from source or using the Foundry

The plugin builds inside a MariaDB source tree. Clone this repository into the
tree's `plugin/` directory and build the `marina` target:

```sh
git clone https://github.com/MariaDB/mariadb-plugin-marina.git /path/to/server/plugin/marina
cmake -S /path/to/server -B build
cmake --build build --target marina
```

The `marina` target also builds `marina_tool`. `make install` puts it in
`<plugin_dir>/marina_tool_dir`. The RPM gives it the ownership and modes
above, and so does the DEB, from its `postinst`; elsewhere, set them as in the
[Quick start](#quick-start).

It uses `MARIADB_ADD_PLUGIN` when the MariaDB plugin infrastructure (MariaDB
Foundry) is available and falls back to `MYSQL_ADD_PLUGIN` otherwise.

Build dependencies: libcurl and libarchive development headers, and the
server's TLS library (OpenSSL, or MariaDB's bundled wolfSSL).

| CMake option | Default | Description |
| --- | --- | --- |
| `MARINA_CRYPTO_BACKEND` | `AUTO` | `OPENSSL` or `WOLFSSL` for Minisign verification; `AUTO` follows the server build. |
| `MARINA_DEBUG_INFO` | `OFF` | Keep debug information in the plugin even when the server is built with it. |
| `MARINA_BUILTIN_KEY_FILE` | empty | A Minisign public key file built into the plugin and `marina_tool` as the MariaDB catalog key: a `[marina:NAME]` section without `trusted_key_file` is verified with it, and it counts as a `verified` key in `marina_trusted_keys_dir`. |


## Testing

The `mysql-test/marina` suite covers loading the plugin, its variables and
status, and repository configuration errors:

```sh
cd build/mysql-test
./mtr --suite=marina
```

`tests/storage_engine.py` installs, updates, and uninstalls plugins, among them
storage engines, from a signed local catalog, with server restarts. Run it as
root in a disposable container with MariaDB, Marina, and Minisign installed:

```sh
python3 tests/storage_engine.py [ha_duckdb.so]
```

## License

Copyright (c) 2026 MariaDB Foundation and Frederic Descamps.

Licensed under the GNU General Public License, version 2 only
(`GPL-2.0-only`). See [LICENSE](LICENSE) for the full terms.

/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

/*
  marina_tool: the only part of Marina that writes into the plugin directory.

  Installed as <plugin_dir>/marina_tool_dir/marina_tool, set-user-ID root, in
  a directory only the server's user can enter (like auth_pam_tool), so the
  plugin directory can stay root-owned and read-only for the server. Each
  Marina module (marina, marina_agent, component_marina,
  component_marina_agent) downloads, verifies, decrypts, and extracts a build
  as before, then starts this tool with posix_spawn() and hands it the library
  (see marina_tool.h). The same tool serves MariaDB and MySQL.

  The tool trusts nothing the server says about a build. Before writing, it:
  - finds the catalog's Minisign key: for marina and component_marina, the
    trusted_key_file of its [marina:NAME] section, read from option files
    only root (or the user it runs as) can change; for the agents, the key
    file the request names, which must be such a file too, and, when the tool
    runs as root, under /etc in directories only root can change;
  - verifies the catalog's signature with that key, and each federated
    catalog's with the key its verified parent lists;
  - refuses a catalog signed earlier than one it has already used, so an old
    catalog cannot bring back a build that was withdrawn;
  - finds the build in the verified catalog by name, version, soname, and
    sha256, and checks the library's SHA-256 against the checksum signed for
    exactly that file: sha256 for a plain .so, plain_sha256 for an
    encrypted one, archive_member_sha256 for a tar.gz;
  - writes only <soname>, its metadata (<soname>.marina.meta, or
    <soname>.marina-agent.meta for the agents), and their update backups,
    never replacing a library Marina did not install.
  The plugin directory is the parent of the tool's own directory, never a
  path from the request, and must be owned by root (or the tool's user) and
  not writable by anyone else.
*/

#include "marina_crypto.h"
#include "marina_json.h"
#include "marina_repositories.h"
#include "marina_tool.h"

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define MAX_CATALOG_BYTES (4U * 1024U * 1024U)
#define MAX_SIGNATURE_BYTES (16U * 1024U)
#define MAX_PUBLIC_KEY_BYTES (4U * 1024U)
#define MAX_PLUGIN_BYTES (256U * 1024U * 1024U)
#define MAX_REQUEST_BYTES                                                     \
  (MAX_PLUGIN_BYTES +                                                         \
   (REPO_FEDERATION_MAX_DEPTH + 1) *                                          \
       (MAX_CATALOG_BYTES + MAX_SIGNATURE_BYTES) +                            \
   64U * 1024U)

static std::string plugin_dir;

/* The fields of a request, in order (see marina_tool.h). */
enum Request_field
{
  F_MAGIC,
  F_ACTION,
  F_SONAME,
  F_METADATA,
  /* install and update only: */
  F_CATALOG,
  F_NAME,
  F_VERSION,
  F_SHA256,
  F_KEY_FILE,
  F_DEFAULTS_FILE,
  F_EXTRA_FILE,
  F_COUNT,
  F_CHAIN
};
#define MAX_FIELDS (F_CHAIN + 2 * (REPO_FEDERATION_MAX_DEPTH + 1) + 1)

static bool fail(std::string *error, const std::string &message)
{
  *error= message;
  return false;
}

static bool safe_soname(const std::string &s)
{
  if (s.size() < 4 || s.size() > 128 || s.substr(s.size() - 3) != ".so")
    return false;
  for (unsigned char c : s)
    if (!(isalnum(c) || c == '_' || c == '-' || c == '.'))
      return false;
  return s.find("..") == std::string::npos && s[0] != '.';
}

/* Closes every descriptor but standard input, output, and error. */
static void close_other_descriptors()
{
#ifdef SYS_close_range
  if (!syscall(SYS_close_range, 3U, ~0U, 0U))
    return;
#endif
  long max= sysconf(_SC_OPEN_MAX);
  if (max < 0 || max > 65536)
    max= 65536;
  for (int fd= 3; fd < max; ++fd)
    close(fd);
}

/*
  The plugin directory: the parent of the directory holding this
  executable, which must be named marina_tool_dir.
*/
static bool find_plugin_dir(std::string *error)
{
  char exe[PATH_MAX];
  ssize_t n= readlink("/proc/self/exe", exe, sizeof(exe) - 1);
  if (n <= 0)
    return fail(error, std::string("Cannot find the tool's own path: ") +
                           strerror(errno));
  std::string path(exe, (size_t) n);
  size_t slash= path.rfind('/');
  std::string tool_dir=
      slash == std::string::npos ? "" : path.substr(0, slash);
  size_t parent= tool_dir.rfind('/');
  if (parent == std::string::npos || parent == 0 ||
      tool_dir.compare(parent + 1, std::string::npos, MARINA_TOOL_DIR) != 0)
    return fail(error, "marina_tool must be installed as <plugin_dir>/" +
                           std::string(MARINA_TOOL_DIR) + "/" +
                           MARINA_TOOL_NAME + ", not " + path);
  plugin_dir= tool_dir.substr(0, parent);
  struct stat st;
  if (stat(plugin_dir.c_str(), &st) || !S_ISDIR(st.st_mode))
    return fail(error, "Cannot inspect the plugin directory " + plugin_dir);
  if (!repo_trusted_file(st))
    return fail(error, "The plugin directory " + plugin_dir +
                           " must be owned by root and not writable by its "
                           "group or other users");
  if (st.st_uid != geteuid())
    return fail(error, "marina_tool is not running as the owner of " +
                           plugin_dir +
                           ": it must be set-user-ID root, on a file system "
                           "not mounted nosuid");
  return true;
}

/* A trusted_key_file, under the same ownership rules as option files. */
static bool read_trusted_key(const std::string &path, std::string *contents,
                             std::string *error)
{
  if (path.empty() || path[0] != '/')
    return fail(error, "trusted_key_file must be an absolute path");
  int fd= open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return fail(error, "Cannot open trusted Minisign key " + path + ": " +
                           strerror(errno));
  struct stat st;
  bool ok= !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
           st.st_size <= MAX_PUBLIC_KEY_BYTES;
  if (ok && !repo_trusted_file(st))
  {
    close(fd);
    return fail(error, "Trusted Minisign key " + path +
                           " must be root-owned and not group- or "
                           "world-writable");
  }
  contents->assign(ok ? (size_t) st.st_size : 0, '\0');
  size_t done= 0;
  while (ok && done < contents->size())
  {
    ssize_t r= read(fd, &(*contents)[done], contents->size() - done);
    if (r < 0 && errno == EINTR)
      continue;
    ok= r > 0;
    done+= ok ? (size_t) r : 0;
  }
  close(fd);
  return ok || fail(error, "Cannot read trusted Minisign key " + path);
}

/*
  Whether `path`, an agent's catalog key, could only have been put there by
  root: every directory on its resolved path is owned by root (or the tool's
  user) and closed to others, or root's and sticky, and, when the tool runs
  as root, it is under /etc, where keys belong.
*/
static bool trusted_key_path(const std::string &path, std::string *error)
{
  char resolved[PATH_MAX];
  if (path.empty() || path[0] != '/' || !realpath(path.c_str(), resolved))
    return fail(error, "Catalog key " + path +
                           " is not an absolute path to "
                           "an existing file");
  const std::string real= resolved;
  if (geteuid() == 0 && real.compare(0, 5, "/etc/") != 0)
    return fail(error, "Catalog key " + path +
                           " must be under /etc to be trusted by marina_tool");
  for (size_t slash= real.find('/', 1); slash != std::string::npos;
       slash= real.find('/', slash + 1))
  {
    struct stat st;
    const std::string directory= real.substr(0, slash);
    /* A sticky directory such as /tmp keeps others from replacing entries. */
    if (stat(directory.c_str(), &st) ||
        !(repo_trusted_file(st) || (st.st_uid == 0 && (st.st_mode & S_ISVTX))))
      return fail(error, "Catalog key " + path + ": " + directory +
                             " must be owned by root and not writable by "
                             "others");
  }
  return true;
}

/*
  The repositories configured in the option files the server reads, as far
  as only root could have written them. The defaults files are the server's
  --defaults-file and --defaults-extra-file; like the other option files, they
  count only when trusted. Unlike the server, $MARIADB_HOME and ~/.my.cnf are
  not read.
*/
static bool configured_repositories(
    const std::string &defaults_file, const std::string &extra_file,
    std::map<std::string, Marina_repository> *repos, std::string *error)
{
  std::vector<std::string> paths;
  if (!defaults_file.empty())
    paths.push_back(defaults_file);
  else
  {
#ifdef DEFAULT_SYSCONFDIR
    paths.push_back(std::string(DEFAULT_SYSCONFDIR) + "/my.cnf");
#else
    paths.push_back("/etc/my.cnf");
    paths.push_back("/etc/mysql/my.cnf");
#endif
    if (!extra_file.empty())
      paths.push_back(extra_file);
  }
  for (const std::string &path : paths)
    if (!repo_read_cnf(path, repos, error, 0, true, true))
      return false;
  return true;
}

/* The signed timestamp in a Minisign signature's trusted comment, or 0. */
static unsigned long long signed_timestamp(const std::string &signature)
{
  std::vector<std::string> lines= marina_text_lines(signature);
  const std::string tag= "timestamp:";
  size_t at= lines.size() == 4 ? lines[2].find(tag) : std::string::npos;
  if (at == std::string::npos)
    return 0;
  unsigned long long value= 0;
  for (size_t i= at + tag.size();
       i < lines[2].size() && isdigit((unsigned char) lines[2][i]) &&
       value < 1000000000000ULL;
       ++i)
    value= value * 10 + (unsigned long long) (lines[2][i] - '0');
  return value;
}

/*
  The newest signature timestamp used for each catalog and key, kept in
  <plugin_dir>/.marina.catalogs as "catalog<TAB>key<TAB>timestamp" lines.
*/
typedef std::map<std::string, unsigned long long> Timestamps;

static std::string timestamps_path()
{
  return plugin_dir + "/.marina.catalogs";
}

static Timestamps read_timestamps()
{
  Timestamps result;
  int fd= open(timestamps_path().c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return result;
  std::string text;
  char buffer[4096];
  ssize_t n;
  while ((n= read(fd, buffer, sizeof(buffer))) > 0 && text.size() < 1 << 20)
    text.append(buffer, (size_t) n);
  close(fd);
  for (const std::string &line : marina_text_lines(text))
  {
    size_t tab= line.rfind('\t');
    if (tab != std::string::npos && tab > 0)
      result[line.substr(0, tab)]= strtoull(line.c_str() + tab + 1, NULL, 10);
  }
  return result;
}

static bool write_all(int fd, const std::string &data)
{
  size_t done= 0;
  while (done < data.size())
  {
    ssize_t n= write(fd, data.data() + done, data.size() - done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return false;
    done+= (size_t) n;
  }
  return true;
}

/*
  Writes `data` to a new temporary file in the plugin directory and fsyncs
  it. Returns its path, or "" on failure.
*/
static std::string write_temporary(const std::string &data, mode_t mode)
{
  std::string path= plugin_dir + "/.marina-XXXXXX";
  int fd= mkstemp(&path[0]);
  if (fd < 0)
    return "";
  /* Set-user-ID root keeps the caller's group: give the file root's. */
  bool ok= (geteuid() || !fchown(fd, 0, 0)) && !fchmod(fd, mode) &&
           write_all(fd, data) && !fsync(fd);
  if (close(fd))
    ok= false;
  if (!ok)
  {
    unlink(path.c_str());
    return "";
  }
  return path;
}

/* Replaces `path` atomically with `data`. */
static bool replace_file(const std::string &path, const std::string &data,
                         mode_t mode)
{
  std::string temporary= write_temporary(data, mode);
  if (temporary.empty())
    return false;
  if (rename(temporary.c_str(), path.c_str()))
  {
    int saved= errno;
    unlink(temporary.c_str());
    errno= saved;
    return false;
  }
  return true;
}

/*
  Creates `path` with `data`; link(2) publishes it atomically and never
  overwrites a file that is already there.
*/
static bool create_file(const std::string &path, const std::string &data,
                        mode_t mode)
{
  std::string temporary= write_temporary(data, mode);
  if (temporary.empty())
    return false;
  bool ok= !link(temporary.c_str(), path.c_str());
  int saved= errno;
  unlink(temporary.c_str());
  errno= saved;
  return ok;
}

static void sync_plugin_dir()
{
  int fd= open(plugin_dir.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
  if (fd >= 0)
  {
    fsync(fd);
    close(fd);
  }
}

struct Verified_build
{
  std::string version, sha256, catalog;
};

/*
  Verifies the catalog chain of a request and the library it carries:
  returns the build's metadata in `build`.
*/
static bool verify_build(const std::vector<std::string> &fields,
                         const std::string &soname, Verified_build *build,
                         std::string *error)
{
  const std::string &catalog= fields[F_CATALOG], &name= fields[F_NAME],
                    &version= fields[F_VERSION], &key_file= fields[F_KEY_FILE],
                    &defaults_file= fields[F_DEFAULTS_FILE],
                    &extra_file= fields[F_EXTRA_FILE];
  std::string sha256= fields[F_SHA256];
  std::transform(sha256.begin(), sha256.end(), sha256.begin(), ::tolower);
  const size_t count= (size_t) atoi(fields[F_COUNT].c_str());
  const std::string &library= fields.back();
  if (!repo_catalog_valid(catalog) || name.empty() || version.empty() ||
      sha256.size() != 64)
    return fail(error, "Malformed build in the request");

  std::vector<std::string> segments;
  for (size_t begin= 0;;)
  {
    size_t slash= catalog.find('/', begin);
    segments.push_back(catalog.substr(begin, slash - begin));
    if (slash == std::string::npos)
      break;
    begin= slash + 1;
  }
  if (count != segments.size() || fields.size() != F_CHAIN + 2 * count + 1)
    return fail(error, "The request does not carry the catalogs from " +
                           segments[0] + " down to " + catalog);

  /*
    The agents name the key of the catalog Marina Server assigned; the other
    modules' catalogs are configured in option files.
  */
  std::string public_key;
  if (!key_file.empty())
  {
    if (!trusted_key_path(key_file, error) ||
        !read_trusted_key(key_file, &public_key, error))
      return false;
  }
  else
  {
    std::map<std::string, Marina_repository> repos;
    if (!configured_repositories(defaults_file, extra_file, &repos, error))
      return false;
    auto repo= repos.find(segments[0]);
    if (repo == repos.end() || !repo->second.enabled ||
        repo->second.url.compare(0, 8, "https://") != 0)
      return fail(error, "Catalog '" + segments[0] +
                             "' is not configured in an option file owned by "
                             "root and not writable by others");
    if (!read_trusted_key(repo->second.key, &public_key, error))
      return false;
  }

  Timestamps timestamps= read_timestamps();
  bool timestamps_changed= false;
  Marina_json root;
  std::string path;
  for (size_t i= 0; i < count; ++i)
  {
    const std::string &body= fields[F_CHAIN + 2 * i],
                      &signature= fields[F_CHAIN + 2 * i + 1];
    path+= (i ? "/" : "") + segments[i];
    std::string verify_error;
    if (!marina_verify_minisign(body, signature, public_key, &verify_error))
      return fail(error, "Catalog '" + path + "': " + verify_error);
    const std::string key= marina_text_lines(public_key).back();
    unsigned long long signed_at= signed_timestamp(signature);
    unsigned long long &newest= timestamps[path + "\t" + key];
    if (signed_at && signed_at < newest)
      return fail(error, "Catalog '" + path +
                             "' was signed before one already used here: "
                             "refresh the catalogs (SET GLOBAL "
                             "marina_refresh=ON) and try again");
    if (signed_at > newest)
    {
      newest= signed_at;
      timestamps_changed= true;
    }
    root= Marina_json();
    if (!marina_json_parse(body, &root) ||
        root.type != Marina_json::JSON_OBJECT)
      return fail(error, "Catalog '" + path + "' is not a JSON object");
    if (i + 1 == count)
      break;
    /* The next catalog is verified with the key this one lists for it. */
    const Marina_json *federation= root.get("federation");
    std::string member_key;
    if (federation && federation->type == Marina_json::JSON_ARRAY)
      for (const Marina_json &member : federation->items)
        if (member.type == Marina_json::JSON_OBJECT &&
            member.string("name") == segments[i + 1])
          member_key= member.string("public_key");
    if (!repo_federation_key_valid(member_key))
      return fail(error, "Catalog '" + path + "' does not federate '" +
                             segments[i + 1] + "'");
    public_key= "untrusted comment: federated catalog " + segments[i + 1] +
                "\n" + member_key + "\n";
  }

  const Marina_json *plugins= root.get("plugins");
  const Marina_json *entry= nullptr;
  if (plugins && plugins->type == Marina_json::JSON_ARRAY)
    for (const Marina_json &item : plugins->items)
    {
      std::string listed= item.type == Marina_json::JSON_OBJECT
                              ? item.string("sha256")
                              : std::string();
      std::transform(listed.begin(), listed.end(), listed.begin(), ::tolower);
      if (listed == sha256 && item.string("name") == name &&
          item.string("version") == version && item.string("soname") == soname)
        entry= &item;
    }
  if (!entry)
    return fail(error, "Catalog '" + catalog + "' does not list " + name +
                           " " + version + " (" + soname +
                           ") with that checksum");

  /* The checksum signed for the library itself. */
  std::string expected, what;
  if (!entry->string("encryption").empty())
  {
    expected= entry->string("plain_sha256");
    what= "plain_sha256";
  }
  else if (!entry->string("archive_type").empty())
  {
    if (entry->string("archive_type") != "tar.gz")
      return fail(error, "Unsupported archive type for " + name);
    expected= entry->string("archive_member_sha256");
    what= "archive_member_sha256";
    if (expected.empty())
      return fail(error, "Catalog '" + catalog +
                             "' gives no checksum for the "
                             "library inside the archive of " +
                             name + " " + version +
                             " (archive_member_sha256): its publisher "
                             "must import the build again");
  }
  else
  {
    expected= sha256;
    what= "sha256";
  }
  std::transform(expected.begin(), expected.end(), expected.begin(),
                 ::tolower);
  if (library.empty() || marina_sha256_hex(library) != expected)
    return fail(error, "The library does not match the " + what +
                           " signed in catalog '" + catalog + "'");

  if (timestamps_changed)
  {
    std::string text;
    for (const auto &item : timestamps)
      if (item.second)
        text+= item.first + "\t" + std::to_string(item.second) + "\n";
    if (!replace_file(timestamps_path(), text, 0644))
      return fail(error, "Cannot record catalog timestamps in " +
                             timestamps_path() + ": " + strerror(errno));
  }
  build->version= version;
  build->sha256= sha256;
  build->catalog= catalog;
  return true;
}

static bool regular_file(const std::string &path)
{
  struct stat st;
  return !lstat(path.c_str(), &st) && S_ISREG(st.st_mode);
}

static bool absent(const std::string &path)
{
  struct stat st;
  return lstat(path.c_str(), &st) && errno == ENOENT;
}

static bool run(const std::string &request, std::string *message,
                std::string *error)
{
  std::vector<std::string> fields;
  size_t pos= 0;
  std::string field;
  while (pos < request.size())
  {
    if (fields.size() >= MAX_FIELDS ||
        !marina_tool_next_field(request, &pos, MAX_PLUGIN_BYTES, &field))
      return fail(error, "Malformed request");
    fields.push_back(field);
  }
  if (fields.size() <= F_METADATA || fields[F_MAGIC] != MARINA_TOOL_MAGIC)
    return fail(error,
                "Malformed request, or a Marina module of another version");
  const std::string &action= fields[F_ACTION], &soname= fields[F_SONAME],
                    &suffix= fields[F_METADATA];
  if (!safe_soname(soname))
    return fail(error, "Unsafe soname");
  if (soname == "marina.so" || soname == "marina_agent.so" ||
      soname == "component_marina.so" || soname == "component_marina_agent.so")
    return fail(error, "Marina cannot manage itself or the other Marina "
                       "modules");
  if (suffix != ".marina.meta" && suffix != ".marina-agent.meta")
    return fail(error, "Unknown metadata suffix " + suffix);
  if (!find_plugin_dir(error))
    return false;
  const std::string library= plugin_dir + "/" + soname,
                    metadata= library + suffix,
                    /* <soname>.marina.backup or <soname>.marina-agent.backup */
                    backup= library + suffix.substr(0, suffix.size() - 5) +
                            ".backup",
                    metadata_backup= metadata + ".backup";

  if (action == "install" || action == "update")
  {
    if (fields.size() <= F_CHAIN || fields[F_COUNT].empty() ||
        fields[F_COUNT].find_first_not_of("0123456789") != std::string::npos ||
        fields[F_COUNT].size() > 2)
      return fail(error, "Malformed request");
    for (size_t i= F_CHAIN; i + 1 < fields.size(); ++i)
      if (fields[i].size() >
          ((i % 2) ? MAX_SIGNATURE_BYTES : MAX_CATALOG_BYTES))
        return fail(error, "A catalog in the request exceeds its size limit");
    if (action == "update" &&
        (!regular_file(library) || !regular_file(metadata)))
      return fail(error, soname + " was not installed by Marina (no " +
                             soname + suffix + ")");
    if (action == "update" && (!absent(backup) || !absent(metadata_backup)))
      return fail(error, "A previous update backup of " + soname +
                             " exists; manual recovery is required");
    Verified_build build;
    if (!verify_build(fields, soname, &build, error))
      return false;
    const std::string meta=
        build.version + "\n" + build.sha256 + "\n" + build.catalog + "\n";
    if (action == "install")
    {
      if (!absent(library))
        return fail(error, library + " already exists");
      if (!create_file(library, fields.back(), 0755))
        return fail(error, "Cannot write " + library + ": " + strerror(errno));
      if (!replace_file(metadata, meta, 0644))
      {
        std::string reason= strerror(errno);
        unlink(library.c_str());
        return fail(error, "Cannot write " + metadata + ": " + reason);
      }
      sync_plugin_dir();
      *message= "Installed " + library;
      return true;
    }
    /* update: the current library and metadata become the backup. */
    if (rename(library.c_str(), backup.c_str()))
      return fail(error, "Cannot back up " + library + ": " + strerror(errno));
    if (rename(metadata.c_str(), metadata_backup.c_str()))
    {
      std::string reason= strerror(errno);
      rename(backup.c_str(), library.c_str());
      return fail(error, "Cannot back up " + metadata + ": " + reason);
    }
    if (!create_file(library, fields.back(), 0755) ||
        !replace_file(metadata, meta, 0644))
    {
      std::string reason= strerror(errno);
      unlink(library.c_str());
      rename(backup.c_str(), library.c_str());
      rename(metadata_backup.c_str(), metadata.c_str());
      return fail(error, "Cannot write the new " + soname +
                             ", previous "
                             "version kept: " +
                             reason);
    }
    sync_plugin_dir();
    *message= "Updated " + library;
    return true;
  }
  if (fields.size() != F_METADATA + 1)
    return fail(error, "Malformed request");
  if (action == "restore")
  {
    if (!regular_file(backup))
      return fail(error, "No update backup of " + soname + " to restore");
    if (rename(backup.c_str(), library.c_str()))
      return fail(error, "Cannot restore " + library + ": " + strerror(errno));
    if (regular_file(metadata_backup)
            ? rename(metadata_backup.c_str(), metadata.c_str()) != 0
            : (unlink(metadata.c_str()) && errno != ENOENT))
      return fail(error, "Restored " + library +
                             " but not its metadata: " + strerror(errno));
    sync_plugin_dir();
    *message= "Restored " + library;
    return true;
  }
  if (action == "commit")
  {
    if ((unlink(backup.c_str()) && errno != ENOENT) ||
        (unlink(metadata_backup.c_str()) && errno != ENOENT))
      return fail(error, "Cannot remove the update backup of " + soname +
                             ": " + strerror(errno));
    sync_plugin_dir();
    *message= "Removed the update backup of " + soname;
    return true;
  }
  if (action == "uninstall")
  {
    if (!regular_file(library) || !regular_file(metadata))
      return fail(error, soname + " was not installed by Marina (no " +
                             soname + suffix + "): remove it manually");
    if (unlink(library.c_str()))
      return fail(error, "Cannot remove " + library + ": " + strerror(errno));
    if (unlink(metadata.c_str()) && errno != ENOENT)
      return fail(error, "Removed " + library +
                             " but not its metadata: " + strerror(errno));
    sync_plugin_dir();
    *message= "Removed " + library;
    return true;
  }
  return fail(error, "Unknown action " + action);
}

int main(int argc, char **)
{
  close_other_descriptors();
  signal(SIGPIPE, SIG_IGN);
  umask(022);
  clearenv();
  if (chdir("/"))
    return 2;
  std::string request, message, error;
  bool ok;
  if (argc != 1 || isatty(0))
    ok= fail(&error, "marina_tool is started by the marina plugin, which "
                     "sends it a request on standard input");
  else
  {
    static char buffer[64 * 1024];
    ssize_t n;
    while ((n= read(0, buffer, sizeof(buffer))) != 0)
    {
      if (n < 0 && errno == EINTR)
        continue;
      if (n < 0 || request.size() + (size_t) n > MAX_REQUEST_BYTES)
        break;
      request.append(buffer, (size_t) n);
    }
    ok= n == 0 ? run(request, &message, &error)
               : fail(&error, "Cannot read the request, or it is too large");
  }
  std::string reply;
  marina_tool_field(&reply, ok ? "ok" : "error");
  marina_tool_field(&reply, ok ? message : error);
  write_all(1, reply);
  return ok ? 0 : 1;
}

/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

/*
  marina_tool: the only part of Marina that writes plugins.

  Installed as <plugin_dir>/marina_tool_dir/marina_tool, set-user-ID root, in
  a directory only the server's user can enter (like auth_pam_tool), so the
  plugin directory and the rest of the installation can stay root-owned and
  read-only for the server. Each Marina module (marina, marina_agent,
  component_marina, component_marina_agent) downloads a build, decrypts it
  when it is encrypted, and runs this tool with the file and the build's
  signature (see marina_tool.h). The same tool serves MariaDB and MySQL:
  MARINA_TOOL_FLAVOR, "mariadb" or "mysql", is the <flavor> below.

  The tool trusts nothing the server says. It reads the file and the
  signature with the permissions of the user that started it, then:
  - finds the catalog's Minisign key: the built-in MariaDB key, or a key file
    only root could have put there, under /etc (or <basedir>/etc) in
    directories only root can change (see trusted_key_path()). For a
    federated catalog whose key is not installed, the module names the key
    of the catalog it is configured or assigned, and gives the signed
    catalogs down to the federated one's parent (--via): when that key's
    .trust file says "federated community", the tool verifies each with the
    key its parent lists, takes the federated catalog's key from its parent,
    and installs its build as community, whatever the build says;
  - verifies the signature of the build statement (see marina_tool.h) with
    that key, and the file's SHA-256 against the statement;
  - works out the build's trust: the trust the statement suggests, as far as
    the local trust of the key goes (its .trust file, verified without one;
    see repo_effective_trust());
  - installs the whole build: a library as <plugin_dir>/<soname>, or every
    file of a tar.gz with Marina's layout, the tree of a tarball install of
    the server:
      lib/plugin/...   in the plugin directory (lib64/plugin, and
                       lib/mariadb/plugin or lib/mysql/plugin, too)
      etc/...          in <etc>: /etc, or <basedir>/etc when the plugin
                       directory is <basedir>/lib/plugin (a tarball install)
      root/...         at that path from /
      bin/, sbin/, lib/, lib64/, libexec/, include/, share/
                       in the basedir: what the plugin directory's lib or
                       lib64 directory is in
    The test suites the build ships for mtr (mariadb-test/, mysql-test/,
    and share/mariadb-test/ or share/mysql-test/) and the build's metadata
    (a .yml file at the top of the layout) are left out without a word, and
    so is the .cnf MARIADB_ADD_PLUGIN writes when a plugin names none, which
    only loads the library (see is_default_config());
    other files are left out, with a warning. A tar.gz without
    lib/plugin/<soname>, at its top or under one top directory, installs only
    the library its statement names (member), as <plugin_dir>/<soname>;
  - for a build below verified, accepts only files in the plugin directory,
    <basedir>/share/<flavor>/<name>/, and <etc>/<flavor>/<name>/, and no
    set-user-ID or set-group-ID file;
  - accepts only regular files and directories in an archive, creates the
    directories it needs, follows no symbolic link on the way to a file, and
    never replaces a file it did not install: the install fails, listing
    them. A configuration file (under /etc or <etc>) that exists already is
    kept, and the new one written as <file>.marinanew, with a warning.
  Each install's files are listed in its manifest, <soname>.marina.files in
  the plugin directory (.marina-agent.files for the agents), next to its
  metadata, <soname>.marina.meta: uninstall removes exactly those files, but
  keeps a configuration file that was changed as <file>.marinasave. Update
  keeps the previous files as <file>.marina.backup until "commit", or puts
  them back on "restore".
  The plugin directory is the parent of the tool's own directory, never a
  path the server gives, and must be owned by root (or the tool's user) and
  not writable by anyone else.
*/

#include "marina_crypto.h"
#include "marina_json.h"
#include "marina_repositories.h"
#include "marina_tool.h"

#include <archive.h>
#include <archive_entry.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#ifndef MARINA_TOOL_FLAVOR
#define MARINA_TOOL_FLAVOR "mariadb"
#endif

#define MAX_CATALOG_BYTES (32U * 1024U * 1024U)
#define MAX_SIGNATURE_BYTES (16U * 1024U)
#define MAX_PUBLIC_KEY_BYTES (4U * 1024U)
#define MAX_PLUGIN_BYTES (512U * 1024U * 1024U)
/* What an archive may hold, once extracted. */
#define MAX_EXTRACTED_BYTES (1024U * 1024U * 1024U)
#define MAX_ARCHIVE_FILES 10000U
#define MAX_MANIFEST_BYTES (4U * 1024U * 1024U)

/* The plugin directory, the basedir ("" when unknown), and <etc>. */
static std::string plugin_dir, basedir, etc_dir;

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

static bool marina_module(const std::string &soname)
{
  return soname == "marina.so" || soname == "marina_agent.so" ||
         soname == "component_marina.so" ||
         soname == "component_marina_agent.so";
}

/* A plugin name, which names directories too. */
static bool safe_name(const std::string &s)
{
  if (s.empty() || s.size() > 128 || s[0] == '.' || s[0] == '-')
    return false;
  for (unsigned char c : s)
    if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == '+'))
      return false;
  return true;
}

static bool hex_sha256(const std::string &s)
{
  return s.size() == 64 &&
         s.find_first_not_of("0123456789abcdef") == std::string::npos;
}

static bool starts_with(const std::string &s, const std::string &prefix)
{
  return s.compare(0, prefix.size(), prefix) == 0;
}

static bool ends_with(const std::string &s, const std::string &suffix)
{
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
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
  executable, which must be named marina_tool_dir. The basedir is what the
  last lib or lib64 directory on its path is in.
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
  etc_dir= "/etc";
  for (const std::string lib : {"/lib/", "/lib64/"})
  {
    size_t at= (plugin_dir + "/").rfind(lib);
    if (at != std::string::npos && at > 0 &&
        (basedir.empty() || at > basedir.size()))
      basedir= plugin_dir.substr(0, at);
  }
  for (const std::string lib : {"/lib/plugin", "/lib64/plugin"})
    if (!basedir.empty() && plugin_dir == basedir + lib)
      etc_dir= basedir + "/etc";
  return true;
}

/*
  Reads `path`, a file the caller names, with the caller's permissions: at
  most `limit` bytes.
*/
static bool read_as_caller(const std::string &path, size_t limit,
                           std::string *data, std::string *error)
{
  const uid_t effective= geteuid();
  if (effective != getuid() && seteuid(getuid()))
    return fail(error, std::string("Cannot drop privileges: ") +
                           strerror(errno));
  int fd= open(path.c_str(), O_RDONLY | O_CLOEXEC);
  int saved= errno;
  if (effective != getuid() && seteuid(effective))
  {
    /* Without its privileges back, the tool can do no harm: just stop. */
    _exit(2);
  }
  if (fd < 0)
    return fail(error, "Cannot open " + path + ": " + strerror(saved));
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) ||
      (unsigned long long) st.st_size > limit)
  {
    close(fd);
    return fail(error, path + " is not a regular file of at most " +
                           std::to_string(limit / 1024) + " KiB");
  }
  data->assign((size_t) st.st_size, '\0');
  size_t done= 0;
  bool ok= true;
  while (ok && done < data->size())
  {
    ssize_t r= read(fd, &(*data)[done], data->size() - done);
    if (r < 0 && errno == EINTR)
      continue;
    ok= r > 0;
    done+= ok ? (size_t) r : 0;
  }
  close(fd);
  return ok || fail(error, "Cannot read " + path);
}

/* A key or .trust file, under the same ownership rules as option files. */
static bool read_trusted_key(const std::string &path, std::string *contents,
                             std::string *error)
{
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
  Whether `real`, a resolved path, is where keys belong when the tool runs as
  root: under /etc, or, for a tarball install, under <basedir>/etc.
*/
static bool key_location_allowed(const std::string &real)
{
  return starts_with(real, "/etc/") || starts_with(real, etc_dir + "/");
}

/*
  Whether `path`, a key file, could only have been put there by root: every
  directory on its resolved path is owned by root (or the tool's user) and
  closed to others, or root's and sticky, and, when the tool runs as root,
  it is where keys belong (key_location_allowed()).
*/
static bool trusted_key_path(const std::string &path, std::string *error)
{
  char resolved[PATH_MAX];
  if (path.empty() || path[0] != '/' || !realpath(path.c_str(), resolved))
    return fail(error, "Catalog key " + path +
                           " is not an absolute path to an existing file");
  const std::string real= resolved;
  if (geteuid() == 0 && !key_location_allowed(real))
    return fail(error, "Catalog key " + path + " must be under /etc" +
                           (etc_dir == "/etc" ? "" : " or " + etc_dir) +
                           " to be trusted by marina_tool");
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
  The local trust of the key file `path`: from its .trust file (see
  repo_trust_file()), which follows the key file's ownership rules, or
  verified without one. `federated` tells whether the .trust file says
  "federated community".
*/
static bool key_file_trust(const std::string &path, int *rank,
                           bool *federated, std::string *error)
{
  const std::string trust_path= repo_trust_file(path);
  struct stat st;
  *federated= false;
  if (lstat(trust_path.c_str(), &st) && errno == ENOENT)
  {
    *rank= 2;
    return true;
  }
  std::string text;
  if (!read_trusted_key(trust_path, &text, error))
    return false;
  if (!repo_parse_trust(text, rank, federated))
    return fail(error, trust_path +
                           " must contain verified, screened, or community, "
                           "then optionally federated community");
  return true;
}

/*
  The catalog key `key` names (see marina_tool.h), its local trust, and
  whether its .trust file says "federated community": the built-in key is
  verified, and has no .trust file.
*/
static bool load_key(const std::string &key, std::string *public_key,
                     int *rank, bool *federated, std::string *error)
{
  if (key == MARINA_TOOL_BUILTIN_KEY)
  {
    *public_key= repo_builtin_key();
    *rank= 2;
    *federated= false;
    return !public_key->empty() ||
           fail(error, "This marina_tool has no built-in catalog key");
  }
  std::string path= key;
  if (key.empty() || key[0] != '/')
  {
    if (!safe_name(key))
      return fail(error, "Invalid catalog key name " + key);
    path= "/etc/marina/trusted.d/" + key + ".pub";
    struct stat st;
    if (etc_dir != "/etc" && lstat(path.c_str(), &st))
      path= etc_dir + "/marina/trusted.d/" + key + ".pub";
    if (lstat(path.c_str(), &st))
      return fail(error, "No catalog key " + key + ": install it as " + path);
  }
  return trusted_key_path(path, error) &&
         read_trusted_key(path, public_key, error) &&
         key_file_trust(path, rank, federated, error);
}

/*
  Follows `via`, the signed catalogs from the one `catalog` starts with down
  to the parent of the last one it names, each a pair of files (body,
  Minisign signature): verifies each with `*public_key`, then replaces it with
  the key the catalog lists for the next one.
*/
static bool follow_federation(const std::string &catalog,
                              const std::vector<std::string> &via,
                              std::string *public_key, std::string *error)
{
  std::vector<std::string> segments;
  for (size_t begin= 0;;)
  {
    const size_t slash= catalog.find('/', begin);
    segments.push_back(catalog.substr(begin, slash - begin));
    if (slash == std::string::npos)
      break;
    begin= slash + 1;
  }
  if (segments.size() != via.size() + 1)
    return fail(error, "--via must give the catalogs from " + segments[0] +
                           " down to the parent of " + catalog);
  std::string path;
  for (size_t i= 0; i < via.size(); ++i)
  {
    const size_t colon= via[i].find(':');
    std::string body, signature, verify_error;
    path+= (i ? "/" : "") + segments[i];
    if (colon == std::string::npos)
      return fail(error, "--via takes CATALOG:SIGNATURE");
    if (!read_as_caller(via[i].substr(0, colon), MAX_CATALOG_BYTES, &body,
                        error) ||
        !read_as_caller(via[i].substr(colon + 1), MAX_SIGNATURE_BYTES,
                        &signature, error))
      return false;
    if (!marina_verify_minisign(body, signature, *public_key, &verify_error))
      return fail(error, "Catalog '" + path + "': " + verify_error);
    Marina_json root;
    if (!marina_json_parse(body, &root) ||
        root.type != Marina_json::JSON_OBJECT)
      return fail(error, "Catalog '" + path + "' is not a JSON object");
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
    *public_key= "untrusted comment: federated catalog " + segments[i + 1] +
                 "\n" + member_key + "\n";
  }
  return true;
}

/* A verified build statement (see marina_tool.h). */
struct Statement
{
  std::string name, version, soname, sha256, plain_sha256, member, trust;
};

/*
  Verifies `bundle`, a build signature, with `public_key`, and reads its
  statement.
*/
static bool verify_statement(const std::string &bundle,
                             const std::string &public_key,
                             Statement *statement, std::string *error)
{
  std::vector<std::string> lines= marina_text_lines(bundle);
  if (lines.size() != 5 || !starts_with(lines[0], MARINA_TOOL_STATEMENT " "))
    return fail(error, "The build signature is not a Marina build statement "
                       "with its Minisign signature");
  std::string signature;
  for (size_t i= 1; i < lines.size(); ++i)
    signature+= lines[i] + "\n";
  std::string verify_error;
  if (!marina_verify_minisign(lines[0], signature, public_key, &verify_error))
    return fail(error, "The build signature does not verify with the "
                       "catalog's key: " +
                           verify_error);
  std::map<std::string, std::string> fields;
  for (size_t begin= sizeof(MARINA_TOOL_STATEMENT); begin <= lines[0].size();)
  {
    size_t end= lines[0].find(' ', begin);
    if (end == std::string::npos)
      end= lines[0].size();
    const std::string token= lines[0].substr(begin, end - begin);
    const size_t equal= token.find('=');
    if (equal == std::string::npos || equal == 0 ||
        !fields.emplace(token.substr(0, equal), token.substr(equal + 1))
             .second)
      return fail(error, "Malformed build statement");
    begin= end + 1;
  }
  statement->name= fields["name"];
  statement->version= fields["version"];
  statement->soname= fields["soname"];
  statement->sha256= fields["sha256"];
  statement->plain_sha256= fields["plain_sha256"];
  statement->member= fields["member"];
  statement->trust= fields["trust"];
  if (!safe_name(statement->name) || statement->version.empty() ||
      statement->version.size() > 128 || !safe_soname(statement->soname) ||
      !hex_sha256(statement->sha256) ||
      !(statement->plain_sha256.empty() ||
        hex_sha256(statement->plain_sha256)))
    return fail(error, "Malformed build statement");
  for (unsigned char c : statement->version)
    if (c < 0x21 || c == '/')
      return fail(error, "Malformed build statement");
  return true;
}

/* A file to install. */
struct Planned
{
  std::string target, data;
  mode_t mode;
  bool config;
};

/*
  The archive members of a tar.gz: regular files only, with their mode; a
  directory is created when a file needs it, and anything else is refused.
*/
static bool read_archive(const std::string &archive,
                         std::vector<std::pair<std::string, Planned>> *files,
                         std::string *error)
{
  struct archive *reader= archive_read_new();
  archive_read_support_filter_gzip(reader);
  archive_read_support_format_tar(reader);
  if (archive_read_open_memory(reader, archive.data(), archive.size()) !=
      ARCHIVE_OK)
  {
    std::string reason= archive_error_string(reader)
                            ? archive_error_string(reader)
                            : "unknown error";
    archive_read_free(reader);
    return fail(error, "Cannot open the archive: " + reason);
  }
  size_t total= 0;
  bool ok= true;
  struct archive_entry *item;
  int rc= ARCHIVE_OK;
  while (ok && (rc= archive_read_next_header(reader, &item)) == ARCHIVE_OK)
  {
    const char *name= archive_entry_pathname(item);
    std::string path= name ? name : "";
    while (starts_with(path, "./"))
      path.erase(0, 2);
    while (!path.empty() && path.back() == '/')
      path.pop_back();
    if (path.empty())
      continue;
    const mode_t type= archive_entry_filetype(item);
    if (type == AE_IFDIR && !archive_entry_hardlink(item))
      continue;
    if (type != AE_IFREG || archive_entry_hardlink(item) ||
        archive_entry_symlink(item))
    {
      ok= fail(error, "The archive holds " + path +
                          ", which is not a regular file or a directory: "
                          "Marina installs no links or special files");
      break;
    }
    if (files->size() >= MAX_ARCHIVE_FILES)
    {
      ok= fail(error, "The archive holds too many files");
      break;
    }
    Planned file;
    file.mode= archive_entry_perm(item) & 07777;
    file.config= false;
    char buffer[8192];
    la_ssize_t n;
    while ((n= archive_read_data(reader, buffer, sizeof(buffer))) > 0)
    {
      total+= (size_t) n;
      if (total > MAX_EXTRACTED_BYTES)
        break;
      file.data.append(buffer, (size_t) n);
    }
    if (n < 0 || total > MAX_EXTRACTED_BYTES)
    {
      ok= fail(error, n < 0 ? std::string("Cannot extract ") + path + ": " +
                                  archive_error_string(reader)
                            : std::string("The archive is too large"));
      break;
    }
    files->emplace_back(path, file);
  }
  if (ok && rc != ARCHIVE_EOF)
    ok= fail(error, std::string("Invalid or truncated archive: ") +
                        (archive_error_string(reader)
                             ? archive_error_string(reader)
                             : "unknown error"));
  archive_read_free(reader);
  return ok;
}

/* The components of an archive member's path, or false when it is unsafe. */
static bool split_member(const std::string &path,
                         std::vector<std::string> *parts)
{
  if (path.empty() || path[0] == '/' ||
      path.find_first_of("\n\r") != std::string::npos)
    return false;
  for (size_t begin= 0; begin <= path.size();)
  {
    size_t slash= path.find('/', begin);
    if (slash == std::string::npos)
      slash= path.size();
    const std::string part= path.substr(begin, slash - begin);
    if (part.empty() || part == "." || part == "..")
      return false;
    parts->push_back(part);
    begin= slash + 1;
  }
  return true;
}

static std::string join(const std::vector<std::string> &parts, size_t from)
{
  std::string path;
  for (size_t i= from; i < parts.size(); ++i)
    path+= (i > from ? "/" : "") + parts[i];
  return path;
}

/*
  The number of leading components of `parts` that name the plugin
  directory: lib/plugin, lib64/plugin, lib/mariadb/plugin, or
  lib/mysql/plugin (lib64 too); 0 when they do not.
*/
static size_t plugin_dir_parts(const std::vector<std::string> &parts)
{
  if (parts.size() < 2 || (parts[0] != "lib" && parts[0] != "lib64"))
    return 0;
  if (parts[1] == "plugin")
    return 2;
  return parts.size() > 2 && (parts[1] == "mariadb" || parts[1] == "mysql") &&
                 parts[2] == "plugin"
             ? 3
             : 0;
}

/*
  Where a member of an archive with Marina's layout goes: "" for a member
  outside the layout.
*/
static std::string member_target(const std::vector<std::string> &parts)
{
  const std::string &top= parts[0];
  const size_t plugin= plugin_dir_parts(parts);
  if (plugin && parts.size() > plugin)
    return plugin_dir + "/" + join(parts, plugin);
  if (parts.size() < 2)
    return "";
  if (top == "etc")
    return etc_dir + "/" + join(parts, 1);
  if (top == "root")
    return "/" + join(parts, 1);
  for (const char *dir :
       {"bin", "sbin", "lib", "lib64", "libexec", "include", "share"})
    if (top == dir)
      return basedir.empty() ? "" : basedir + "/" + join(parts, 0);
  return "";
}

static bool is_config(const std::string &target)
{
  return starts_with(target, "/etc/") || starts_with(target, etc_dir + "/");
}

/*
  Whether a member of an archive with Marina's layout is part of the package
  rather than of the install: the test suite the build ships for mtr, or the
  build's metadata (<package>.yml, at the top). It is not installed and not
  reported.
*/
static bool is_package_only(const std::vector<std::string> &parts)
{
  const auto test_dir= [](const std::string &dir)
  { return dir == "mariadb-test" || dir == "mysql-test"; };
  return (parts.size() == 1 && (ends_with(parts[0], ".yml") ||
                                ends_with(parts[0], ".yaml"))) ||
         (parts.size() > 1 && test_dir(parts[0])) ||
         (parts.size() > 2 && parts[0] == "share" && test_dir(parts[1]));
}

/*
  Whether `planned` is the configuration file MARIADB_ADD_PLUGIN writes for a
  plugin that names none: a .cnf under /etc (or <etc>) that only says
  "[mariadb]" and "plugin-load-add=<soname>". The plugin loads what the tool
  installs with INSTALL SONAME, which the server remembers, so that file would
  only load the library a second time at the next start. It is not installed
  and not reported. Blank lines, comments, and spaces do not count.
*/
static bool is_default_config(const Planned &planned,
                              const std::string &soname)
{
  if (!planned.config || !ends_with(planned.target, ".cnf"))
    return false;
  const auto trim= [](std::string s)
  {
    const char *space= " \t\r";
    s.erase(0, s.find_first_not_of(space));
    s.erase(s.find_last_not_of(space) + 1);
    return s;
  };
  std::vector<std::string> lines;
  size_t start= 0;
  while (start <= planned.data.size())
  {
    size_t end= planned.data.find('\n', start);
    if (end == std::string::npos)
      end= planned.data.size();
    const std::string line=
        trim(planned.data.substr(start, end - start));
    if (!line.empty() && line[0] != '#' && line[0] != ';')
      lines.push_back(line);
    start= end + 1;
  }
  if (lines.size() != 2 || lines[0] != "[mariadb]")
    return false;
  const size_t equals= lines[1].find('=');
  if (equals == std::string::npos)
    return false;
  std::string key= trim(lines[1].substr(0, equals));
  std::replace(key.begin(), key.end(), '_', '-');
  const std::string value= trim(lines[1].substr(equals + 1));
  return key == "plugin-load-add" &&
         (value == soname ||
          (ends_with(soname, ".so") &&
           value == soname.substr(0, soname.size() - 3)));
}

/*
  The files of a build: `payload` is a library, or a tar.gz (see the top of
  this file). `skipped` gets the members outside Marina's layout.
*/
static bool plan_build(const Statement &statement, const std::string &payload,
                       std::vector<Planned> *plan,
                       std::vector<std::string> *skipped, std::string *error)
{
  const std::string library= plugin_dir + "/" + statement.soname;
  if (payload.size() < 2 || (unsigned char) payload[0] != 0x1f ||
      (unsigned char) payload[1] != 0x8b)
  {
    if (!statement.member.empty())
      return fail(error, "The build of " + statement.name +
                             " is not the tar.gz its signature describes");
    plan->push_back(Planned{library, payload, 0755, false});
    return true;
  }
  std::vector<std::pair<std::string, Planned>> files;
  if (!read_archive(payload, &files, error))
    return false;
  /* Marina's layout, at the top of the archive or under one directory. */
  std::string root;
  bool layout= false;
  for (const std::string lib :
       {"lib/plugin/", "lib64/plugin/", "lib/mariadb/plugin/",
        "lib/mysql/plugin/", "lib64/mariadb/plugin/", "lib64/mysql/plugin/"})
    for (const auto &file : files)
    {
      const size_t slash= file.first.find('/');
      if (file.first == lib + statement.soname)
        layout= true, root= "";
      else if (!layout && slash != std::string::npos &&
               file.first.compare(slash + 1, std::string::npos,
                                  lib + statement.soname) == 0)
      {
        const std::string top= file.first.substr(0, slash + 1);
        bool all= true;
        for (const auto &other : files)
          all= all && starts_with(other.first, top);
        if (all)
          layout= true, root= top;
      }
    }
  if (!layout)
  {
    std::string member= statement.member;
    while (starts_with(member, "./"))
      member.erase(0, 2);
    for (auto &file : files)
      if (!member.empty() && file.first == member)
      {
        plan->push_back(Planned{library, std::move(file.second.data), 0755,
                                false});
        return true;
      }
    return fail(error, statement.member.empty()
                           ? "The archive of " + statement.name +
                                 " holds neither lib/plugin/" +
                                 statement.soname +
                                 " nor a member named by its signature"
                           : "The archive of " + statement.name +
                                 " does not hold " + statement.member);
  }
  std::set<std::string> targets;
  for (auto &file : files)
  {
    std::vector<std::string> parts;
    if (!split_member(file.first.substr(root.size()), &parts))
      return fail(error, "Unsafe path in the archive: " + file.first);
    if (is_package_only(parts))
      continue;
    Planned planned= std::move(file.second);
    planned.target= member_target(parts);
    if (planned.target.empty())
    {
      skipped->push_back(file.first);
      continue;
    }
    if (!targets.insert(planned.target).second)
      return fail(error, "The archive holds " + planned.target + " twice");
    /* Nobody but root may write what the tool installs. */
    planned.mode&= ~(mode_t) 022;
    planned.config= is_config(planned.target);
    if (is_default_config(planned, statement.soname))
      continue;
    plan->push_back(std::move(planned));
  }
  return true;
}

/*
  Whether a build at trust rank `rank` may install `target`. Marina's own
  files are never a build's.
*/
static bool target_allowed(const std::string &target, const Statement &st,
                           int rank, std::string *why)
{
  const std::string base= target.substr(target.rfind('/') + 1);
  const std::string tool_dir= plugin_dir + "/" MARINA_TOOL_DIR;
  if (target == tool_dir || starts_with(target, tool_dir + "/") ||
      starts_with(base, ".marina-") || ends_with(base, ".marinanew") ||
      ends_with(base, ".marinasave") || ends_with(base, ".marina.backup") ||
      ends_with(base, ".marina-agent.backup") ||
      ends_with(base, ".marina.meta") || ends_with(base, ".marina-agent.meta") ||
      ends_with(base, ".marina.files") ||
      ends_with(base, ".marina-agent.files") ||
      ends_with(base, ".marina.files.backup") ||
      ends_with(base, ".marina-agent.files.backup") ||
      ends_with(base, ".meta.backup") ||
      (starts_with(target, plugin_dir + "/") &&
       target.find('/', plugin_dir.size() + 1) == std::string::npos &&
       marina_module(base)))
  {
    *why= "it is Marina's";
    return false;
  }
  if (rank >= 2)
    return true;
  const std::string flavor= MARINA_TOOL_FLAVOR;
  if (starts_with(target, plugin_dir + "/") ||
      (!basedir.empty() &&
       starts_with(target, basedir + "/share/" + flavor + "/" + st.name +
                               "/")) ||
      starts_with(target, etc_dir + "/" + flavor + "/" + st.name + "/"))
    return true;
  *why= "a build below verified installs only in " + plugin_dir +
        (basedir.empty() ? std::string()
                         : ", " + basedir + "/share/" + flavor + "/" +
                               st.name + "/") +
        ", and " + etc_dir + "/" + flavor + "/" + st.name + "/";
  return false;
}

/*
  A directory and an entry in it, opened without following symbolic links
  (see open_parent()).
*/
struct Parent
{
  int fd= -1;
  std::string leaf;
  ~Parent()
  {
    if (fd >= 0)
      close(fd);
  }
};

/*
  Opens the directory holding `path`, following no symbolic link. With
  `created`, missing directories are made, root-owned, and listed there.
*/
static bool open_parent(const std::string &path, Parent *parent,
                        std::vector<std::string> *created,
                        std::string *error)
{
  std::vector<std::string> parts;
  if (path.size() < 2 || path[0] != '/' ||
      !split_member(path.substr(1), &parts))
    return fail(error, "Invalid path " + path);
  int fd= open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  std::string walked;
  for (size_t i= 0; fd >= 0 && i + 1 < parts.size(); ++i)
  {
    walked+= "/" + parts[i];
    int next= openat(fd, parts[i].c_str(),
                     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (next < 0 && errno == ENOENT && created)
    {
      const bool made= !mkdirat(fd, parts[i].c_str(), 0755);
      if (!made && errno != EEXIST)
      {
        int saved= errno;
        close(fd);
        errno= saved;
        return fail(error,
                    "Cannot create " + walked + ": " + strerror(saved));
      }
      if (made)
      {
        created->push_back(walked);
        /* Set-user-ID root keeps the caller's group: give it root's. */
        if (geteuid() == 0)
          (void) fchownat(fd, parts[i].c_str(), 0, 0, AT_SYMLINK_NOFOLLOW);
      }
      next= openat(fd, parts[i].c_str(),
                   O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    int saved= errno;
    close(fd);
    fd= next;
    if (fd < 0)
    {
      errno= saved;
      return fail(error, walked +
                             (saved == ELOOP || saved == ENOTDIR
                                  ? std::string(" is a symbolic link or "
                                                "not a directory")
                                  : std::string(": ") + strerror(saved)));
    }
  }
  if (fd < 0)
    return fail(error, std::string("Cannot open /: ") + strerror(errno));
  parent->fd= fd;
  parent->leaf= parts.back();
  return true;
}

/*
  What is at `path`: 0 when nothing, or the S_IFMT bits; -1 on error, with
  `error` set when given.
*/
static int file_type(const std::string &path, std::string *error= NULL)
{
  Parent parent;
  std::string ignored;
  if (!open_parent(path, &parent, NULL, error ? error : &ignored))
    return errno == ENOENT ? 0 : -1;
  struct stat st;
  if (fstatat(parent.fd, parent.leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW))
  {
    if (errno == ENOENT)
      return 0;
    if (error)
      *error= "Cannot inspect " + path + ": " + strerror(errno);
    return -1;
  }
  return (int) (st.st_mode & S_IFMT);
}

/* The SHA-256 of the regular file at `path`, or "". */
static std::string file_sha256(const std::string &path)
{
  Parent parent;
  std::string ignored;
  if (!open_parent(path, &parent, NULL, &ignored))
    return "";
  int fd= openat(parent.fd, parent.leaf.c_str(),
                 O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return "";
  struct stat st;
  std::string data;
  bool ok= !fstat(fd, &st) && S_ISREG(st.st_mode) &&
           (unsigned long long) st.st_size <= MAX_EXTRACTED_BYTES;
  char buffer[8192];
  ssize_t n;
  while (ok && (n= read(fd, buffer, sizeof(buffer))) != 0)
  {
    if (n < 0 && errno == EINTR)
      continue;
    ok= n > 0;
    if (ok)
      data.append(buffer, (size_t) n);
  }
  close(fd);
  return ok ? marina_sha256_hex(data) : "";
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
  Writes `data` to `path`, root-owned with `mode`: through a temporary file
  in the same directory, published with link(2), which never replaces a
  file, or rename(2) with `replace`.
*/
static bool write_file(const std::string &path, const std::string &data,
                       mode_t mode, bool replace,
                       std::vector<std::string> *created, std::string *error)
{
  Parent parent;
  if (!open_parent(path, &parent, created, error))
    return false;
  static unsigned counter;
  const std::string temporary= ".marina-" + std::to_string(getpid()) + "-" +
                               std::to_string(++counter);
  int fd= openat(parent.fd, temporary.c_str(),
                 O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0)
    return fail(error, "Cannot write " + path + ": " + strerror(errno));
  /* Set-user-ID root keeps the caller's group: give the file root's. */
  bool ok= (geteuid() || !fchown(fd, 0, 0)) && write_all(fd, data) &&
           !fchmod(fd, mode) && !fsync(fd);
  if (close(fd))
    ok= false;
  if (ok)
    ok= replace ? !renameat(parent.fd, temporary.c_str(), parent.fd,
                            parent.leaf.c_str())
                : !linkat(parent.fd, temporary.c_str(), parent.fd,
                          parent.leaf.c_str(), 0);
  int saved= errno;
  unlinkat(parent.fd, temporary.c_str(), 0);
  if (!ok)
    return fail(error, "Cannot write " + path + ": " + strerror(saved));
  fsync(parent.fd);
  return true;
}

static bool remove_file(const std::string &path)
{
  Parent parent;
  std::string ignored;
  if (!open_parent(path, &parent, NULL, &ignored))
    return errno == ENOENT;
  return !unlinkat(parent.fd, parent.leaf.c_str(), 0) || errno == ENOENT;
}

/* Removes the directory `path` when it is empty. */
static void remove_directory(const std::string &path)
{
  Parent parent;
  std::string ignored;
  if (open_parent(path, &parent, NULL, &ignored))
    unlinkat(parent.fd, parent.leaf.c_str(), AT_REMOVEDIR);
}

/* Renames `path` to `path + suffix`, in its directory. */
static bool rename_file(const std::string &path, const std::string &suffix,
                        bool back= false)
{
  Parent parent;
  std::string ignored;
  if (!open_parent(path, &parent, NULL, &ignored))
    return false;
  const std::string other= parent.leaf + suffix;
  return back ? !renameat(parent.fd, other.c_str(), parent.fd,
                          parent.leaf.c_str())
              : !renameat(parent.fd, parent.leaf.c_str(), parent.fd,
                          other.c_str());
}

/*
  An install's manifest (<soname>.marina.files): one line per file, "f" for
  a file, "c" for a configuration file, "d" for a directory the install
  created, then the mode, the SHA-256 ("-" for a directory), and the path.
*/
struct Item
{
  char kind;
  mode_t mode;
  std::string sha256, path;
};
typedef std::vector<Item> Manifest;

static std::string manifest_text(const Manifest &manifest)
{
  std::string text;
  for (const Item &item : manifest)
  {
    char mode[16];
    snprintf(mode, sizeof(mode), "%o", (unsigned) item.mode);
    text+= std::string(1, item.kind) + " " + mode + " " +
           (item.sha256.empty() ? "-" : item.sha256) + " " + item.path + "\n";
  }
  return text;
}

static bool read_manifest(const std::string &path, Manifest *manifest,
                          std::string *error)
{
  int fd= open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return fail(error, "Cannot open " + path + ": " + strerror(errno));
  std::string text;
  char buffer[8192];
  ssize_t n;
  while ((n= read(fd, buffer, sizeof(buffer))) > 0 &&
         text.size() < MAX_MANIFEST_BYTES)
    text.append(buffer, (size_t) n);
  close(fd);
  for (const std::string &line : marina_text_lines(text))
  {
    Item item;
    char *end;
    const size_t first= line.find(' '),
                 second= first == std::string::npos
                             ? first
                             : line.find(' ', first + 1),
                 third= second == std::string::npos
                            ? second
                            : line.find(' ', second + 1);
    if (third == std::string::npos || first != 1 ||
        std::string("fcd").find(line[0]) == std::string::npos)
      return fail(error, "Malformed manifest " + path);
    item.kind= line[0];
    item.mode= (mode_t) strtoul(line.c_str() + 2, &end, 8) & 07777;
    item.sha256= line.substr(second + 1, third - second - 1);
    if (item.sha256 == "-")
      item.sha256.clear();
    item.path= line.substr(third + 1);
    if (item.path.empty() || item.path[0] != '/')
      return fail(error, "Malformed manifest " + path);
    manifest->push_back(item);
  }
  return true;
}

/* The files of one install, in the plugin directory. */
struct Install
{
  std::string library, meta, files, backup_suffix;

  Install(const std::string &soname, bool agent)
  {
    const std::string base= agent ? ".marina-agent" : ".marina";
    library= plugin_dir + "/" + soname;
    meta= library + base + ".meta";
    files= library + base + ".files";
    backup_suffix= base + ".backup";
  }

  /*
    The manifest of the install: an install by an earlier marina_tool, with
    no manifest, has only its library.
  */
  bool manifest(bool backup, Manifest *out, std::string *error) const
  {
    const std::string path= files + (backup ? ".backup" : "");
    if (file_type(path) == 0)
    {
      out->push_back(Item{'f', 0755, "", library});
      return true;
    }
    return read_manifest(path, out, error);
  }
};

static void sync_plugin_dir()
{
  int fd= open(plugin_dir.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
  if (fd >= 0)
  {
    fsync(fd);
    close(fd);
  }
}

/* Undoes what an install or update wrote, newest first. */
static void undo(const std::vector<std::string> &written,
                 const std::vector<std::string> &created)
{
  for (auto file= written.rbegin(); file != written.rend(); ++file)
    remove_file(*file);
  for (auto dir= created.rbegin(); dir != created.rend(); ++dir)
    remove_directory(*dir);
}

/* Puts back what "update" moved aside, from the previous manifest. */
static void put_back(const Install &install, const Manifest &previous)
{
  for (const Item &item : previous)
    if (item.kind == 'f' && file_type(item.path + install.backup_suffix) > 0)
      rename_file(item.path, install.backup_suffix, true);
  rename_file(install.meta, ".backup", true);
  if (file_type(install.files + ".backup") > 0)
    rename_file(install.files, ".backup", true);
  else
    remove_file(install.files);
}

/* "install" and "update". */
static bool write_build(const std::string &action, const std::string &file,
                        const std::string &key, const std::string &signature,
                        const std::string &catalog,
                        const std::vector<std::string> &via, bool agent,
                        std::string *message, std::string *error)
{
  std::string public_key, bundle, payload;
  int local_rank;
  bool federated;
  if (!repo_catalog_valid(catalog))
    return fail(error, "Invalid catalog name " + catalog);
  if (!load_key(key, &public_key, &local_rank, &federated, error))
    return false;
  if (!via.empty())
  {
    /* A federated build through its parents: community at most. */
    if (!federated)
      return fail(error, "The key " + key +
                             " does not let the catalogs its catalog "
                             "federates install builds without their own "
                             "key: install the key of '" +
                             catalog + "', or add \"federated community\" "
                             "to its .trust file");
    if (!follow_federation(catalog, via, &public_key, error))
      return false;
    local_rank= 0;
  }
  if (!read_as_caller(signature, MAX_SIGNATURE_BYTES, &bundle, error))
    return false;
  Statement statement;
  if (!verify_statement(bundle, public_key, &statement, error) ||
      !read_as_caller(file, MAX_PLUGIN_BYTES, &payload, error))
    return false;
  const std::string &expected= statement.plain_sha256.empty()
                                   ? statement.sha256
                                   : statement.plain_sha256;
  if (marina_sha256_hex(payload) != expected)
    return fail(error, file + " is not the build of " + statement.name + " " +
                           statement.version + " its signature describes");
  if (marina_module(statement.soname))
    return fail(error, "Marina cannot manage itself or the other Marina "
                       "modules");
  /* The trust it suggests, as far as the local trust of the key goes. */
  const std::string trust= repo_effective_trust(statement.trust, local_rank);
  const int rank= trust == "commercial" ? local_rank : repo_trust_rank(trust);

  const Install install(statement.soname, agent);
  const bool update= action == "update";
  Manifest previous;
  if (update)
  {
    if (file_type(install.meta) != S_IFREG)
      return fail(error, statement.soname + " was not installed by Marina (no " +
                             install.meta + ")");
    if (file_type(install.meta + ".backup") ||
        file_type(install.files + ".backup"))
      return fail(error, "A previous update backup of " + statement.soname +
                             " exists; manual recovery is required");
    if (!install.manifest(false, &previous, error))
      return false;
  }
  else if (file_type(install.meta))
    return fail(error, statement.name + " is installed already (" +
                           install.meta + ")");

  std::vector<Planned> plan;
  std::vector<std::string> skipped, warnings;
  if (!plan_build(statement, payload, &plan, &skipped, error))
    return false;
  payload.clear();
  std::map<std::string, const Item *> owned;
  for (const Item &item : previous)
    owned[item.path]= &item;

  /* Everything is checked before anything is written. */
  std::vector<std::string> refused, conflicts;
  for (Planned &planned : plan)
  {
    std::string why;
    if (!target_allowed(planned.target, statement, rank, &why))
      refused.push_back(planned.target + " (" + why + ")");
    else if ((planned.mode & (S_ISUID | S_ISGID)) && rank < 2)
      refused.push_back(planned.target +
                        " (set-user-ID or set-group-ID needs a verified "
                        "build, not " +
                        trust + ")");
  }
  if (!refused.empty())
  {
    std::string list;
    for (const std::string &item : refused)
      list+= "\n  " + item;
    return fail(error, statement.name + " " + statement.version + " is " +
                           trust + " here, and cannot install:" + list);
  }
  Manifest manifest;
  std::vector<Planned *> to_write;
  for (Planned &planned : plan)
  {
    const int type= file_type(planned.target, error);
    auto mine= owned.find(planned.target);
    const std::string sha256= marina_sha256_hex(planned.data);
    if (type < 0)
      return false;
    if (planned.config && type)
    {
      /* A configuration file is never replaced. */
      if (mine != owned.end())
        manifest.push_back(*mine->second);
      if (type == S_IFREG && file_sha256(planned.target) == sha256)
        continue;
      const std::string other= planned.target + ".marinanew";
      if (file_type(other) && !owned.count(other))
      {
        conflicts.push_back(other);
        continue;
      }
      warnings.push_back("Kept " + planned.target + "; the new one is " +
                         other);
      planned.target= other;
      manifest.push_back(Item{'f', planned.mode, sha256, other});
      to_write.push_back(&planned);
      continue;
    }
    if (type && (mine == owned.end() || mine->second->kind != 'f'))
    {
      conflicts.push_back(planned.target);
      continue;
    }
    manifest.push_back(Item{planned.config ? 'c' : 'f', planned.mode, sha256,
                            planned.target});
    to_write.push_back(&planned);
  }
  if (!conflicts.empty())
  {
    std::string list;
    for (const std::string &item : conflicts)
      list+= "\n  " + item;
    return fail(error, "Marina did not install these files, and will not "
                       "replace them:" +
                           list);
  }
  /*
    The previous version's configuration files stay the install's, and so do
    its directories that still hold files; "commit" removes the others.
  */
  std::set<std::string> listed;
  for (const Item &item : manifest)
    listed.insert(item.path);
  for (const Item &item : previous)
    if (item.kind == 'c' && !listed.count(item.path))
      manifest.push_back(item);
  for (const Item &item : previous)
    if (item.kind == 'd' &&
        std::any_of(manifest.begin(), manifest.end(), [&item](const Item &f) {
          return starts_with(f.path, item.path + "/");
        }))
      manifest.push_back(item);
  if (update)
    for (const Item &item : previous)
      if (item.kind == 'f' && file_type(item.path) &&
          file_type(item.path + install.backup_suffix))
        return fail(error, item.path + install.backup_suffix +
                               " exists; manual recovery is required");

  /* update: the previous files and metadata become the backup. */
  if (update)
  {
    bool ok= true;
    if (file_type(install.files) == 0)
      ok= write_file(install.files + ".backup", manifest_text(previous), 0644,
                     false, NULL, error);
    else if (!rename_file(install.files, ".backup"))
      ok= fail(error, "Cannot back up " + install.files + ": " +
                          strerror(errno));
    if (ok && !rename_file(install.meta, ".backup"))
      ok= fail(error, "Cannot back up " + install.meta + ": " +
                          strerror(errno));
    for (const Item &item : previous)
      if (ok && item.kind == 'f' && file_type(item.path) > 0 &&
          !rename_file(item.path, install.backup_suffix))
        ok= fail(error, "Cannot back up " + item.path + ": " +
                            strerror(errno));
    if (!ok)
    {
      put_back(install, previous);
      return false;
    }
  }
  std::vector<std::string> written, created;
  bool ok= true;
  for (const Planned *planned : to_write)
  {
    if (!write_file(planned->target, planned->data, planned->mode, false,
                    &created, error))
    {
      ok= false;
      break;
    }
    written.push_back(planned->target);
  }
  for (const std::string &dir : created)
    manifest.push_back(Item{'d', 0755, "", dir});
  const std::string meta=
      statement.version + "\n" + statement.sha256 + "\n" + catalog + "\n";
  ok= ok &&
      write_file(install.files, manifest_text(manifest), 0644, true, NULL,
                 error) &&
      write_file(install.meta, meta, 0644, true, NULL, error);
  if (!ok)
  {
    undo(written, created);
    if (update)
      put_back(install, previous);
    else
    {
      remove_file(install.files);
      remove_file(install.meta);
    }
    return false;
  }
  sync_plugin_dir();
  if (!skipped.empty())
  {
    std::string list;
    for (const std::string &item : skipped)
      list+= (list.empty() ? "" : ", ") + item;
    warnings.push_back("Not installed, outside Marina's layout: " + list);
  }
  *message= std::string(update ? "Updated " : "Installed ") + statement.name +
            " " + statement.version + " (" + trust + "): " +
            std::to_string(written.size()) +
            (written.size() == 1 ? " file" : " files");
  for (const std::string &warning : warnings)
    *message+= "\n" + warning;
  return true;
}

/* "restore", "commit", and "uninstall". */
static bool file_action(const std::string &action, const std::string &soname,
                        bool agent, std::string *message, std::string *error)
{
  if (!safe_soname(soname))
    return fail(error, "Unsafe soname");
  if (marina_module(soname))
    return fail(error, "Marina cannot manage itself or the other Marina "
                       "modules");
  const Install install(soname, agent);
  if (action == "restore")
  {
    if (file_type(install.meta + ".backup") != S_IFREG)
      return fail(error, "No update backup of " + soname + " to restore");
    Manifest current, previous;
    if (!install.manifest(false, &current, error) ||
        !install.manifest(true, &previous, error))
      return false;
    std::set<std::string> before;
    for (const Item &item : previous)
      before.insert(item.path);
    for (const Item &item : current)
      if (item.kind == 'f' ||
          (item.kind == 'c' && !before.count(item.path) &&
           file_sha256(item.path) == item.sha256))
        remove_file(item.path);
    for (auto item= current.rbegin(); item != current.rend(); ++item)
      if (item->kind == 'd' && !before.count(item->path))
        remove_directory(item->path);
    put_back(install, previous);
    if (file_type(install.meta) != S_IFREG)
      return fail(error, "Restored the files of " + soname +
                             " but not its metadata: " + strerror(errno));
    sync_plugin_dir();
    *message= "Restored " + soname;
    return true;
  }
  if (action == "commit")
  {
    Manifest previous;
    if (file_type(install.meta + ".backup") == S_IFREG &&
        !install.manifest(true, &previous, error))
      return false;
    for (const Item &item : previous)
      if (item.kind == 'f' && !remove_file(item.path + install.backup_suffix))
        return fail(error, "Cannot remove " + item.path +
                               install.backup_suffix + ": " + strerror(errno));
    /* Directories only the previous version needed. */
    Manifest current;
    std::set<std::string> now;
    if (install.manifest(false, &current, error))
      for (const Item &item : current)
        now.insert(item.path);
    for (auto item= previous.rbegin(); item != previous.rend(); ++item)
      if (item->kind == 'd' && !now.count(item->path))
        remove_directory(item->path);
    if (!remove_file(install.files + ".backup") ||
        !remove_file(install.meta + ".backup"))
      return fail(error, "Cannot remove the update backup of " + soname +
                             ": " + strerror(errno));
    sync_plugin_dir();
    *message= "Removed the update backup of " + soname;
    return true;
  }
  if (action == "uninstall")
  {
    Manifest manifest;
    if (file_type(install.meta) != S_IFREG)
      return fail(error, soname + " was not installed by Marina (no " +
                             install.meta + "): remove it manually");
    if (file_type(install.meta + ".backup"))
      return fail(error, "An update backup of " + soname +
                             " exists; manual recovery is required");
    if (!install.manifest(false, &manifest, error))
      return false;
    std::vector<std::string> kept;
    for (const Item &item : manifest)
    {
      if (item.kind == 'd')
        continue;
      if (item.kind == 'c' && file_type(item.path) == S_IFREG &&
          file_sha256(item.path) != item.sha256)
      {
        if (!rename_file(item.path, ".marinasave"))
          return fail(error, "Cannot keep the changed " + item.path +
                                 " as " + item.path + ".marinasave: " +
                                 strerror(errno));
        kept.push_back("Kept the changed " + item.path + " as " + item.path +
                       ".marinasave");
        continue;
      }
      if (!remove_file(item.path))
        return fail(error, "Cannot remove " + item.path + ": " +
                               strerror(errno));
    }
    for (auto item= manifest.rbegin(); item != manifest.rend(); ++item)
      if (item->kind == 'd')
        remove_directory(item->path);
    if (!remove_file(install.files) || !remove_file(install.meta))
      return fail(error, "Removed the files of " + soname +
                             " but not its metadata: " + strerror(errno));
    sync_plugin_dir();
    size_t count= 0;
    for (const Item &item : manifest)
      count+= item.kind != 'd';
    *message= "Removed " + soname + ": " + std::to_string(count) +
              (count == 1 ? " file" : " files");
    for (const std::string &line : kept)
      *message+= "\n" + line;
    return true;
  }
  return fail(error, "Unknown action " + action);
}

static const char usage[]=
    "marina_tool is run by the Marina plugins and components:\n"
    "  marina_tool install|update FILE KEY SIGNATURE [--catalog=NAME] "
    "[--via=CATALOG:SIGNATURE]... [--agent]\n"
    "  marina_tool restore|commit|uninstall SONAME [--agent]";

static bool run(int argc, char **argv, std::string *message,
                std::string *error)
{
  std::vector<std::string> args, via;
  std::string catalog;
  bool agent= false;
  for (int i= 1; i < argc; ++i)
  {
    const std::string arg= argv[i];
    if (arg == "--agent")
      agent= true;
    else if (starts_with(arg, "--catalog="))
      catalog= arg.substr(10);
    else if (starts_with(arg, "--via=") &&
             via.size() <= REPO_FEDERATION_MAX_DEPTH)
      via.push_back(arg.substr(6));
    else if (starts_with(arg, "--"))
      return fail(error, std::string(usage));
    else
      args.push_back(arg);
  }
  if (args.empty())
    return fail(error, usage);
  if (!find_plugin_dir(error))
    return false;
  const std::string &action= args[0];
  if ((action == "install" || action == "update") && args.size() == 4)
    return write_build(action, args[1], args[2], args[3], catalog, via, agent,
                       message, error);
  if ((action == "restore" || action == "commit" || action == "uninstall") &&
      args.size() == 2)
    return file_action(action, args[1], agent, message, error);
  return fail(error, usage);
}

int main(int argc, char **argv)
{
  close_other_descriptors();
  signal(SIGPIPE, SIG_IGN);
  umask(022);
  clearenv();
  if (chdir("/"))
    return 2;
  std::string message, error;
  const bool ok= run(argc, argv, &message, &error);
  const std::string output= (ok ? message : error) + "\n";
  write_all(ok ? 1 : 2, output);
  return ok ? 0 : 1;
}

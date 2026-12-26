/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

#define MYSQL_SERVER 1
#include <my_global.h>
#include <my_sys.h>
#include <my_default.h>
#include <mysql/plugin.h>
#include <mysql/service_json.h>
#include <mysql/service_my_crypt.h>
#include <mysql/service_sql.h>
#include <sql_acl.h>
#include <sql_class.h>
#include <sql_i_s.h>
#include <sql_plugin.h>
#include <mysql/plugin_function.h>
#include "marina_crypto.h"
#include "marina_tool.h"

#include <curl/curl.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define MAX_CATALOG_BYTES (32U * 1024U * 1024U)
#define MAX_PLUGIN_BYTES (256U * 1024U * 1024U)
#define MAX_SIGNATURE_BYTES (16U * 1024U)
#define MAX_PUBLIC_KEY_BYTES (4U * 1024U)

extern char server_version[];
extern "C" my_bool my_no_defaults;
#include "marina_repositories.h"

struct Repo_entry
{
  std::string catalog;
  std::string name, repository, version, mariadb_version, architecture;
  std::string soname, download_url, sha256, archive_type, archive_member;
  std::string plugin_types, license, maturity, description, dependencies,
      message;
  std::string source_revision;
  /*
    trust is the catalog's own label: verified, screened, community, or
    commercial.
  */
  std::string trust, foundry_build;
  /*
    The TLS library of the server the build calls into: openssl or wolfssl;
    empty when the build doesn't depend on it.
  */
  std::string tls_library;
  /*
    The Marina catalog that first published the build, when this catalog got
    it from another one through a Proxy or Cherry pick source.
  */
  std::string origin, origin_url;
  /*
    An encrypted build: encryption names the cipher ("aes-256-gcm"), key_id
    the license key it needs, and plain_sha256 the checksum of the decrypted
    download; sha256 is the checksum of the encrypted file.
  */
  std::string encryption, key_id, plain_sha256;
  /*
    The Minisign key line of the federated catalog that signed this entry;
    empty for a configured catalog.
  */
  std::string signer_key;
  /*
    The build's statement and its Minisign signature, made with the catalog's
    key, which marina_tool verifies (see marina_tool.h).
  */
  std::string build_signature;
};

static std::mutex repo_lock;
static std::mutex operation_lock;
static std::vector<Repo_entry> entries;
/*
  The verified body and Minisign signature of every loaded catalog, by
  catalog name: marina_tool follows them to a federated catalog whose key is
  not installed (see tool_write()).
*/
typedef std::map<std::string, std::pair<std::string, std::string>>
    Catalog_proofs;
static Catalog_proofs catalog_proofs;
static my_bool refresh_command;
static my_bool auto_refresh= 1;
/*
  Background refresh: every refresh_interval seconds (0 turns it off, values
  below REFRESH_INTERVAL_MIN count as that), measured from the last automatic
  refresh. A failed refresh keeps the previous catalog, as SET GLOBAL
  marina_refresh does.
*/
static const unsigned long REFRESH_INTERVAL_MIN= 60;
static ulong refresh_interval= 0;
static std::mutex refresher_lock;
static std::condition_variable refresher_wake;
static bool refresher_stop= false;
static std::thread refresher;
static char status_message[2048]= "Catalog has not been refreshed";
static ulong repo_connect_timeout= 10;
static ulong repo_transfer_timeout= 120;
static ulong catalog_conflict= REPO_CONFLICT_NEWEST;
/*
  How federated catalogs' trust labels are read: LOCAL_KEYS keeps them as far
  as the local trust of the catalog's key in trusted_keys_dir goes, NONE
  never. The key lines found in the directory at the last refresh, with their
  key file and local trust (see repo_effective_trust()), are in trusted_keys;
  the key file of each configured catalog (MARINA_TOOL_BUILTIN_KEY for the
  built-in key) is in catalog_keys, and its local trust in catalog_trust.
*/
enum Trust_policy { TRUST_LOCAL_KEYS, TRUST_NONE };
static ulong federated_trust= TRUST_LOCAL_KEYS;
static char *trusted_keys_dir;
typedef std::map<std::string, std::pair<std::string, int>> Trusted_keys;
static Trusted_keys trusted_keys;
static std::map<std::string, std::string> catalog_keys;
static std::map<std::string, int> catalog_trust;
/* License keys of encrypted builds: one "<key_id>.key" file each. */
static char *license_dir;
/*
  Download tracking (the catalog protocol's "Download tracking"): a catalog
  whose last verified copy announces a download_tracker gets this server's
  identity in Marina-* headers when it is fetched, and a report of each
  install and update. catalog_trackers holds each such catalog's tracker,
  and catalog_urls each loaded catalog's URL, by catalog name.
*/
static my_bool download_tracking= 1;
static std::map<std::string, std::string> catalog_trackers;
static std::map<std::string, std::string> catalog_urls;
#define MAX_TRACKER_URL 2048

static std::string join(const std::vector<std::string> &items)
{
  std::string result;
  for (const std::string &item : items)
  {
    if (!result.empty())
      result+= ", ";
    result+= item;
  }
  return result;
}

static void set_message(const std::string &s)
{
  std::lock_guard<std::mutex> guard(repo_lock);
  strmake(status_message, s.c_str(), sizeof(status_message) - 1);
}

struct Download
{
  std::string data;
  size_t limit;
  bool too_large;
  Download(size_t n) : limit(n), too_large(false) {}
};

static size_t curl_write(char *ptr, size_t size, size_t nmemb, void *opaque)
{
  Download *d= static_cast<Download *>(opaque);
  size_t n= size * nmemb;
  if (n > d->limit - std::min(d->limit, d->data.size()))
  {
    d->too_large= true;
    return 0;
  }
  d->data.append(ptr, n);
  return n;
}

static bool fetch(const std::string &url, size_t limit, std::string *out,
                  std::string *error,
                  const std::vector<std::string> *headers= NULL)
{
  if (!repo_url_valid(url))
  {
    *error= "Only http:// and https:// URLs are allowed";
    return false;
  }
  CURL *curl= curl_easy_init();
  if (!curl)
  {
    *error= "Cannot initialize libcurl";
    return false;
  }
  Download d(limit);
  char curl_error[CURL_ERROR_SIZE]= {0};
  curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
#if LIBCURL_VERSION_NUM >= 0x075500 /* 7.85.0: CURLOPT_PROTOCOLS_STR */
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
  curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
  curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS,
                   CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long) repo_connect_timeout);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long) repo_transfer_timeout);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  // HTTP/1.1 and bounded retries tolerate incomplete HTTP/2 TLS shutdowns.
  curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "mariadb-marina/0.1");
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, curl_error);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &d);
  struct curl_slist *header_list= NULL;
  if (headers)
  {
    for (const std::string &header : *headers)
      header_list= curl_slist_append(header_list, header.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_list);
  }
  CURLcode rc= CURLE_OK;
  long response= 0;
  for (int attempt= 0; attempt < 3; ++attempt)
  {
    d.data.clear();
    d.too_large= false;
    curl_error[0]= 0;
    response= 0;
    rc= curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response);
    bool transient= rc == CURLE_RECV_ERROR || rc == CURLE_PARTIAL_FILE ||
                    rc == CURLE_SSL_CONNECT_ERROR || rc == CURLE_GOT_NOTHING ||
                    rc == CURLE_HTTP2 || response == 429 || response >= 500;
    if (!transient || d.too_large || attempt == 2)
      break;
  }
  curl_easy_cleanup(curl);
  curl_slist_free_all(header_list);
  if (rc != CURLE_OK || response < 200 || response >= 300)
  {
    if (d.too_large)
      *error= "Download exceeds configured safety limit";
    else if (rc != CURLE_OK)
      *error= curl_error[0] ? curl_error : curl_easy_strerror(rc);
    else
      *error= "HTTP " + std::to_string(response) + " returned for " + url;
    return false;
  }
  out->swap(d.data);
  return true;
}

static bool read_trusted_key(std::string *contents, std::string *error,
                             const char *key_file)
{
  if (!key_file || !key_file[0])
  {
    *error=
        "Repository trusted_key_file must name a local Minisign public key";
    return false;
  }
  int fd= open(key_file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
  {
    *error=
        std::string("Cannot open trusted Minisign key: ") + strerror(errno);
    return false;
  }
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      st.st_size > MAX_PUBLIC_KEY_BYTES)
  {
    close(fd);
    *error=
        "Trusted Minisign key must be a non-empty regular file under 4 KiB";
    return false;
  }
  if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
  {
    close(fd);
    *error= "Trusted Minisign key must be root-owned and not group- or "
            "world-writable";
    return false;
  }
  contents->clear();
  contents->resize((size_t) st.st_size);
  size_t done= 0;
  while (done < contents->size())
  {
    ssize_t n= read(fd, &(*contents)[done], contents->size() - done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
    {
      close(fd);
      *error= "Cannot read the complete trusted Minisign key";
      return false;
    }
    done+= (size_t) n;
  }
  close(fd);
  return true;
}

static bool json_string_field(const char *object, int object_len,
                              const char *key, std::string *out, bool required,
                              std::string *error)
{
  const char *value= NULL;
  int len= 0;
  enum json_types type=
      json_get_object_key(object, object + object_len, key, &value, &len);
  if (type == JSV_NOTHING && !required)
  {
    out->clear();
    return true;
  }
  if (type != JSV_STRING)
  {
    *error= std::string("Catalog field '") + key + "' must be a string";
    return false;
  }
  std::vector<char> decoded((size_t) len + 1);
  int n= json_unescape_json(value, value + len, decoded.data(),
                            decoded.data() + decoded.size() - 1);
  if (n < 0)
  {
    *error= std::string("Invalid JSON escape in '") + key + "'";
    return false;
  }
  out->assign(decoded.data(), (size_t) n);
  return true;
}

static bool safe_name(const std::string &s)
{
  if (s.empty() || s.size() > 128)
    return false;
  for (unsigned char c : s)
    if (!(std::isalnum(c) || c == '_' || c == '-'))
      return false;
  return true;
}

static bool safe_soname(const std::string &s)
{
  if (s.size() < 4 || s.size() > 128 || s.substr(s.size() - 3) != ".so")
    return false;
  for (unsigned char c : s)
    if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.'))
      return false;
  return s.find("..") == std::string::npos;
}

static bool valid_sha256(const std::string &s)
{
  if (s.size() != 64)
    return false;
  return std::all_of(s.begin(), s.end(),
                     [](unsigned char c) { return std::isxdigit(c) != 0; });
}

/* A Git commit hash, abbreviated or full (SHA-1 or SHA-256). */
static bool valid_revision(const std::string &s)
{
  if (s.size() < 7 || s.size() > 64)
    return false;
  return std::all_of(s.begin(), s.end(),
                     [](unsigned char c) { return std::isxdigit(c) != 0; });
}

/*
  The optional "federation" list names other catalogs, read live, and the
  Minisign key each one is verified with.
*/
static bool parse_federation(const std::string &json,
                             std::vector<Repo_federation_member> *members,
                             std::string *error)
{
  const char *list= NULL;
  int list_len= 0;
  enum json_types type=
      json_get_object_key(json.data(), json.data() + json.size(),
                          "federation", &list, &list_len);
  if (type == JSV_NOTHING)
    return true;
  if (type != JSV_ARRAY)
  {
    *error= "Catalog federation must be a list";
    return false;
  }
  for (int i= 0;; ++i)
  {
    const char *obj= NULL;
    int len= 0;
    type= json_get_array_item(list, list + list_len, i, &obj, &len);
    if (type == JSV_NOTHING)
      break;
    Repo_federation_member member;
    if (type != JSV_OBJECT || i >= 64)
    {
      *error= "Catalog federation must be a list of at most 64 catalogs";
      return false;
    }
    if (!json_string_field(obj, len, "name", &member.name, true, error) ||
        !json_string_field(obj, len, "catalog_url", &member.url, true,
                           error) ||
        !json_string_field(obj, len, "public_key", &member.key, true, error))
      return false;
    for (const Repo_federation_member &other : *members)
      if (other.name == member.name)
      {
        *error= "Duplicate federated catalog: " + member.name;
        return false;
      }
    if (!repo_name_valid(member.name) || !repo_url_valid(member.url) ||
        !repo_federation_key_valid(member.key))
    {
      *error= "Invalid federated catalog in the federation list";
      return false;
    }
    members->push_back(member);
  }
  return true;
}

static bool parse_catalog(const std::string &json,
                          std::vector<Repo_entry> *parsed, std::string *error,
                          std::vector<Repo_federation_member> *members= NULL)
{
  const char *plugins= NULL;
  int plugins_len= 0;
  const char *root_value= NULL;
  int root_len= 0;
  if (json_type(json.data(), json.data() + json.size(), &root_value,
                &root_len) != JSV_OBJECT ||
      json_get_object_key(json.data(), json.data() + json.size(), "plugins",
                          &plugins, &plugins_len) != JSV_ARRAY)
  {
    *error= "Catalog root must be an object containing a plugins array";
    return false;
  }
  if (members && !parse_federation(json, members, error))
    return false;
  for (int i= 0;; ++i)
  {
    const char *obj= NULL;
    int len= 0;
    enum json_types type=
        json_get_array_item(plugins, plugins + plugins_len, i, &obj, &len);
    if (type == JSV_NOTHING)
      break;
    if (type != JSV_OBJECT)
    {
      *error= "Every plugins item must be an object";
      return false;
    }
    Repo_entry e;
    std::string certification;
    std::string mysql_version;
    if (!json_string_field(obj, len, "mariadb_version", &e.mariadb_version,
                           false, error) ||
        !json_string_field(obj, len, "mysql_version", &mysql_version, false,
                           error))
      return false;
    if (e.mariadb_version.empty() == mysql_version.empty())
    {
      *error= "Catalog entry must specify exactly one non-empty "
              "mariadb_version or mysql_version";
      return false;
    }
    // A signed repository may contain both MariaDB plugins and MySQL builds.
    // MySQL builds (including components) must never reach the install path.
    if (!mysql_version.empty())
      continue;
    if (!json_string_field(obj, len, "name", &e.name, true, error) ||
        !json_string_field(obj, len, "repository", &e.repository, true,
                           error) ||
        !json_string_field(obj, len, "version", &e.version, true, error) ||
        !json_string_field(obj, len, "architecture", &e.architecture, true,
                           error) ||
        !json_string_field(obj, len, "soname", &e.soname, true, error) ||
        !json_string_field(obj, len, "download_url", &e.download_url, true,
                           error) ||
        !json_string_field(obj, len, "sha256", &e.sha256, true, error) ||
        !json_string_field(obj, len, "archive_type", &e.archive_type, false,
                           error) ||
        !json_string_field(obj, len, "archive_member", &e.archive_member,
                           false, error) ||
        !json_string_field(obj, len, "plugin_types", &e.plugin_types, false,
                           error) ||
        !json_string_field(obj, len, "license", &e.license, false, error) ||
        !json_string_field(obj, len, "maturity", &e.maturity, false, error) ||
        !json_string_field(obj, len, "description", &e.description, false,
                           error) ||
        !json_string_field(obj, len, "dependencies", &e.dependencies, false,
                           error) ||
        !json_string_field(obj, len, "message", &e.message, false, error) ||
        !json_string_field(obj, len, "trust", &e.trust, false, error) ||
        !json_string_field(obj, len, "certification", &certification, false,
                           error) ||
        !json_string_field(obj, len, "foundry_build", &e.foundry_build, false,
                           error) ||
        !json_string_field(obj, len, "version_source_revision",
                           &e.source_revision, false, error) ||
        !json_string_field(obj, len, "origin", &e.origin, false, error) ||
        !json_string_field(obj, len, "origin_url", &e.origin_url, false,
                           error) ||
        !json_string_field(obj, len, "encryption", &e.encryption, false,
                           error) ||
        !json_string_field(obj, len, "key_id", &e.key_id, false, error) ||
        !json_string_field(obj, len, "plain_sha256", &e.plain_sha256, false,
                           error) ||
        !json_string_field(obj, len, "build_signature", &e.build_signature,
                           false, error) ||
        !json_string_field(obj, len, "tls_library", &e.tls_library, false,
                           error))
      return false;
    /* An unknown cipher is reported when the build is installed. */
    if (!e.encryption.empty() &&
        (e.key_id.size() != 16 ||
         e.key_id.find_first_not_of("0123456789abcdef") != std::string::npos ||
         !valid_sha256(e.plain_sha256)))
    {
      *error= "Invalid key_id or plain_sha256 in encrypted catalog entry " +
              e.name;
      return false;
    }
    std::transform(e.plain_sha256.begin(), e.plain_sha256.end(),
                   e.plain_sha256.begin(), ::tolower);
    /*
      Catalogs that predate "trust" say "certification": certified reads as
      verified. Anything else, or nothing, is community.
    */
    if (e.trust.empty() && certification == "certified")
      e.trust= "verified";
    if (e.trust != "verified" && e.trust != "screened" &&
        e.trust != "commercial")
      e.trust= "community";
    /* Informational only: a malformed revision is dropped, not fatal. */
    if (!e.source_revision.empty() && !valid_revision(e.source_revision))
      e.source_revision.clear();
    if (!safe_name(e.name) || !safe_soname(e.soname) ||
        !repo_url_valid(e.repository) || !repo_url_valid(e.download_url) ||
        !valid_sha256(e.sha256) ||
        (!e.archive_type.empty() && e.archive_type != "tar.gz") ||
        ((e.archive_type == "tar.gz") != !e.archive_member.empty()))
    {
      *error=
          "Unsafe name, soname, URL, or SHA-256 in catalog entry " + e.name;
      return false;
    }
    std::transform(e.sha256.begin(), e.sha256.end(), e.sha256.begin(),
                   ::tolower);
    parsed->push_back(e);
  }
  return true;
}

static bool configured_repositories(std::vector<Marina_repository> *out,
                                    std::string *error)
{
  std::map<std::string, Marina_repository> repos;
  std::vector<std::string> paths;
  if (!my_no_defaults)
  {
    if (my_defaults_file)
      paths.push_back(my_defaults_file);
    else
    {
#ifdef DEFAULT_SYSCONFDIR
      paths.push_back(std::string(DEFAULT_SYSCONFDIR) + "/my.cnf");
#else
      paths.push_back("/etc/my.cnf");
      paths.push_back("/etc/mysql/my.cnf");
#endif
      const char *home= getenv("MARIADB_HOME");
      if (!home)
        home= getenv("MYSQL_HOME");
      if (home)
        paths.push_back(std::string(home) + "/my.cnf");
      if (my_defaults_extra_file)
        paths.push_back(my_defaults_extra_file);
      home= getenv("HOME");
      if (home)
        paths.push_back(std::string(home) + "/.my.cnf");
    }
  }
  for (const std::string &path : paths)
    if (!repo_read_cnf(
            path, &repos, error, 0,
            path != (my_defaults_file ? my_defaults_file : "") &&
                path !=
                    (my_defaults_extra_file ? my_defaults_extra_file : "")))
      return false;
  if (repos.empty())
  {
    *error= "No named repositories configured; add a [marina:name] section";
    return false;
  }
  for (const auto &pair : repos)
  {
    const Marina_repository &repo= pair.second;
    if (!repo.enabled)
      continue;
    if (!repo_url_valid(repo.url) ||
        (repo.key.empty() ? repo_builtin_key().empty() : repo.key[0] != '/'))
    {
      *error= "Repository '" + repo.name +
              "' requires an http:// or https:// catalog_url and an absolute "
              "trusted_key_file";
      return false;
    }
    out->push_back(repo);
  }
  // Keep configuration order so marina_catalog_conflict=FIRST is meaningful.
  std::stable_sort(out->begin(), out->end(),
                   [](const Marina_repository &a, const Marina_repository &b) {
                     return a.order < b.order;
                   });
  return true;
}

/*
  The local trust of the key file `path`: from its .trust file (see
  repo_trust_file()), root-owned like the key, or verified without one.
*/
static bool key_file_trust(const std::string &path, int *rank,
                           std::string *error)
{
  const std::string trust_path= repo_trust_file(path);
  struct stat st;
  if (lstat(trust_path.c_str(), &st) && errno == ENOENT)
  {
    *rank= 2;
    return true;
  }
  std::string text;
  if (!read_trusted_key(&text, error, trust_path.c_str()))
    return false;
  if (!repo_parse_trust(text, rank))
  {
    *error= trust_path + " must contain verified, screened, or community";
    return false;
  }
  return true;
}

/*
  The key lines of the Minisign public keys (*.pub) in trusted_keys_dir, with
  their key file and local trust, and the built-in key at verified. A missing
  directory means none; a key file that is unreadable, or not root-owned like
  trusted_key_file, is skipped with a warning, and so is a key whose .trust
  file is.
*/
static Trusted_keys read_trusted_keys(std::vector<std::string> *warnings)
{
  Trusted_keys keys;
  const std::string builtin= repo_builtin_key();
  if (!builtin.empty())
    keys[marina_text_lines(builtin).back()]=
        std::make_pair(std::string(MARINA_TOOL_BUILTIN_KEY), 2);
  const std::string dir= trusted_keys_dir ? trusted_keys_dir : "";
  if (dir.empty())
    return keys;
  DIR *handle= opendir(dir.c_str());
  if (!handle)
  {
    if (errno != ENOENT)
      warnings->push_back("Cannot read trusted_keys_dir " + dir + ": " +
                          strerror(errno));
    return keys;
  }
  std::vector<std::string> files;
  while (struct dirent *item= readdir(handle))
  {
    const std::string name= item->d_name;
    if (name.size() > 4 && name.compare(name.size() - 4, 4, ".pub") == 0)
      files.push_back(dir + "/" + name);
  }
  closedir(handle);
  std::sort(files.begin(), files.end());
  for (const std::string &file : files)
  {
    std::string contents, error;
    int rank;
    if (!read_trusted_key(&contents, &error, file.c_str()) ||
        !key_file_trust(file, &rank, &error))
    {
      warnings->push_back("Trusted key " + file + " skipped: " + error);
      continue;
    }
    for (const std::string &line : marina_text_lines(contents))
      if (repo_federation_key_valid(line))
        keys[line]= std::make_pair(file, rank);
  }
  return keys;
}

static std::string local_architecture();

static std::string local_os()
{
#if defined(__linux__)
  return "linux";
#elif defined(__APPLE__)
  return "darwin";
#elif defined(__FreeBSD__)
  return "freebsd";
#else
  return "unknown";
#endif
}

/* The server's id, "" when the server could not compute one. */
static std::string local_server_uid()
{
  std::string uid(server_uid);
  return uid == "unknown" ? std::string() : uid;
}

/* The server's version without its suffix: 11.8.3 for 11.8.3-MariaDB-log. */
static std::string short_server_version()
{
  std::string version(server_version);
  return version.substr(0, version.find('-'));
}

/* What a catalog that announces a tracker is told when it is fetched. */
static std::vector<std::string> identity_headers()
{
  std::vector<std::string> headers;
  const std::string uid= local_server_uid();
  if (!uid.empty())
    headers.push_back("Marina-Server-Uid: " + uid);
  headers.push_back("Marina-Flavor: mariadb");
  headers.push_back("Marina-Server-Version: " + short_server_version());
  headers.push_back("Marina-Os: " + local_os());
  headers.push_back("Marina-Arch: " + local_architecture());
  headers.push_back("Marina-Client-Version: " PLUGIN_VERSION);
  return headers;
}

/* A catalog's download_tracker; "" when it has none or a malformed one. */
static std::string catalog_tracker(const std::string &json)
{
  std::string tracker, ignored;
  if (!json_string_field(json.data(), (int) json.size(), "download_tracker",
                         &tracker, false, &ignored) ||
      tracker.size() > MAX_TRACKER_URL || !repo_url_valid(tracker))
    return std::string();
  return tracker;
}

static bool refresh_repositories(const std::vector<Marina_repository> &repos,
                                 std::string *error)
{
  std::vector<Repo_entry> combined;
  std::vector<std::string> failures;
  Catalog_proofs proofs;
  std::map<std::string, std::string> trackers, urls, previous_trackers;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    if (download_tracking)
      previous_trackers= catalog_trackers;
  }
  const std::vector<std::string> identity= identity_headers();
  /*
    A federated catalog is verified with the key its parent's signed catalog
    lists; a configured one with its local trusted_key_file, or the built-in
    key without one.
  */
  auto load= [&proofs, &trackers, &urls, &previous_trackers, &identity](
                  const Marina_repository &repo,
                  std::vector<Repo_entry> *parsed,
                  std::vector<Repo_federation_member> *members,
                  std::string *error) {
    std::string body, signature, public_key= repo.public_key;
    if (public_key.empty() && repo.key.empty())
      public_key= repo_builtin_key();
    /* Only a catalog that announced a tracker learns who fetches it. */
    const bool identify= previous_trackers.count(repo.name) > 0;
    if (!(!public_key.empty() ||
          read_trusted_key(&public_key, error, repo.key.c_str())) ||
        !fetch(repo.url, MAX_CATALOG_BYTES, &body, error,
               identify ? &identity : NULL) ||
        !fetch(repo.url + ".minisig", MAX_SIGNATURE_BYTES, &signature,
               error) ||
        !marina_verify_minisign(body, signature, public_key, error) ||
        !parse_catalog(body, parsed, error, members))
      return false;
    proofs[repo.name]= std::make_pair(body, signature);
    urls[repo.name]= repo.url;
    const std::string tracker= catalog_tracker(body);
    if (!tracker.empty())
      trackers[repo.name]= tracker;
    /* A federated catalog ("parent/name") has its key as "comment\nkey\n". */
    if (repo.name.find('/') != std::string::npos)
    {
      const std::string key= marina_text_lines(repo.public_key).back();
      for (Repo_entry &entry : *parsed)
        entry.signer_key= key;
    }
    return true;
  };
  std::vector<Repo_entry> previous;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    previous= entries;
  }
  if (!repo_load_entries(repos, &combined, load, error, &failures, &previous))
    return false;
  Trusted_keys keys= read_trusted_keys(&failures);
  /* A configured catalog's key is trusted as its .trust file says. */
  std::map<std::string, std::string> key_files;
  std::map<std::string, int> levels;
  for (const Marina_repository &repo : repos)
  {
    std::string trust_error;
    key_files[repo.name]= repo.key.empty() ? MARINA_TOOL_BUILTIN_KEY : repo.key;
    if (!repo.key.empty() &&
        !key_file_trust(repo.key, &levels[repo.name], &trust_error))
    {
      failures.push_back("Catalog '" + repo.name + "' counts as community: " +
                         trust_error);
      levels[repo.name]= 0;
    }
    else if (repo.key.empty())
      levels[repo.name]= 2;
  }
  // Readers see one snapshot; a failed refresh leaves the previous entries
  // intact.
  std::lock_guard<std::mutex> guard(repo_lock);
  // A catalog that kept its previous builds keeps their proof too.
  for (const Repo_entry &entry : combined)
    for (size_t slash= 0; slash != std::string::npos;)
    {
      slash= entry.catalog.find('/', slash + 1);
      const std::string name= entry.catalog.substr(0, slash);
      if (!proofs.count(name) && catalog_proofs.count(name))
      {
        proofs[name]= catalog_proofs[name];
        if (catalog_trackers.count(name))
          trackers[name]= catalog_trackers[name];
        if (catalog_urls.count(name))
          urls[name]= catalog_urls[name];
      }
    }
  entries.swap(combined);
  catalog_proofs.swap(proofs);
  catalog_trackers.swap(trackers);
  catalog_urls.swap(urls);
  trusted_keys.swap(keys);
  catalog_keys.swap(key_files);
  catalog_trust.swap(levels);
  error->clear();
  for (const std::string &failure : failures)
  {
    if (!error->empty())
      *error+= "; ";
    *error+= failure;
  }
  return true;
}

static bool refresh(std::string *error)
{
  std::vector<Marina_repository> repos;
  return configured_repositories(&repos, error) &&
         refresh_repositories(repos, error);
}

static std::string local_architecture()
{
#if defined(__x86_64__) || defined(_M_X64)
  return "x86_64";
#elif defined(__aarch64__)
  return "aarch64";
#elif defined(__i386__)
  return "x86";
#else
  return "unknown";
#endif
}

/*
  The TLS library this server was built with, from the functions it
  provides to plugins: "wolfssl" (MariaDB's binary tarballs bundle it),
  "openssl", or "" when neither is found.
*/
static const std::string &server_tls_library()
{
  static const std::string library= [] {
    if (dlsym(RTLD_DEFAULT, "wolfSSL_CTX_new"))
      return std::string("wolfssl");
    if (dlsym(RTLD_DEFAULT, "SSL_CTX_new"))
      return std::string("openssl");
    return std::string();
  }();
  return library;
}

static bool compatible(const Repo_entry &e)
{
  std::string version(server_version);
  /*
    A build that calls TLS functions uses the server's: it loads only into
    a server built with the same library. When the server's can't be told,
    every build is offered.
  */
  const std::string &tls= server_tls_library();
  return (e.architecture == "any" || e.architecture == local_architecture()) &&
         (e.mariadb_version == "any" ||
          version.compare(0, e.mariadb_version.size(), e.mariadb_version) ==
              0) &&
         (e.tls_library.empty() || tls.empty() || e.tls_library == tls);
}

static std::string sha256_hex(const std::string &data)
{
  unsigned char digest[32];
  my_sha256(digest, data.data(), data.size());
  static const char hex[]= "0123456789abcdef";
  std::string result(64, '0');
  for (size_t i= 0; i < sizeof(digest); ++i)
  {
    result[i * 2]= hex[digest[i] >> 4];
    result[i * 2 + 1]= hex[digest[i] & 15];
  }
  return result;
}

/*
  An encrypted build (encryption "aes-256-gcm") downloads as
    "MARINAE1" | key_id (8) | plain_sha256 (32) | nonce (12) | ciphertext | tag
  with the first 60 bytes authenticated too. A license key is 32 bytes kept
  as 64 hex digits; its key_id is the first 8 bytes of its SHA-256, in hex.
*/
static const char encrypted_magic[]= "MARINAE1";
static const size_t encrypted_header= 60, encrypted_tag= 16;

static void wipe(std::string *secret)
{
  volatile char *p= secret->empty() ? NULL : &(*secret)[0];
  for (size_t i= 0; i < secret->size(); ++i)
    p[i]= 0;
}

static std::string hex_string(const std::string &bytes)
{
  static const char hex[]= "0123456789abcdef";
  std::string result;
  for (unsigned char c : bytes)
  {
    result+= hex[c >> 4];
    result+= hex[c & 15];
  }
  return result;
}

static std::string license_key_id(const std::string &key)
{
  return sha256_hex(key).substr(0, 16);
}

/*
  Reads a license key file: root-owned, like trusted_key_file, and closed to
  other users since it is a secret.
*/
static bool read_license_key(const std::string &path, std::string *key,
                             std::string *error)
{
  int fd= open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
  {
    *error= "Cannot open license key " + path + ": " + strerror(errno);
    return false;
  }
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      st.st_size > 4096)
  {
    close(fd);
    *error= "License key " + path + " must be a regular file under 4 KiB";
    return false;
  }
  if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IRWXO)))
  {
    close(fd);
    *error= "License key " + path +
            " must be root-owned and closed to other users (mode 0640 or "
            "stricter)";
    return false;
  }
  std::string text(4096, '\0');
  ssize_t n;
  do
    n= read(fd, &text[0], text.size());
  while (n < 0 && errno == EINTR);
  close(fd);
  std::string trimmed= repo_trim(text.substr(0, n > 0 ? (size_t) n : 0));
  wipe(&text);
  bool valid= trimmed.size() == 64 &&
              trimmed.find_first_not_of("0123456789abcdefABCDEF") ==
                  std::string::npos;
  key->assign(32, '\0');
  for (size_t i= 0; valid && i < 32; ++i)
    (*key)[i]= (char) std::stoi(trimmed.substr(i * 2, 2), NULL, 16);
  wipe(&trimmed);
  if (!valid)
  {
    *error= "License key " + path + " must hold 64 hexadecimal digits";
    return false;
  }
  return true;
}

/*
  The license key `e` needs: the catalog's license_key_file, or
  "<key_id>.key" in marina_license_dir.
*/
static bool license_key_for(const Repo_entry &e, std::string *key,
                            std::string *error)
{
  const std::string dir= license_dir ? license_dir : "";
  std::string other, ignored;
  std::vector<Marina_repository> repos;
  if (configured_repositories(&repos, &ignored))
    for (const Marina_repository &repo : repos)
      if (repo.name == e.catalog && !repo.license_key.empty())
      {
        if (!read_license_key(repo.license_key, key, error))
          return false;
        if (license_key_id(*key) == e.key_id)
          return true;
        other= "; license_key_file " + repo.license_key + " holds key " +
               license_key_id(*key);
      }
  if (!dir.empty())
  {
    const std::string path= dir + "/" + e.key_id + ".key";
    struct stat st;
    if (!lstat(path.c_str(), &st))
    {
      if (!read_license_key(path, key, error))
        return false;
      if (license_key_id(*key) == e.key_id)
        return true;
      other= "; " + path + " holds key " + license_key_id(*key);
    }
  }
  wipe(key);
  /* A federated catalog has no [marina:...] section: only the directory. */
  const std::string file= (dir.empty() ? "marina_license_dir" : dir) + "/" +
                          e.key_id + ".key";
  *error= "License key " + e.key_id + " of '" + e.name + "' is not present: " +
          (e.catalog.find('/') == std::string::npos
               ? "set license_key_file in [marina:" + e.catalog + "] or add " +
                     file
               : "add " + file) +
          other;
  return false;
}

/*
  Replaces an encrypted download with the plugin it holds, after checking
  the license key, the GCM tag, and plain_sha256.
*/
static bool decrypt_download(const Repo_entry &e, std::string *data,
                             std::string *error)
{
  if (e.encryption.empty())
    return true;
  if (e.encryption != "aes-256-gcm")
  {
    *error= "'" + e.name + "' is encrypted with " + e.encryption +
            ", which this Marina version does not support";
    return false;
  }
  if (data->size() < encrypted_header + encrypted_tag ||
      data->compare(0, 8, encrypted_magic) != 0 ||
      hex_string(data->substr(8, 8)) != e.key_id)
  {
    *error= "The download of '" + e.name +
            "' is not encrypted for license key " + e.key_id;
    return false;
  }
  std::string key;
  if (!license_key_for(e, &key, error))
    return false;
  /*
    my_aes_crypt() takes GCM's 12-byte nonce, then the authenticated data, as
    the IV; it reads the tag from the end of the ciphertext.
  */
  const std::string iv= data->substr(48, 12) + data->substr(0, encrypted_header);
  std::string plain(data->size() - encrypted_header - encrypted_tag, '\0');
  unsigned int length= 0;
  int rc= my_aes_crypt(
      MY_AES_GCM, ENCRYPTION_FLAG_DECRYPT,
      reinterpret_cast<const unsigned char *>(data->data()) + encrypted_header,
      (unsigned int) (data->size() - encrypted_header),
      reinterpret_cast<unsigned char *>(&plain[0]), &length,
      reinterpret_cast<const unsigned char *>(key.data()), 32,
      reinterpret_cast<const unsigned char *>(iv.data()),
      (unsigned int) iv.size());
  wipe(&key);
  if (rc != MY_AES_OK || length != plain.size())
  {
    *error= "Cannot decrypt '" + e.name +
            "': the license key does not fit or the file was modified";
    return false;
  }
  if (sha256_hex(plain) != e.plain_sha256)
  {
    *error= "Decrypted file does not match plain_sha256";
    return false;
  }
  data->swap(plain);
  return true;
}

/*
  For a federated catalog whose key is not installed: the configured
  catalog's key and the catalogs from it down to e's parent, which
  marina_tool follows when that key's .trust file says "federated community".
  repo_lock must be held.
*/
static void follow_federation(const Repo_entry &e, Marina_tool_build *build)
{
  auto top= catalog_keys.find(e.catalog.substr(0, e.catalog.find('/')));
  if (top == catalog_keys.end())
    return;
  for (size_t slash= e.catalog.find('/'); slash != std::string::npos;
       slash= e.catalog.find('/', slash + 1))
  {
    auto proof= catalog_proofs.find(e.catalog.substr(0, slash));
    if (proof == catalog_proofs.end())
    {
      build->via.clear();
      return;
    }
    build->via.push_back(proof->second);
  }
  build->key= top->second;
}

/*
  Asks marina_tool (see marina_tool.h) to install `payload`, the download of
  `e`, decrypted when it was encrypted: action "install" or "update". The
  tool verifies e's build_signature itself, with the key of e's catalog;
  `warnings` gets what it reports beyond success.
*/
static bool tool_write(const char *action, const Repo_entry &e,
                       const std::string &payload, std::string *warnings,
                       std::string *error)
{
  Marina_tool_build build;
  build.catalog= e.catalog;
  build.signature= e.build_signature;
  if (build.signature.empty())
  {
    *error= "Catalog '" + e.catalog + "' gives no build_signature for " +
            e.name + " " + e.version +
            ": its Marina Server must publish the catalog again";
    return false;
  }
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    if (e.signer_key.empty())
    {
      auto key= catalog_keys.find(e.catalog);
      if (key != catalog_keys.end())
        build.key= key->second;
    }
    else
    {
      auto key= trusted_keys.find(e.signer_key);
      if (key != trusted_keys.end())
        build.key= key->second.first;
      else
        follow_federation(e, &build);
    }
  }
  if (build.key.empty())
  {
    *error= "marina_tool installs only builds signed with a key installed "
            "here: add the key of catalog '" +
            e.catalog + "' to " +
            (trusted_keys_dir && *trusted_keys_dir
                 ? std::string(trusted_keys_dir)
                 : std::string("marina_trusted_keys_dir"));
    return false;
  }
  std::string message;
  if (!marina_tool_write(opt_plugin_dir, action, build, payload, &message,
                         error))
    return false;
  *warnings= marina_tool_warnings(message);
  return true;
}

/* marina_tool's "restore", "commit", and "uninstall" actions. */
static bool tool_file_action(const char *action, const std::string &soname,
                             std::string *error, std::string *warnings= NULL)
{
  std::string message;
  if (!marina_tool_file_action(opt_plugin_dir, action, soname, false,
                               &message, error))
    return false;
  if (warnings)
    *warnings= marina_tool_warnings(message);
  return true;
}

static bool run_sql(const std::string &sql, std::string *error)
{
  MYSQL *mysql= mysql_init(NULL);
  if (!mysql || !mysql_real_connect_local(mysql))
  {
    *error= "Local SQL connection could not be opened";
    if (mysql)
      mysql_close(mysql);
    return false;
  }
  bool failed= mysql_real_query(mysql, sql.data(), sql.size()) != 0;
  if (failed)
    *error= mysql_error(mysql);
  mysql_close(mysql);
  return !failed;
}

/* Runs a query and returns the first column of its rows. */
static bool sql_column(const std::string &sql, std::vector<std::string> *values,
                       std::string *error)
{
  values->clear();
  MYSQL *mysql= mysql_init(NULL);
  if (!mysql || !mysql_real_connect_local(mysql))
  {
    *error= "Local SQL connection could not be opened";
    if (mysql)
      mysql_close(mysql);
    return false;
  }
  MYSQL_RES *result= NULL;
  bool failed= mysql_real_query(mysql, sql.data(), sql.size()) != 0 ||
               !(result= mysql_store_result(mysql));
  if (failed)
    *error= mysql_error(mysql);
  else
  {
    while (MYSQL_ROW row= mysql_fetch_row(result))
      if (row[0])
        values->push_back(row[0]);
    mysql_free_result(result);
  }
  mysql_close(mysql);
  return !failed;
}

/*
  Removes the rows of mysql.plugin that name a plugin of `soname` the server
  does not hold, or holds DELETED: the library was missing at startup, or was
  removed by hand.
  UNINSTALL SONAME goes by the loaded library and leaves them, and INSTALL
  SONAME fails on them with a duplicate key once the plugin initializes.
  UNINSTALL PLUGIN removes such a row without touching anything loaded, and,
  unlike a DELETE, is not replicated.
*/
static bool remove_stale_registrations(const std::string &soname,
                                       std::string *error)
{
  /*
    Two queries: mysql.plugin and information_schema need not share a
    collation, which a comparison between their columns requires.
  */
  std::vector<std::string> names, held;
  if (!sql_column("SELECT name FROM mysql.plugin WHERE dl = '" + soname + "'",
                  &names, error))
  {
    *error= "Cannot read mysql.plugin: " + *error;
    return false;
  }
  if (names.empty())
    return true;
  /* A DELETED plugin waits for its users only: its row is stale too. */
  if (!sql_column("SELECT PLUGIN_NAME FROM information_schema.PLUGINS "
                  "WHERE PLUGIN_STATUS <> 'DELETED'",
                  &held, error))
  {
    *error= "Cannot read information_schema.PLUGINS: " + *error;
    return false;
  }
  for (const std::string &name : names)
  {
    if (std::any_of(held.begin(), held.end(), [&](const std::string &h) {
          return !strcasecmp(h.c_str(), name.c_str());
        }))
      continue;
    std::string quoted;
    for (char c : name)
      quoted+= c == '`' ? std::string("``") : std::string(1, c);
    if (!run_sql("UNINSTALL PLUGIN IF EXISTS `" + quoted + "`", error))
    {
      *error= "Cannot remove the registration of plugin " + name + ": " +
              *error;
      return false;
    }
  }
  return true;
}

/* Registers and loads the plugins of `soname` that are not loaded yet. */
static bool load_library(const std::string &soname, std::string *error)
{
  /* Best effort: a row left here fails INSTALL SONAME with a duplicate key. */
  std::string ignored;
  remove_stale_registrations(soname, &ignored);
  if (run_sql("INSTALL SONAME '" + soname + "'", error))
    return true;
  *error= "INSTALL SONAME failed: " + *error;
  return false;
}

/*
  IF EXISTS: without it, a plugin of the library missing from mysql.plugin
  fails the statement, after it unloaded the others. A plugin still in use
  is not an error for the server, which leaves it DELETED (see
  Library_state).
*/
static bool unload_library(const std::string &soname, std::string *error)
{
  if (run_sql("UNINSTALL SONAME IF EXISTS '" + soname + "'", error))
    return true;
  *error= "UNINSTALL SONAME failed: " + *error;
  return false;
}

/*
  Undoes an installation whose library would not load: unloads what did, drops
  its registrations, and removes the file Marina wrote, so that a new attempt
  starts from a clean state. Adds the outcome to `error`.
*/
static void rollback_install(const std::string &soname, std::string *error)
{
  std::string undo_error;
  if (unload_library(soname, &undo_error) &&
      remove_stale_registrations(soname, &undo_error) &&
      tool_file_action("uninstall", soname, &undo_error))
    *error+= ". The build was removed";
  else
    *error+= ". The build could not be removed: " + undo_error;
}

/*
  Cached tables keep a reference to their storage engine: closes the unused
  ones. LOCAL keeps the statement out of the binary log.
*/
static void flush_cached_tables()
{
  std::string ignored;
  run_sql("FLUSH LOCAL TABLES", &ignored);
}

/*
  The trust of `e` here: its label, as far as the local trust of the key that
  signed its catalog goes (see repo_effective_trust()). That is the .trust
  file of a configured catalog's trusted_key_file for its own builds
  (verified without one); for a federated catalog's, the trust of its key in
  trusted_keys_dir under marina_federated_trust, and community when the key
  is not there. marina_tool works it out again, from the build's signature,
  before writing a build. repo_lock must be held.
*/
static std::string trust_of(const Repo_entry &e)
{
  if (e.signer_key.empty())
  {
    auto level= catalog_trust.find(e.catalog.substr(0, e.catalog.find('/')));
    return repo_effective_trust(e.trust,
                                level == catalog_trust.end() ? 2
                                                             : level->second);
  }
  auto key= trusted_keys.find(e.signer_key);
  return repo_effective_trust(e.trust, federated_trust == TRUST_NONE ||
                                               key == trusted_keys.end()
                                           ? 0
                                           : key->second.second);
}

static int trust_rank(const std::string &trust)
{
  return repo_trust_rank(trust);
}

/*
  The lowest trust a request accepts, from the label that ends its version
  ("1.2@community", or "community" alone): 2 verified, 1 screened, 0 any.
  Without a label, verified and commercial builds; "@certified" is the
  older spelling of "@verified". `version` keeps only the version.
*/
static int requested_trust(std::string *version, bool *labelled)
{
  size_t at= version->rfind('@');
  std::string label=
      at == std::string::npos ? *version : version->substr(at + 1);
  int required= label == "verified" || label == "certified" ? 2
                : label == "screened"                        ? 1
                : label == "community"                       ? 0
                                                             : -1;
  *labelled= required >= 0;
  if (!*labelled)
    return 2;
  version->erase(at == std::string::npos ? 0 : at);
  return required;
}

/*
  Selects the build to install: the newest compatible one, or `version`, at
  the trust its label asks for. The trust is the effective one (trust_of()).
*/
static bool catalog_entry(const std::string &name, Repo_entry *selected,
                          std::string *error, const std::string &catalog,
                          const std::string &requested)
{
  std::lock_guard<std::mutex> guard(repo_lock);
  Repo_conflict_policy policy=
      static_cast<Repo_conflict_policy>(catalog_conflict);
  std::string version= requested;
  bool labelled;
  const int required= requested_trust(&version, &labelled);
  const std::string label=
      required == 2 ? "verified" : "screened or verified";
  const Repo_entry *entry;
  std::vector<Repo_entry> trusted; // entry may point into it
  if (version.empty() && required)
  {
    bool known= false;
    for (const Repo_entry &e : entries)
    {
      known= known || e.name == name;
      if (e.name == name && (trust_rank(trust_of(e)) >= required ||
                             (!labelled && e.trust == "commercial")))
        trusted.push_back(e);
    }
    if (!known)
      return repo_select_entry(entries, name, catalog, compatible, error,
                               policy) != NULL;
    entry= trusted.empty() ? NULL
                           : repo_select_entry(trusted, name, catalog,
                                               compatible, error, policy);
    if (trusted.empty())
      *error= "No build of '" + name + "' is " + label;
    else if (!entry && error->rfind("No compatible catalog entry", 0) == 0)
      *error= "No compatible " + label + " build of '" + name + "'" +
              (catalog.empty() ? std::string()
                               : " in catalog '" + catalog + "'");
    if (!entry && !labelled)
      *error+= ": add @community to the name to accept any label";
  }
  else
  {
    entry= repo_select_entry(entries, name, catalog, compatible, error,
                             policy, version);
    if (entry && required && trust_rank(trust_of(*entry)) < required &&
        (labelled || entry->trust != "commercial"))
    {
      *error= "'" + name + "' " + version + " is " + trust_of(*entry) +
              ", not " + label +
              (labelled ? std::string()
                        : ": use '" + name + "@" + version +
                              "@community' to install it");
      return false;
    }
  }
  if (!entry)
    return false;
  /*
    A commercial build installs only where its catalog's key is present:
    configured locally, or in marina_trusted_keys_dir for a federated catalog.
  */
  if (entry->trust == "commercial" && !entry->signer_key.empty() &&
      !trusted_keys.count(entry->signer_key))
  {
    *error= "'" + name + "' is commercial: the public key of catalog '" +
            entry->catalog + "' is not present in " +
            (trusted_keys_dir && *trusted_keys_dir
                 ? std::string(trusted_keys_dir)
                 : std::string("marina_trusted_keys_dir"));
    return false;
  }
  *selected= *entry;
  if (entry->soname == "marina.so" || entry->soname == "marina_agent.so")
  {
    *error= "Marina cannot manage itself or the other Marina module";
    return false;
  }
  return true;
}

static std::string metadata_path(const std::string &soname)
{
  return std::string(opt_plugin_dir) + FN_LIBCHAR + soname + ".marina.meta";
}

static bool read_installed_version(const std::string &soname,
                                   std::string *version,
                                   std::string *sha256= NULL,
                                   std::string *catalog= NULL)
{
  int fd=
      open(metadata_path(soname).c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  char data[512];
  ssize_t length= read(fd, data, sizeof(data));
  close(fd);
  if (length <= 0 || length == (ssize_t) sizeof(data))
    return false;
  const char *newline= static_cast<const char *>(memchr(data, '\n', length));
  size_t version_length= newline ? (size_t) (newline - data) : (size_t) length;
  if (!version_length || version_length > 255)
    return false;
  version->assign(data, version_length);
  const char *sha_end=
      newline ? static_cast<const char *>(
                    memchr(newline + 1, '\n', data + length - newline - 1))
              : NULL;
  if (sha256)
  {
    sha256->clear();
    if (sha_end && sha_end - newline - 1 == 64)
      sha256->assign(newline + 1, 64);
  }
  if (catalog)
  {
    catalog->clear();
    const char *catalog_end=
        sha_end ? static_cast<const char *>(
                      memchr(sha_end + 1, '\n', data + length - sha_end - 1))
                : NULL;
    if (catalog_end)
      catalog->assign(sha_end + 1, catalog_end - sha_end - 1);
  }
  return true;
}

/*
  Whether `e` is the build Marina installed for its library: the catalog,
  version, and checksum recorded at install time. Several catalog entries can
  share a library file; only this one is the installed build.
*/
static bool installed_build(const Repo_entry &e)
{
  std::string version, sha256, catalog;
  return read_installed_version(e.soname, &version, &sha256, &catalog) &&
         version == e.version && sha256 == e.sha256 && catalog == e.catalog;
}

/*
  The plugins of a library in the server. UNINSTALL leaves a plugin in use
  DELETED: it is gone from mysql.plugin, but keeps its name until its last
  user is done, and INSTALL SONAME skips it without an error meanwhile. A
  storage engine is in use by its cached tables, and by every connection it
  keeps data for, until that disconnects.
*/
struct Library_state
{
  std::string version;
  size_t declared= 0, ready= 0;
  bool engine= false, busy= false;
  std::vector<std::string> deleted;

  bool loaded() const { return ready > 0; }
  bool complete() const { return ready > 0 && ready == declared; }
};

struct Library_state_context
{
  const std::string &soname;
  Library_state state;
  explicit Library_state_context(const std::string &name) : soname(name) {}
};

static size_t declared_plugins(const st_plugin_dl *library, bool *engine= NULL)
{
  size_t count= 0;
  for (const st_maria_plugin *plugin= library->plugins; plugin->info; ++plugin)
  {
    ++count;
    if (engine && plugin->type == MYSQL_STORAGE_ENGINE_PLUGIN)
      *engine= true;
  }
  return count;
}

static my_bool find_library_plugin(THD *, plugin_ref ref, void *opaque)
{
  st_plugin_int *internal= plugin_ref_to_int(ref);
  Library_state_context *context= static_cast<Library_state_context *>(opaque);
  if (!internal || !internal->plugin_dl || !internal->plugin ||
      context->soname != std::string(internal->plugin_dl->dl.str,
                                     internal->plugin_dl->dl.length))
    return FALSE;
  Library_state &state= context->state;
  if (!state.declared)
    state.declared= declared_plugins(internal->plugin_dl, &state.engine);
  if (internal->state == PLUGIN_IS_DELETED)
  {
    state.deleted.push_back(
        std::string(internal->name.str, internal->name.length));
    return FALSE;
  }
  state.ready++;
  if (internal->ref_count > 1) /* one is this iteration's */
    state.busy= true;
  if (state.version.empty() && internal->plugin->version_info)
    state.version= internal->plugin->version_info;
  return FALSE;
}

static Library_state library_state(const std::string &soname)
{
  Library_state_context context(soname);
  plugin_foreach_with_mask(current_thd, find_library_plugin, MYSQL_ANY_PLUGIN,
                           PLUGIN_IS_READY | PLUGIN_IS_DELETED, &context);
  return context.state;
}

/*
  Whether the process still maps the library, loaded or not. dlclose() does
  not unmap every library (one with STB_GNU_UNIQUE symbols, common in C++,
  stays), and dlopen() then returns the old code, whatever the file is now.
*/
static bool library_mapped(const std::string &soname)
{
  /* The name the server opens it with (see plugin_dl_add()). */
  char path[FN_REFLEN];
  strxnmov(path, sizeof(path) - 1, opt_plugin_dir, "/", soname.c_str(), NullS);
  (void) unpack_filename(path, path);
  void *handle= dlopen(path, RTLD_LAZY | RTLD_NOLOAD);
  if (!handle)
    return false;
  dlclose(handle);
  return true;
}

/*
  The SHA-256, as in the metadata, of the build whose code the process maps,
  for each library whose file Marina replaced or removed since; empty when
  unknown. operation_lock must be held.
*/
static std::map<std::string, std::string> mapped_builds;

/* Whether only a restart gets the server to run the installed build. */
static bool restart_required(const std::string &soname)
{
  auto mapped= mapped_builds.find(soname);
  if (mapped == mapped_builds.end())
    return false;
  if (!library_mapped(soname))
  {
    mapped_builds.erase(mapped);
    return false;
  }
  std::string version, sha256;
  return read_installed_version(soname, &version, &sha256) &&
         sha256 != mapped->second;
}

/* Refuses while a plugin of the library is DELETED but still in use. */
static bool require_released(const std::string &soname, std::string *error)
{
  if (library_state(soname).deleted.empty())
    return true;
  flush_cached_tables();
  const std::vector<std::string> deleted= library_state(soname).deleted;
  if (deleted.empty())
    return true;
  *error= join(deleted) + " of " + soname +
          " was uninstalled but is still in use: close the connections that "
          "used it, or restart MariaDB, then retry";
  return false;
}

/* Ends the result of an operation that restart_required() applies to. */
#define RESTART_NOTICE                                                        \
  "; restart MariaDB to load it: the server still runs the previous build"

static bool update_backup_exists(const std::string &soname)
{
  struct stat st;
  return !lstat((metadata_path(soname) + ".backup").c_str(), &st) ||
         !lstat((std::string(opt_plugin_dir) + FN_LIBCHAR + soname +
                 ".marina.backup")
                    .c_str(),
                &st);
}

/*
  An update that needed a restart keeps its backup. Removes it once all the
  plugins of the new build are loaded, registering those it added.
*/
static bool settle_backup(const std::string &soname, std::string *error)
{
  if (!update_backup_exists(soname))
    return true;
  if (restart_required(soname))
  {
    *error= "An update of " + soname +
            " is waiting for a restart: restart MariaDB first";
    return false;
  }
  Library_state state= library_state(soname);
  std::string version, load_error;
  if (state.loaded() && !state.complete())
  {
    load_library(soname, &load_error);
    state= library_state(soname);
  }
  if (!state.complete() || !read_installed_version(soname, &version))
  {
    *error= "A previous update backup exists, and " + soname +
            " is not fully loaded; manual recovery is required";
    if (!load_error.empty())
      *error+= ": " + load_error;
    return false;
  }
  return tool_file_action("commit", soname, error);
}

/*
  Whether a build of the catalog plugin `name` is loaded, and its version:
  the one Marina recorded when it installed it, else the loaded plugin's, as
  while an update waits for a restart. operation_lock must be held.
*/
static bool catalog_plugin_loaded(const std::string &name,
                                  std::string *version)
{
  std::vector<std::string> sonames;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    for (const Repo_entry &e : entries)
      if (e.name == name &&
          std::find(sonames.begin(), sonames.end(), e.soname) == sonames.end())
        sonames.push_back(e.soname);
  }
  for (const std::string &soname : sonames)
  {
    const Library_state state= library_state(soname);
    if (!state.loaded())
      continue;
    *version= state.version;
    std::string installed;
    if (!restart_required(soname) &&
        read_installed_version(soname, &installed))
      *version= installed;
    return true;
  }
  return false;
}

/*
  Refuses to install or update `entry` while a catalog plugin its
  dependencies name is not loaded, or is loaded in a version that doesn't
  meet a constraint ("profiler>0.1.0"). A name no catalog has, such as a
  plugin the server ships, is not checked.
*/
static bool require_dependencies(const Repo_entry &entry, std::string *error)
{
  std::string invalid= repo_invalid_dependency(entry.dependencies);
  if (!invalid.empty())
  {
    *error= entry.name + " has an invalid dependency \"" + invalid +
            "\": its catalog must correct it before it can be installed";
    return false;
  }
  std::vector<Repo_dependency> dependencies=
      repo_dependencies(entry.dependencies, entry.name);
  std::vector<std::string> names, problems;
  std::string missing, missing_names;
  size_t count= 0;
  for (const Repo_dependency &dependency : dependencies)
    if (std::find(names.begin(), names.end(), dependency.name) == names.end())
      names.push_back(dependency.name);
  for (const std::string &name : names)
  {
    bool listed= false;
    {
      std::lock_guard<std::mutex> guard(repo_lock);
      for (const Repo_entry &e : entries)
        listed= listed || e.name == name;
    }
    if (!listed)
      continue;
    std::string text, version;
    bool matches= true;
    for (const Repo_dependency &dependency : dependencies)
      if (dependency.name == name)
        text+= (text.empty() ? "" : ", ") + repo_dependency_text(dependency);
    bool loaded= catalog_plugin_loaded(name, &version);
    for (const Repo_dependency &dependency : dependencies)
      if (dependency.name == name)
        matches= matches && repo_dependency_matches(dependency, version);
    if (!loaded)
    {
      missing+= (missing.empty() ? "" : ", ") + text;
      missing_names+= (missing_names.empty() ? "" : ", ") + name;
      ++count;
    }
    else if (!matches)
      problems.push_back(entry.name + " requires " + text + ", but " + name +
                         " " + version + " is installed: update " + name +
                         " first");
  }
  if (!missing.empty())
    problems.insert(problems.begin(),
                    entry.name + " requires " + missing + ", which " +
                        (count == 1 ? "is" : "are") +
                        " not installed: install " + missing_names + " first");
  if (problems.empty())
    return true;
  *error= problems[0];
  for (size_t i= 1; i < problems.size(); ++i)
    *error+= "; " + problems[i];
  return false;
}

/* Refuses to uninstall `name` while a loaded catalog plugin requires it. */
static bool require_no_dependents(const std::string &name, std::string *error)
{
  std::vector<std::string> dependents;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    for (const Repo_entry &e : entries)
      for (const Repo_dependency &dependency :
           repo_dependencies(e.dependencies, e.name))
        if (dependency.name == name &&
            std::find(dependents.begin(), dependents.end(), e.name) ==
                dependents.end())
          dependents.push_back(e.name);
  }
  std::string version;
  for (const std::string &dependent : dependents)
    if (catalog_plugin_loaded(dependent, &version))
    {
      *error= dependent + " requires " + name + ": uninstall " + dependent +
              " first";
      return false;
    }
  return true;
}

/*
  Download reports go to a thread of their own, so that an install never
  waits for a tracker: at most 64 wait, later ones are dropped, and the
  ones still waiting when the plugin stops are dropped too.
*/
struct Download_report
{
  std::string tracker, body, what;
};
static std::mutex reporter_lock;
static std::condition_variable reporter_wake;
static std::vector<Download_report> reports;
static bool reporter_stop= false;
static std::thread reporter;
static const size_t MAX_WAITING_REPORTS= 64;

static std::string json_quote(const std::string &s)
{
  std::string out= "\"";
  for (unsigned char c : s)
  {
    if (c == '"' || c == '\\')
      out+= '\\', out+= (char) c;
    else if (c < 0x20)
    {
      char escaped[8];
      snprintf(escaped, sizeof(escaped), "\\u%04x", c);
      out+= escaped;
    }
    else
      out+= (char) c;
  }
  return out + "\"";
}

/* Posts a report: 2 s to connect, 5 s in all, no redirect, no retry. */
static bool post_report(const Download_report &report, std::string *error)
{
  CURL *curl= curl_easy_init();
  if (!curl)
  {
    *error= "Cannot initialize libcurl";
    return false;
  }
  char curl_error[CURL_ERROR_SIZE]= {0};
  struct curl_slist *headers=
      curl_slist_append(NULL, "Content-Type: application/json");
  Download sink(4096);
  curl_easy_setopt(curl, CURLOPT_URL, report.tracker.c_str());
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, report.body.c_str());
  curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long) report.body.size());
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
#if LIBCURL_VERSION_NUM >= 0x075500 /* 7.85.0: CURLOPT_PROTOCOLS_STR */
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
#else
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 2L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "mariadb-marina/" PLUGIN_VERSION);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, curl_error);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
  CURLcode rc= curl_easy_perform(curl);
  long response= 0;
  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response);
  curl_easy_cleanup(curl);
  curl_slist_free_all(headers);
  if (rc != CURLE_OK && !(rc == CURLE_WRITE_ERROR && sink.too_large))
  {
    *error= curl_error[0] ? curl_error : curl_easy_strerror(rc);
    return false;
  }
  if (response < 200 || response >= 300)
  {
    *error= "HTTP " + std::to_string(response);
    return false;
  }
  return true;
}

static void reporter_loop()
{
  my_thread_init();
  std::unique_lock<std::mutex> lock(reporter_lock);
  while (!reporter_stop)
  {
    if (reports.empty())
    {
      reporter_wake.wait(lock);
      continue;
    }
    Download_report report= reports.front();
    reports.erase(reports.begin());
    lock.unlock();
    std::string error;
    if (!post_report(report, &error))
      sql_print_warning("Marina: could not report the %s to %s: %s",
                        report.what.c_str(), report.tracker.c_str(),
                        error.c_str());
    lock.lock();
  }
  reports.clear();
  lock.unlock();
  my_thread_end();
}

/*
  Reports an install or update of a build to its catalog's tracker, when the
  catalog announces one and marina_download_tracking is on.
*/
static void report_download(const char *operation, const Repo_entry &e,
                            const std::string &previous_version)
{
  std::string tracker, catalog_url;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    auto found= catalog_trackers.find(e.catalog);
    if (!download_tracking || found == catalog_trackers.end())
      return;
    tracker= found->second;
    catalog_url= catalog_urls[e.catalog];
  }
  std::string body= "{\"schema_version\":1,\"operation\":" +
                     json_quote(operation) +
                     ",\"catalog_url\":" + json_quote(catalog_url) +
                     ",\"name\":" + json_quote(e.name) +
                     ",\"version\":" + json_quote(e.version);
  if (!previous_version.empty())
    body+= ",\"previous_version\":" + json_quote(previous_version);
  body+= ",\"soname\":" + json_quote(e.soname) +
          ",\"sha256\":" + json_quote(e.sha256) +
          ",\"server_uid\":" + json_quote(local_server_uid()) +
          ",\"flavor\":\"mariadb\",\"server_version\":" +
          json_quote(short_server_version()) +
          ",\"os\":" + json_quote(local_os()) +
          ",\"architecture\":" + json_quote(local_architecture()) +
          ",\"client_version\":\"" PLUGIN_VERSION "\"}";
  std::lock_guard<std::mutex> guard(reporter_lock);
  if (reports.size() >= MAX_WAITING_REPORTS)
    return;
  reports.push_back({tracker, body,
                     std::string(operation) + " of " + e.name + " " +
                         e.version});
  reporter_wake.notify_all();
}

static bool install(const std::string &name, std::string *error,
                    std::string *notice, const std::string &catalog,
                    const std::string &version)
{
  std::lock_guard<std::mutex> operation_guard(operation_lock);
  Repo_entry selected;
  if (!catalog_entry(name, &selected, error, catalog, version) ||
      !require_dependencies(selected, error) ||
      !require_released(selected.soname, error))
    return false;

  std::string path= std::string(opt_plugin_dir) + FN_LIBCHAR + selected.soname;
  struct stat st;
  if (!stat(path.c_str(), &st))
  {
    if (!S_ISREG(st.st_mode))
    {
      *error= "Plugin path already exists but does not resolve to a regular "
              "file: " +
              path;
      return false;
    }
    std::string installed_version, installed_sha256;
    bool trusted= read_installed_version(selected.soname, &installed_version,
                                         &installed_sha256);
    if (trusted && (installed_version != selected.version ||
                    installed_sha256 != selected.sha256))
    {
      *error= selected.name + " " + installed_version +
              " is already installed; use marina_update to install " +
              selected.version;
      return false;
    }
    if (trusted)
    {
      /* Also loads the plugins missing from a partly loaded library. */
      const bool complete= library_state(selected.soname).complete();
      if (!complete && !load_library(selected.soname, error))
        return false;
      if (restart_required(selected.soname))
      {
        *notice= selected.name + " " + installed_version +
                 " is already installed" + RESTART_NOTICE;
        return true;
      }
      if (!settle_backup(selected.soname, error))
        return false;
      *notice= complete ? selected.name + " " + installed_version +
                              " is already installed and loaded"
                        : "Loaded already-installed " + selected.name + " " +
                              installed_version;
      return true;
    }
    *error= "Plugin path already exists without matching trusted repository "
            "metadata: " +
            path +
            ". Remove or relocate it before repository installation, or load "
            "the unmanaged file with INSTALL SONAME manually";
    return false;
  }
  if (errno != ENOENT)
  {
    *error= "Cannot inspect plugin path: " + std::string(strerror(errno));
    return false;
  }

  std::string data;
  if (!fetch(selected.download_url, MAX_PLUGIN_BYTES, &data, error))
    return false;
  if (sha256_hex(data) != selected.sha256)
  {
    *error= "SHA-256 mismatch; downloaded file was not installed";
    return false;
  }
  if (!decrypt_download(selected, &data, error))
    return false;
  std::string warnings;
  if (!tool_write("install", selected, data, &warnings, error))
    return false;
  /* Marina did not remove the build still mapped: it can be any. */
  const bool stale_mapping= library_mapped(selected.soname);
  if (stale_mapping)
    mapped_builds.emplace(selected.soname, "");
  if (!load_library(selected.soname, error))
  {
    rollback_install(selected.soname, error);
    /*
      dlopen() returns the library already mapped under the same path, and a
      library that cannot be unloaded (one with STB_GNU_UNIQUE symbols, as C++
      code often has) stays mapped after a failed or removed installation:
      the server checked that earlier build, not the one Marina wrote.
    */
    if (stale_mapping)
      *error+= ". An earlier build of " + selected.soname +
               " stays loaded in this server process and was used instead: "
               "restart MariaDB, then retry";
    return false;
  }
  *notice=
      restart_required(selected.soname)
          ? "Installed " + selected.name + " " + selected.version +
                RESTART_NOTICE
          : "Installed and loaded " + selected.name + " " + selected.version;
  report_download("install", selected, std::string());
  if (!warnings.empty())
    *notice+= ". " + warnings;
  if (!selected.dependencies.empty())
    *notice+= ". Dependencies: " + selected.dependencies;
  if (!selected.message.empty())
    *notice+= ". " + selected.message;
  return true;
}

// Uninstall acts on what is on disk: any catalog naming the plugin supplies
// its soname, and marina_catalog_conflict does not apply. A catalog argument
// only restricts removal to a plugin Marina installed from that catalog.
static bool uninstall(const std::string &name, std::string *error,
                      std::string *notice, const std::string &catalog= "")
{
  std::lock_guard<std::mutex> operation_guard(operation_lock);
  if (!require_no_dependents(name, error))
    return false;
  std::vector<std::string> sonames;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    for (const Repo_entry &e : entries)
      if (e.name == name &&
          std::find(sonames.begin(), sonames.end(), e.soname) == sonames.end())
        sonames.push_back(e.soname);
  }
  if (sonames.empty())
  {
    *error= "No catalog entry named '" + name + "'";
    return false;
  }
  std::string within;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    if (!repo_resolve_catalog(entries, catalog, &within, error))
      return false;
  }
  Repo_entry selected;
  selected.name= name;
  for (const std::string &soname : sonames)
  {
    if (soname == "marina.so" || soname == "marina_agent.so")
    {
      *error= "Marina cannot manage itself or the other Marina module";
      return false;
    }
    struct stat st;
    std::string path= std::string(opt_plugin_dir) + FN_LIBCHAR + soname;
    if (lstat(path.c_str(), &st))
      continue;
    if (!within.empty())
    {
      std::string version, installed_catalog;
      if (!read_installed_version(soname, &version, NULL,
                                  &installed_catalog) ||
          installed_catalog != within)
        continue;
    }
    if (!selected.soname.empty())
    {
      *error= "Plugin '" + name + "' matches several installed libraries (" +
              selected.soname + ", " + soname + "); remove one manually";
      return false;
    }
    selected.soname= soname;
  }
  if (selected.soname.empty())
  {
    *error= "Plugin '" + name + "' is not installed" +
            (catalog.empty() ? std::string()
                             : " from catalog '" + catalog + "'");
    return false;
  }
  std::string ignored_version, installed_sha256;
  if (!read_installed_version(selected.soname, &ignored_version,
                              &installed_sha256))
  {
    *error= selected.soname + " was not installed by Marina: unload it with "
                              "UNINSTALL SONAME and remove it manually";
    return false;
  }
  const Library_state state= library_state(selected.soname);
  if (state.loaded())
  {
    if (state.engine || state.busy)
      flush_cached_tables();
    if (!unload_library(selected.soname, error))
      return false;
  }
  /* Rows of plugins that are not loaded would fail the next start. */
  std::string stale_error;
  const bool stale_removed=
      remove_stale_registrations(selected.soname, &stale_error);
  if (library_mapped(selected.soname))
    mapped_builds.emplace(selected.soname, installed_sha256);
  std::string warnings;
  if ((update_backup_exists(selected.soname) &&
       !tool_file_action("commit", selected.soname, error)) ||
      !tool_file_action("uninstall", selected.soname, error, &warnings))
  {
    *error= "Plugin unloaded but not removed: " + *error;
    return false;
  }
  *notice= "Removed " + selected.name + " (" + selected.soname + ")";
  const std::vector<std::string> deleted=
      library_state(selected.soname).deleted;
  if (!deleted.empty())
    *notice+= ". " + join(deleted) +
              " stays in memory until the connections that used it close";
  if (!stale_removed)
    *notice+= ". " + stale_error;
  if (!warnings.empty())
    *notice+= ". " + warnings;
  return true;
}

// The catalog a plugin was installed from, or empty when Marina did not
// install it.
static std::string installed_from(const std::string &name)
{
  std::vector<std::string> sonames;
  {
    std::lock_guard<std::mutex> guard(repo_lock);
    for (const Repo_entry &e : entries)
      if (e.name == name &&
          std::find(sonames.begin(), sonames.end(), e.soname) == sonames.end())
        sonames.push_back(e.soname);
  }
  for (const std::string &soname : sonames)
  {
    std::string version, recorded;
    if (read_installed_version(soname, &version, NULL, &recorded) &&
        !recorded.empty())
      return recorded;
  }
  return "";
}

// With an explicit version, update also installs an older build. Without a
// catalog, it stays in the catalog the plugin was installed from.
static bool update(const std::string &name, std::string *error,
                   std::string *notice, const std::string &requested_catalog,
                   const std::string &version)
{
  std::lock_guard<std::mutex> operation_guard(operation_lock);
  std::string catalog= requested_catalog;
  if (catalog.empty())
    catalog= installed_from(name);
  Repo_entry selected;
  if (!catalog_entry(name, &selected, error, catalog, version) ||
      !require_dependencies(selected, error))
    return false;

  std::string final_path=
      std::string(opt_plugin_dir) + FN_LIBCHAR + selected.soname;
  struct stat st;
  if (lstat(final_path.c_str(), &st) || !S_ISREG(st.st_mode))
  {
    *error= "Installed plugin file is missing or is not a regular file";
    return false;
  }
  std::string installed_version, installed_sha256;
  if (!read_installed_version(selected.soname, &installed_version,
                              &installed_sha256))
  {
    *error= selected.soname + " was not installed by Marina, which only "
                              "updates the plugins it installed";
    return false;
  }
  if (installed_version == selected.version &&
      installed_sha256 == selected.sha256)
  {
    const bool restart= restart_required(selected.soname);
    *notice= selected.name + " " + selected.version + " is already installed" +
             (restart ? RESTART_NOTICE : "; no download or update was needed");
    return restart || settle_backup(selected.soname, error);
  }
  if (!require_released(selected.soname, error) ||
      !settle_backup(selected.soname, error))
    return false;

  /* Fetch and authenticate the replacement while the old plugin is live. */
  std::string data;
  if (!fetch(selected.download_url, MAX_PLUGIN_BYTES, &data, error))
    return false;
  if (sha256_hex(data) != selected.sha256)
  {
    *error= "SHA-256 mismatch; the installed plugin was not changed";
    return false;
  }
  if (!decrypt_download(selected, &data, error))
    return false;

  /*
    A storage engine is never unloaded for an update: its tables would fail
    meanwhile, connections keep it in use, and its old code can stay mapped.
    Only the files change, and the next start loads them, as mysql.plugin
    keeps its plugins. So for any plugin in use, or that stays mapped.
  */
  Library_state state= library_state(selected.soname);
  const bool was_loaded= state.loaded();
  if (was_loaded && !state.engine && state.busy)
  {
    flush_cached_tables();
    state= library_state(selected.soname);
  }
  bool reload= was_loaded && !state.engine && !state.busy;
  std::string install_error, warnings;
  if (reload)
  {
    if (!unload_library(selected.soname, error))
      return false;
    if (library_mapped(selected.soname))
    {
      reload= false;
      if (!load_library(selected.soname, &install_error) ||
          library_state(selected.soname).ready < state.ready)
      {
        *error=
            "Update stopped, nothing was replaced, but " + selected.soname +
            " could not be fully loaded again: restart MariaDB, then run "
            "marina_install('" +
            name + "')" + (install_error.empty() ? "" : ": " + install_error);
        return false;
      }
    }
  }
  else if (was_loaded && !state.complete())
  {
    /*
      A plugin missing from mysql.plugin would not be loaded at the next
      start. When this fails, the new build may be what fixes it.
    */
    std::string ignored;
    load_library(selected.soname, &ignored);
  }
  /* The tool keeps the current files as a backup until commit. */
  if (!tool_write("update", selected, data, &warnings, &install_error))
  {
    std::string reload_error;
    bool reloaded= !reload || load_library(selected.soname, &reload_error);
    *error= "Update failed: " + install_error +
            (reloaded ? std::string(". The previous version is unchanged")
                      : ". WARNING: the previous version could not be "
                        "loaded again: " +
                            reload_error);
    return false;
  }
  if (!reload && library_mapped(selected.soname))
    mapped_builds.emplace(selected.soname, installed_sha256);
  if (reload && !load_library(selected.soname, &install_error))
  {
    std::string reload_error;
    bool reloaded=
        tool_file_action("restore", selected.soname, &reload_error) &&
        load_library(selected.soname, &reload_error);
    *error= "Update failed: " + install_error +
            (reloaded ? std::string(". Previous version restored and loaded")
                      : ". WARNING: previous version could not be restored "
                        "and loaded: " +
                            reload_error);
    return false;
  }
  /* Until the new build is loaded, its backup stays: see settle_backup(). */
  const bool restart= was_loaded && !reload;
  if (!restart && !tool_file_action("commit", selected.soname, error))
  {
    *error= "Plugin updated, but its backup could not be removed: " + *error;
    return false;
  }
  *notice= "Updated " + selected.name + " to " + selected.version;
  report_download("update", selected, installed_version);
  *notice+= restart      ? RESTART_NOTICE
            : was_loaded ? " and loaded it"
                         : " (it remains unloaded)";
  if (!warnings.empty())
    *notice+= ". " + warnings;
  if (!selected.dependencies.empty())
    *notice+= ". Dependencies: " + selected.dependencies;
  if (!selected.message.empty())
    *notice+= ". " + selected.message;
  return true;
}

static int check_refresh(MYSQL_THD opaque_thd, st_mysql_sys_var *, void *save,
                         st_mysql_value *value)
{
  *static_cast<my_bool *>(save)= 0;
  THD *thd= static_cast<THD *>(opaque_thd);
  if (check_global_access(thd, SUPER_ACL, true))
    return 1;
  long long requested= 0;
  if (value->value_type(value) == MYSQL_VALUE_TYPE_STRING)
  {
    char buffer[16];
    int length= sizeof(buffer);
    const char *text= value->val_str(value, buffer, &length);
    if (!text)
      return 1;
    std::string option(text, length);
    std::transform(option.begin(), option.end(), option.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (option == "on" || option == "1")
      requested= 1;
    else if (option != "off" && option != "0")
      return 1;
  }
  else if (value->val_int(value, &requested) ||
           (requested != 0 && requested != 1))
    return 1;
  if (!requested)
    return 0;
  *static_cast<my_bool *>(save)= 1;
  std::string error;
  if (!refresh(&error))
  {
    set_message("Refresh failed: " + error);
    return 1;
  }
  set_message(error.empty() ? "Catalog refreshed successfully"
                            : "Catalog refreshed with warnings: " + error);
  return 0;
}

static MYSQL_SYSVAR_BOOL(auto_refresh, auto_refresh, PLUGIN_VAR_RQCMDARG,
                         "Refresh the catalog when the plugin is initialized",
                         NULL, NULL, 1);
static void update_refresh_interval(MYSQL_THD, st_mysql_sys_var *, void *var,
                                    const void *save);
static MYSQL_SYSVAR_ULONG(refresh_interval, refresh_interval,
                          PLUGIN_VAR_RQCMDARG,
                          "Refresh the catalogs every this many seconds; 0 "
                          "turns automatic refresh off, values below 60 "
                          "count as 60",
                          NULL, update_refresh_interval, 0, 0, 31536000, 1);
static MYSQL_SYSVAR_ULONG(connect_timeout, repo_connect_timeout,
                          PLUGIN_VAR_RQCMDARG,
                          "HTTPS connect timeout in seconds", NULL, NULL, 10,
                          1, 300, 1);
static MYSQL_SYSVAR_ULONG(transfer_timeout, repo_transfer_timeout,
                          PLUGIN_VAR_RQCMDARG,
                          "HTTPS transfer timeout in seconds", NULL, NULL, 120,
                          1, 3600, 1);
static const char *catalog_conflict_names[]= {"ERROR", "NEWEST", "FIRST",
                                              NullS};
static TYPELIB catalog_conflict_typelib= {
    array_elements(catalog_conflict_names) - 1, "", catalog_conflict_names,
    NULL, NULL};
static MYSQL_SYSVAR_ENUM(
    catalog_conflict, catalog_conflict, PLUGIN_VAR_RQCMDARG,
    "Plugin found in several catalogs without a catalog argument: ERROR "
    "requires one, NEWEST picks the highest version, FIRST picks the first "
    "configured catalog",
    NULL, NULL, REPO_CONFLICT_NEWEST, &catalog_conflict_typelib);
static const char *federated_trust_names[]= {"LOCAL_KEYS", "NONE", NullS};
static TYPELIB federated_trust_typelib= {
    array_elements(federated_trust_names) - 1, "", federated_trust_names,
    NULL, NULL};
/* Only SUPER may change how far federated catalogs are trusted. */
static int check_federated_trust(MYSQL_THD opaque_thd, st_mysql_sys_var *,
                                 void *save, st_mysql_value *value)
{
  THD *thd= static_cast<THD *>(opaque_thd);
  if (check_global_access(thd, SUPER_ACL, true))
    return 1;
  long long index= -1;
  if (value->value_type(value) == MYSQL_VALUE_TYPE_STRING)
  {
    char buffer[32];
    int length= sizeof(buffer);
    const char *text= value->val_str(value, buffer, &length);
    if (!text)
      return 1;
    std::string option(text, length);
    std::transform(option.begin(), option.end(), option.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    for (long long i= 0; federated_trust_names[i]; ++i)
      if (option == federated_trust_names[i])
        index= i;
  }
  else if (value->val_int(value, &index))
    return 1;
  if (index < 0 || index >= (long long) federated_trust_typelib.count)
    return 1;
  *static_cast<ulong *>(save)= (ulong) index;
  return 0;
}
static void update_federated_trust(MYSQL_THD, st_mysql_sys_var *, void *var,
                                   const void *save)
{
  std::lock_guard<std::mutex> guard(repo_lock);
  *static_cast<ulong *>(var)= *static_cast<const ulong *>(save);
}
static MYSQL_SYSVAR_ENUM(
    federated_trust, federated_trust, PLUGIN_VAR_RQCMDARG,
    "Trust labels of federated catalogs: LOCAL_KEYS keeps them as far as "
    "the local trust of the catalog's key in marina_trusted_keys_dir goes, "
    "NONE never; builds whose label is not kept count as community",
    check_federated_trust, update_federated_trust, TRUST_LOCAL_KEYS,
    &federated_trust_typelib);
static MYSQL_SYSVAR_STR(
    trusted_keys_dir, trusted_keys_dir,
    PLUGIN_VAR_READONLY | PLUGIN_VAR_RQCMDARG,
    "Directory of Minisign public keys (*.pub), each trusted as its .trust "
    "file says (verified without one): a federated catalog whose key is "
    "there keeps its trust labels that far under "
    "marina_federated_trust=LOCAL_KEYS",
    NULL, NULL, "/etc/mariadb/marina/trusted.d");
static MYSQL_SYSVAR_STR(
    license_dir, license_dir, PLUGIN_VAR_READONLY | PLUGIN_VAR_RQCMDARG,
    "Directory of license keys for encrypted builds, one <key_id>.key file "
    "each, root-owned and closed to other users",
    NULL, NULL, "/etc/mariadb/marina/license.d");
static MYSQL_SYSVAR_BOOL(
    download_tracking, download_tracking, PLUGIN_VAR_OPCMDARG,
    "Identify this server to the catalogs that announce a download tracker, "
    "and report each install and update to them",
    NULL, NULL, 1);
static MYSQL_SYSVAR_BOOL(refresh, refresh_command, PLUGIN_VAR_OPCMDARG,
                         "Set to ON to refresh the catalog", check_refresh,
                         NULL, 0);
static st_mysql_sys_var *repo_vars[]= {
    MYSQL_SYSVAR(auto_refresh), MYSQL_SYSVAR(connect_timeout),
    MYSQL_SYSVAR(transfer_timeout), MYSQL_SYSVAR(refresh),
    MYSQL_SYSVAR(catalog_conflict), MYSQL_SYSVAR(refresh_interval),
    MYSQL_SYSVAR(federated_trust), MYSQL_SYSVAR(trusted_keys_dir),
    MYSQL_SYSVAR(license_dir), MYSQL_SYSVAR(download_tracking), NULL};

static st_mysql_show_var repo_status[]= {
    {"marina_message", status_message, SHOW_CHAR}, {NULL, NULL, SHOW_UNDEF}};

struct Runtime_plugin_info
{
  size_t declared= 0, ready= 0;
  std::vector<std::string> versions;
  std::vector<std::string> types;
  std::vector<std::string> licenses;
  std::vector<std::string> maturities;
};

typedef std::unordered_map<std::string, Runtime_plugin_info>
    Runtime_plugin_map;

static void add_unique(std::vector<std::string> *items,
                       const std::string &item)
{
  if (std::find(items->begin(), items->end(), item) == items->end())
    items->push_back(item);
}

static my_bool collect_runtime_plugin(THD *, plugin_ref ref, void *opaque)
{
  st_plugin_int *internal= plugin_ref_to_int(ref);
  if (!internal || !internal->plugin_dl || !internal->plugin)
    return FALSE;
  st_maria_plugin *declaration= internal->plugin;
  Runtime_plugin_info &info=
      (*static_cast<Runtime_plugin_map *>(opaque))[std::string(
          internal->plugin_dl->dl.str, internal->plugin_dl->dl.length)];
  if (!info.ready++)
    info.declared= declared_plugins(internal->plugin_dl);

  if (declaration->version_info && declaration->version_info[0])
    add_unique(&info.versions, declaration->version_info);
  else
  {
    char version[32];
    my_snprintf(version, sizeof(version), "%u.%u", declaration->version >> 8,
                declaration->version & 0xff);
    add_unique(&info.versions, version);
  }
  if (declaration->type >= 0 && declaration->type < MYSQL_MAX_PLUGIN_TYPE_NUM)
    add_unique(&info.types,
               std::string(plugin_type_names[declaration->type].str,
                           plugin_type_names[declaration->type].length));
  switch (declaration->license)
  {
  case PLUGIN_LICENSE_GPL:
    add_unique(&info.licenses, PLUGIN_LICENSE_GPL_STRING);
    break;
  case PLUGIN_LICENSE_BSD:
    add_unique(&info.licenses, PLUGIN_LICENSE_BSD_STRING);
    break;
  default:
    add_unique(&info.licenses, PLUGIN_LICENSE_PROPRIETARY_STRING);
    break;
  }
  if (declaration->maturity <= MariaDB_PLUGIN_MATURITY_STABLE)
    add_unique(&info.maturities, plugin_maturity_names[declaration->maturity]);
  else
    add_unique(&info.maturities, "unknown");
  return FALSE;
}

namespace Show
{
static ST_FIELD_INFO fields[]= {
    Column("NAME", Varchar(128), NOT_NULL),
    Column("CATALOG", Varchar(128), NOT_NULL),
    Column("ORIGIN", Varchar(2048), NOT_NULL),
    Column("REPOSITORY", Varchar(1024), NOT_NULL),
    Column("PLUGIN_VERSION", Varchar(64), NOT_NULL),
    Column("INSTALLED", Varchar(3), NOT_NULL),
    Column("LOADED", Varchar(3), NOT_NULL),
    Column("INSTALLED_VERSION", Varchar(255), NOT_NULL),
    Column("INSTALLED_BUILD", Varchar(3), NOT_NULL),
    Column("PLUGIN_TYPES", Varchar(1024), NOT_NULL),
    Column("LICENSE", Varchar(255), NOT_NULL),
    Column("MATURITY", Varchar(255), NOT_NULL),
    Column("DESCRIPTION", Varchar(2048), NOT_NULL),
    Column("MARIADB_VERSION", Varchar(64), NOT_NULL),
    Column("ARCHITECTURE", Varchar(64), NOT_NULL),
    Column("SONAME", Varchar(128), NOT_NULL),
    Column("DOWNLOAD_URL", Varchar(2048), NOT_NULL),
    Column("SHA256", Varchar(64), NOT_NULL),
    Column("ARCHIVE_TYPE", Varchar(16), NOT_NULL),
    Column("ARCHIVE_MEMBER", Varchar(1024), NOT_NULL),
    Column("DEPENDENCIES", Varchar(1024), NOT_NULL),
    Column("COMPATIBLE", Varchar(3), NOT_NULL),
    Column("SOURCE_REVISION", Varchar(64), NULLABLE),
    /*
      Set by Marina staff during review; signed with the rest of the entry.
      TRUST is the label as it counts here (see trust_of()), DECLARED_TRUST
      the catalog's own.
    */
    Column("TRUST", Varchar(16), NOT_NULL),
    Column("DECLARED_TRUST", Varchar(16), NOT_NULL),
    Column("FOUNDRY_BUILD", Varchar(3), NOT_NULL),
    Column("RESTART_REQUIRED", Varchar(3), NOT_NULL), CEnd()};
}

static int fill_table(THD *thd, TABLE_LIST *tables, COND *)
{
  TABLE *table= tables->table;
  std::lock_guard<std::mutex> operation_guard(operation_lock);
  Runtime_plugin_map runtime_plugins;
  if (plugin_foreach(thd, collect_runtime_plugin, MYSQL_ANY_PLUGIN,
                     &runtime_plugins))
    return 1;
  std::lock_guard<std::mutex> guard(repo_lock);
  for (const Repo_entry &e : entries)
  {
    restore_record(table, s->default_values);
    Runtime_plugin_map::const_iterator loaded= runtime_plugins.find(e.soname);
    bool is_loaded= loaded != runtime_plugins.end();
    std::string path= std::string(opt_plugin_dir) + FN_LIBCHAR + e.soname;
    struct stat st;
    /* stat(), intentionally, counts a symlink resolving to a regular plugin.
       MariaDB can load it and link(2) installation would see the path as busy.
     */
    bool is_installed= !stat(path.c_str(), &st) && S_ISREG(st.st_mode);
    std::string installed_version;
    if (is_installed)
      read_installed_version(e.soname, &installed_version);
    if (installed_version.empty() && is_loaded)
      installed_version= join(loaded->second.versions);
    std::string plugin_types=
        is_loaded ? join(loaded->second.types) : e.plugin_types;
    std::string license= is_loaded ? join(loaded->second.licenses) : e.license;
    std::string maturity=
        is_loaded ? join(loaded->second.maturities) : e.maturity;
    const std::string origin=
        e.origin.empty() ? std::string()
                         : e.origin + " (" + e.origin_url + ")";
    const std::string values[]= {
        e.name,
        e.catalog,
        origin,
        e.repository,
        e.version,
        is_installed ? "YES" : "NO",
        is_loaded && loaded->second.ready == loaded->second.declared ? "YES"
                                                                     : "NO",
        installed_version,
        is_installed && installed_build(e) ? "YES" : "NO",
        plugin_types,
        license,
        maturity,
        e.description,
        e.mariadb_version,
        e.architecture,
        e.soname,
        e.download_url,
        e.sha256,
        e.archive_type,
        e.archive_member,
        e.dependencies,
        compatible(e) ? "YES" : "NO"};
    for (uint i= 0; i < array_elements(values); ++i)
      table->field[i]->store(values[i].data(), values[i].size(),
                             system_charset_info);
    Field *revision= table->field[array_elements(values)];
    if (e.source_revision.empty())
      revision->set_null();
    else
    {
      revision->set_notnull();
      revision->store(e.source_revision.data(), e.source_revision.size(),
                      system_charset_info);
    }
    constexpr uint FIRST_STAFF_FIELD= array_elements(values) + 1;
    const std::string staff[]= {trust_of(e), e.trust,
                                e.foundry_build == "yes" ? "YES" : "NO",
                                restart_required(e.soname) ? "YES" : "NO"};
    for (uint i= 0; i < array_elements(staff); ++i)
      table->field[FIRST_STAFF_FIELD + i]->store(
          staff[i].data(), staff[i].size(), system_charset_info);
    if (schema_table_store_record(thd, table))
      return 1;
  }
  return 0;
}

static int schema_init(void *p)
{
  ST_SCHEMA_TABLE *schema= static_cast<ST_SCHEMA_TABLE *>(p);
  schema->fields_info= Show::fields;
  schema->fill_table= fill_table;
  return 0;
}

static void refresher_loop()
{
  my_thread_init();
  auto last= std::chrono::steady_clock::now();
  std::unique_lock<std::mutex> lock(refresher_lock);
  while (!refresher_stop)
  {
    if (!refresh_interval)
    {
      refresher_wake.wait(lock);
      continue;
    }
    auto due= last + std::chrono::seconds(
                         std::max(refresh_interval, REFRESH_INTERVAL_MIN));
    if (std::chrono::steady_clock::now() < due)
    {
      refresher_wake.wait_until(lock, due);
      continue;
    }
    lock.unlock();
    std::string error;
    if (!refresh(&error))
      set_message("Automatic refresh failed: " + error);
    else
      set_message(error.empty()
                      ? "Catalog refreshed automatically"
                      : "Catalog refreshed automatically with warnings: " +
                            error);
    lock.lock();
    last= std::chrono::steady_clock::now();
  }
  lock.unlock();
  my_thread_end();
}

static void update_refresh_interval(MYSQL_THD, st_mysql_sys_var *, void *var,
                                    const void *save)
{
  std::lock_guard<std::mutex> guard(refresher_lock);
  *static_cast<ulong *>(var)= *static_cast<const ulong *>(save);
  refresher_wake.notify_all();
}

static int lite_init(void *)
{
  if (curl_global_init(CURL_GLOBAL_DEFAULT))
    return 1;
  if (auto_refresh)
  {
    std::string error;
    if (!refresh(&error))
      set_message("Initial catalog refresh failed: " + error);
    else
    {
      size_t count;
      {
        std::lock_guard<std::mutex> guard(repo_lock);
        count= entries.size();
      }
      set_message(
          "Initial catalog refresh succeeded: " + std::to_string(count) +
          " entries loaded" + (error.empty() ? "" : "; warnings: " + error));
    }
  }
  else
    set_message("Ready; automatic catalog refresh is disabled");
  refresher_stop= false;
  refresher= std::thread(refresher_loop);
  reporter_stop= false;
  reporter= std::thread(reporter_loop);
  return 0;
}

static int lite_deinit(void *)
{
  {
    std::lock_guard<std::mutex> guard(refresher_lock);
    refresher_stop= true;
    refresher_wake.notify_all();
  }
  if (refresher.joinable())
    refresher.join();
  {
    std::lock_guard<std::mutex> guard(reporter_lock);
    reporter_stop= true;
    reporter_wake.notify_all();
  }
  if (reporter.joinable())
    reporter.join();
  curl_global_cleanup();
  return 0;
}

static st_mysql_information_schema descriptor= {
    MYSQL_INFORMATION_SCHEMA_INTERFACE_VERSION};
static st_mysql_daemon daemon_descriptor= {MYSQL_DAEMON_INTERFACE_VERSION};

enum Repo_action
{
  ACTION_INSTALL,
  ACTION_UNINSTALL,
  ACTION_UPDATE
};

class Item_func_marina_action : public Item_str_func
{
  Repo_action action;
  bool executed= false;
  bool succeeded= false;
  std::string result;

public:
  Item_func_marina_action(THD *thd, List<Item> &list, Repo_action action_arg)
      : Item_str_func(thd, list), action(action_arg)
  {
  }

  LEX_CSTRING func_name_cstring() const override
  {
    static LEX_CSTRING names[]= {{STRING_WITH_LEN("marina_install")},
                                 {STRING_WITH_LEN("marina_uninstall")},
                                 {STRING_WITH_LEN("marina_update")}};
    return names[action];
  }

  bool fix_length_and_dec(THD *) override
  {
    collation.set(system_charset_info);
    max_length= sizeof(status_message) * system_charset_info->mbmaxlen;
    set_maybe_null();
    return false;
  }

  String *val_str(String *to) override
  {
    DBUG_ASSERT(fixed());
    if (!executed)
    {
      executed= true;
      if (check_global_access(current_thd, SUPER_ACL, true))
      {
        null_value= true;
        return NULL;
      }

      StringBuffer<256> arg_buffer;
      String *arg= args[0]->val_str(&arg_buffer);
      if (!arg || args[0]->null_value)
        result= "Plugin name must not be NULL";
      else
      {
        std::string spec(arg->ptr(), arg->length()), name, version, error,
            notice, catalog;
        StringBuffer<256> repo_buffer;
        String *repo_arg=
            arg_count == 2 ? args[1]->val_str(&repo_buffer) : NULL;
        bool valid_repo= arg_count == 1;
        if (repo_arg && !args[1]->null_value)
        {
          catalog.assign(repo_arg->ptr(), repo_arg->length());
          valid_repo= repo_catalog_valid(catalog);
        }
        if (!valid_repo)
          result= "Invalid or NULL repository name";
        else if (!repo_split_spec(spec, &name, &version) || !safe_name(name))
          result= "Invalid plugin name or version";
        else if (action == ACTION_UNINSTALL && !version.empty())
          result= "marina_uninstall does not take a version";
        else
        {
          switch (action)
          {
          case ACTION_INSTALL:
            succeeded= install(name, &error, &notice, catalog, version);
            break;
          case ACTION_UNINSTALL:
            succeeded= uninstall(name, &error, &notice, catalog);
            break;
          case ACTION_UPDATE:
            succeeded= update(name, &error, &notice, catalog, version);
            break;
          }
          result= succeeded ? notice : error;
        }
      }

      if (!succeeded)
      {
        static const char *verbs[]= {"Install", "Uninstall", "Update"};
        set_message(std::string(verbs[action]) + " failed: " + result);
        my_printf_error(ER_UNKNOWN_ERROR, "MARINA: %s", MYF(0),
                        result.c_str());
        null_value= true;
        return NULL;
      }
      set_message(result);
    }

    if (!succeeded ||
        to->copy(result.data(), result.size(), system_charset_info))
    {
      null_value= true;
      return NULL;
    }
    null_value= false;
    return to;
  }

  bool const_item() const override { return false; }

  Item *shallow_copy(THD *thd) const override
  {
    return get_item_copy<Item_func_marina_action>(thd, this);
  }
};

template <Repo_action action>
class Create_func_marina_action : public Create_native_func
{
public:
  Item *create_native(THD *thd, const LEX_CSTRING *name,
                      List<Item> *list) override
  {
    if (!list || list->elements < 1 || list->elements > 2)
    {
      my_error(ER_WRONG_PARAMCOUNT_TO_NATIVE_FCT, MYF(0), name->str);
      return NULL;
    }
    return new (thd->mem_root) Item_func_marina_action(thd, *list, action);
  }
  static Create_func_marina_action singleton;
};

template <Repo_action action>
Create_func_marina_action<action> Create_func_marina_action<action>::singleton;
static Plugin_function install_function_descriptor(
    &Create_func_marina_action<ACTION_INSTALL>::singleton);
static Plugin_function uninstall_function_descriptor(
    &Create_func_marina_action<ACTION_UNINSTALL>::singleton);
static Plugin_function update_function_descriptor(
    &Create_func_marina_action<ACTION_UPDATE>::singleton);

#ifndef PLUGIN_MATURITY
#define PLUGIN_MATURITY MariaDB_PLUGIN_MATURITY_BETA
#endif

#define MARINA_ENTRY_VARS(TYPE, DESC, NAME, TEXT, INIT, DEINIT, STATUS, VARS) \
  {                                                                           \
      TYPE,           DESC,   NAME,                                           \
      PLUGIN_AUTHOR,  TEXT,   PLUGIN_LICENSE,                                 \
      INIT,           DEINIT, PLUGIN_HEX_VERSION,                             \
      STATUS,         VARS,   PLUGIN_VERSION,                                 \
      PLUGIN_MATURITY}
#define MARINA_ENTRY(TYPE, DESC, NAME, TEXT)                                  \
  MARINA_ENTRY_VARS(TYPE, DESC, NAME, TEXT, NULL, NULL, NULL, NULL)

maria_declare_plugin(marina)
    MARINA_ENTRY_VARS(MYSQL_INFORMATION_SCHEMA_PLUGIN, &descriptor,
                      "MARINA_CATALOG",
                      "Standalone signed-catalog browser and installer",
                      schema_init, NULL, NULL, NULL),
    MARINA_ENTRY_VARS(MYSQL_DAEMON_PLUGIN, &daemon_descriptor, "MARINA",
                      "Standalone Marina signed-catalog service", lite_init,
                      lite_deinit, repo_status, repo_vars),
    MARINA_ENTRY(MariaDB_FUNCTION_PLUGIN, &install_function_descriptor,
                 "marina_install",
                 "Download, verify, install and load a catalog plugin"),
    MARINA_ENTRY(MariaDB_FUNCTION_PLUGIN, &uninstall_function_descriptor,
                 "marina_uninstall",
                 "Unload and remove an installed catalog plugin"),
    MARINA_ENTRY(MariaDB_FUNCTION_PLUGIN, &update_function_descriptor,
                 "marina_update",
                 "Safely replace and reload an installed catalog plugin")
        maria_declare_plugin_end;

#undef MARINA_ENTRY
#undef MARINA_ENTRY_VARS

/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

// Repository helpers shared with marina_agent.
#ifndef MARINA_REPOSITORIES_H
#define MARINA_REPOSITORIES_H
#include <algorithm>
#include <cerrno>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <dirent.h>
#include <fstream>
#include <map>
#include <cctype>
#include <cstring>
#include <cstdlib>
#include <unistd.h>

struct Marina_repository
{
  std::string name, url, key;
  bool enabled;
  // A federated catalog's Minisign public key, as listed by the signed
  // catalog that federates it; configured catalogs use key (a file) instead.
  std::string public_key;
  // Position of the section's first appearance across the option files.
  size_t order;
  // license_key_file: the license key for this catalog's encrypted builds.
  std::string license_key;

  Marina_repository() : enabled(true), order(0) {}
  Marina_repository(const std::string &repository_name,
                    const std::string &repository_url,
                    const std::string &repository_key,
                    bool repository_enabled= true)
      : name(repository_name), url(repository_url), key(repository_key),
        enabled(repository_enabled), order(0)
  {
  }
};

// Catalogs, their signatures, and builds are signed, so plain HTTP serves
// them as well as HTTPS.
static inline bool repo_url_valid(const std::string &url)
{
  return (url.size() > 7 && url.compare(0, 7, "http://") == 0) ||
         (url.size() > 8 && url.compare(0, 8, "https://") == 0);
}

/*
  Trust is decided locally. A catalog's label (verified, screened, community)
  is its publisher's suggestion: it counts only up to the trust the local
  administrator gives the key that signed the catalog, in the <name>.trust
  file next to the key's <name>.pub (the trusted_key_file of a [marina:NAME]
  section, or a key in the trusted keys directory). Without one, a key the
  administrator installed counts as verified; a federated catalog whose key
  is not installed counts as community. "commercial" is not a trust level: it
  decides who may install a build, and stands as it is.
*/
static inline int repo_trust_rank(const std::string &trust)
{
  return trust == "verified" ? 2 : trust == "screened" ? 1 : 0;
}

static inline const char *repo_trust_name(int rank)
{
  return rank >= 2 ? "verified" : rank == 1 ? "screened" : "community";
}

// A .trust file: the local trust of a key, "verified", "screened", or
// "community", then optionally "federated community", which lets marina_tool
// install the community builds of the catalogs its catalog federates although
// their keys are not installed (see marina_tool.cc).
static inline bool repo_parse_trust(const std::string &text, int *rank,
                                    bool *federated= NULL)
{
  std::vector<std::string> words;
  for (size_t begin= 0; begin < text.size();)
  {
    const size_t end= text.find_first_of(" \t\r\n", begin);
    if (end != begin)
      words.push_back(text.substr(begin, end - begin));
    begin= end == std::string::npos ? text.size() : end + 1;
  }
  if ((words.size() != 1 && words.size() != 3) ||
      (words[0] != "verified" && words[0] != "screened" &&
       words[0] != "community") ||
      (words.size() == 3 &&
       (words[1] != "federated" || words[2] != "community")))
    return false;
  *rank= repo_trust_rank(words[0]);
  if (federated)
    *federated= words.size() == 3;
  return true;
}

// The trust file of a key file: <name>.trust for <name>.pub.
static inline std::string repo_trust_file(const std::string &key_file)
{
  const size_t dot= key_file.rfind('.');
  const size_t slash= key_file.rfind('/');
  return (dot == std::string::npos ||
                  (slash != std::string::npos && dot < slash)
              ? key_file
              : key_file.substr(0, dot)) +
         ".trust";
}

// A build's label as it counts under the local trust `local_rank` of its key.
static inline std::string repo_effective_trust(const std::string &label,
                                               int local_rank)
{
  if (label == "commercial")
    return label;
  return repo_trust_name(std::min(repo_trust_rank(label), local_rank));
}

/*
  The MariaDB catalog key, built in when compiled with MARINA_BUILTIN_KEY (the
  key line of a Minisign public key; see CMakeLists.txt): a configured catalog
  without trusted_key_file is verified with it, and it counts as installed in
  the trusted keys directory, at verified. "" when not built in.
*/
static inline std::string repo_builtin_key()
{
#ifdef MARINA_BUILTIN_KEY
  return "untrusted comment: built-in MariaDB catalog key\n" MARINA_BUILTIN_KEY
         "\n";
#else
  return "";
#endif
}

// How to pick a build when a plugin name exists in several catalogs and no
// catalog was named. Values match the marina_catalog_conflict TYPELIB.
enum Repo_conflict_policy
{
  REPO_CONFLICT_ERROR,
  REPO_CONFLICT_NEWEST,
  REPO_CONFLICT_FIRST
};

static std::string repo_trim(const std::string &s)
{
  const size_t first= s.find_first_not_of(" \t\r\n");
  return first == std::string::npos
             ? ""
             : s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

static bool repo_name_valid(const std::string &s)
{
  if (s.empty() || s.size() > 128)
    return false;
  for (unsigned char c : s)
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
      return false;
  return true;
}

// One entry of a catalog's "federation" list: another catalog, read live,
// whose builds appear in the catalog "<parent>/<name>".
struct Repo_federation_member
{
  std::string name, url, key;
};

// Federated catalogs are followed this many levels deep, and at most this
// many below one configured catalog.
#define REPO_FEDERATION_MAX_DEPTH 3
#define REPO_FEDERATION_MAX_MEMBERS 32

// A catalog argument: a configured catalog name, optionally followed by the
// names of federated catalogs below it, as in "community/lefred".
static inline bool repo_catalog_valid(const std::string &s)
{
  if (s.empty() || s.size() > 128)
    return false;
  for (size_t begin= 0;;)
  {
    size_t slash= s.find('/', begin);
    if (!repo_name_valid(s.substr(begin, slash - begin)))
      return false;
    if (slash == std::string::npos)
      return true;
    begin= slash + 1;
  }
}

// Whether an entry's catalog is `catalog` or a catalog federated below it.
static inline bool repo_catalog_within(const std::string &entry_catalog,
                                       const std::string &catalog)
{
  return entry_catalog.compare(0, catalog.size(), catalog) == 0 &&
         (entry_catalog.size() == catalog.size() ||
          entry_catalog[catalog.size()] == '/');
}

// A catalog name selects that catalog only, not the catalogs federated below
// it. A full name is used as given; otherwise a name matching the end of
// exactly one federated catalog ("lefred" for "community/lefred") stands for
// it, and several matches are an error.
template <class Entry>
static bool repo_resolve_catalog(const std::vector<Entry> &entries,
                                 const std::string &catalog,
                                 std::string *resolved, std::string *error)
{
  *resolved= catalog;
  if (catalog.empty())
    return true;
  std::vector<std::string> matches;
  for (const Entry &entry : entries)
  {
    if (entry.catalog == catalog)
      return true;
    for (size_t slash= entry.catalog.find('/'); slash != std::string::npos;
         slash= entry.catalog.find('/', slash + 1))
      if (entry.catalog.compare(slash + 1, std::string::npos, catalog) == 0)
      {
        std::string node= entry.catalog;
        if (std::find(matches.begin(), matches.end(), node) == matches.end())
          matches.push_back(node);
      }
  }
  if (matches.size() > 1)
  {
    std::string names;
    for (const std::string &match : matches)
      names+= (names.empty() ? "" : ", ") + match;
    *error= "Catalog '" + catalog + "' is ambiguous (" + names +
            "); specify the full catalog name";
    return false;
  }
  if (!matches.empty())
    *resolved= matches[0];
  return true;
}

// A federation list carries only the key line of a Minisign public key.
static inline bool repo_federation_key_valid(const std::string &key)
{
  if (key.size() != 56)
    return false;
  for (unsigned char c : key)
    if (!isalnum(c) && c != '+' && c != '/')
      return false;
  return true;
}

// Load, live, the catalogs federated by the catalog `parent`. The loader
// reads one catalog: its builds, and the catalogs it federates in turn. A
// federated catalog that cannot be read keeps its builds from `previous` and
// adds a failure; a catalog already on the path is not followed again.
template <class Entry, class Loader>
static void repo_load_federation(
    const std::string &parent,
    const std::vector<Repo_federation_member> &members,
    std::vector<std::string> *path, Loader &loader,
    const std::vector<Entry> *previous, std::vector<Entry> *out,
    std::vector<std::string> *failures, unsigned *budget, unsigned depth)
{
  for (const Repo_federation_member &member : members)
  {
    std::string full= parent + "/" + member.name;
    if (std::find(path->begin(), path->end(), member.url) != path->end())
      continue;
    if (depth >= REPO_FEDERATION_MAX_DEPTH || !*budget || full.size() > 128)
    {
      failures->push_back("Federated catalog " + full +
                          " skipped: too many or too deeply nested "
                          "federated catalogs");
      continue;
    }
    --*budget;
    Marina_repository repo(full, member.url, "");
    repo.public_key= "untrusted comment: federated catalog " + member.name +
                     "\n" + member.key + "\n";
    std::vector<Entry> parsed;
    std::vector<Repo_federation_member> nested;
    std::string error;
    if (!loader(repo, &parsed, &nested, &error))
    {
      failures->push_back("Federated catalog " + full +
                          " kept its previous builds: " + error);
      if (previous)
        for (const Entry &entry : *previous)
          if (repo_catalog_within(entry.catalog, full))
            out->push_back(entry);
      continue;
    }
    for (Entry &entry : parsed)
    {
      entry.catalog= full;
      out->push_back(std::move(entry));
    }
    path->push_back(member.url);
    repo_load_federation(full, nested, path, loader, previous, out, failures,
                         budget, depth + 1);
    path->pop_back();
  }
}

// Whether a file can only have been written by root, or by the user this
// process runs as: owned by either, and not group- or world-writable.
static inline bool repo_trusted_file(const struct stat &st)
{
  return (st.st_uid == 0 || st.st_uid == geteuid()) &&
         !(st.st_mode & (S_IWGRP | S_IWOTH));
}

// With trusted_only, option files that are not repo_trusted_file() are
// skipped too (marina_tool, which must not take the server's word for them).
static bool repo_read_cnf(const std::string &path,
                          std::map<std::string, Marina_repository> *repos,
                          std::string *error, unsigned depth= 0,
                          bool optional= false, bool trusted_only= false)
{
  if (depth > 10)
  {
    *error= "Repository config include depth exceeded: " + path;
    return false;
  }
  struct stat st;
  if (stat(path.c_str(), &st))
  {
    if (optional && errno == ENOENT)
      return true;
    *error= "Cannot stat repository config: " + path;
    return false;
  }
  // Match MariaDB's refusal to read world-writable option files.
  if ((st.st_mode & S_IWOTH) || (trusted_only && !repo_trusted_file(st)))
    return true;
  std::ifstream file(path);
  if (!file)
  {
    *error= "Cannot read repository config: " + path;
    return false;
  }
  std::string line, group;
  while (std::getline(file, line))
  {
    line= repo_trim(line);
    if (line.empty() || line[0] == '#' || line[0] == ';')
      continue;
    if (line[0] == '!' || line[0] == '?')
    {
      size_t space= line.find_first_of(" \t");
      std::string directive=
          line.substr(1, space == std::string::npos ? space : space - 1);
      std::string target=
          space == std::string::npos ? "" : repo_trim(line.substr(space));
      if (directive == "include")
      {
        if (!repo_read_cnf(target, repos, error, depth + 1, false,
                           trusted_only))
          return false;
      }
      else if (directive == "includedir")
      {
        DIR *dir= opendir(target.c_str());
        if (!dir)
        {
          if (line[0] == '?' && errno == EACCES)
            continue;
          *error= "Cannot read repository config directory: " + target;
          return false;
        }
        std::vector<std::string> paths;
        while (struct dirent *entry= readdir(dir))
        {
          std::string name= entry->d_name;
          if (name.size() > 4 && name.substr(name.size() - 4) == ".cnf")
            paths.push_back(target + "/" + name);
        }
        closedir(dir);
        std::sort(paths.begin(), paths.end());
        for (const std::string &child : paths)
          if (!repo_read_cnf(child, repos, error, depth + 1, false,
                             trusted_only))
            return false;
      }
      continue;
    }
    if (line[0] == '[')
    {
      size_t end= line.find(']');
      group.clear();
      std::string section=
          repo_trim(line.substr(1, end == std::string::npos ? end : end - 1));
      if (section.compare(0, sizeof("marina:") - 1, "marina:") == 0)
      {
        group= section.substr(sizeof("marina:") - 1);
        if (end == std::string::npos || !repo_name_valid(group))
        {
          *error= "Invalid Marina repository section in " + path;
          return false;
        }
        if (!repos->count(group))
        {
          size_t order= repos->size();
          (*repos)[group].order= order;
          (*repos)[group].name= group;
        }
      }
      continue;
    }
    if (group.empty())
      continue;
    size_t equal= line.find('=');
    std::string key= repo_trim(line.substr(0, equal));
    std::replace(key.begin(), key.end(), '-', '_');
    std::string value=
        equal == std::string::npos ? "" : repo_trim(line.substr(equal + 1));
    // Strip inline comments outside quotes, then remove matching outer quotes.
    char quote= 0;
    for (size_t i= 0; i < value.size(); ++i)
    {
      if (value[i] == '\\' && i + 1 < value.size())
      {
        ++i;
        continue;
      }
      if (quote)
      {
        if (value[i] == quote)
          quote= 0;
      }
      else if (value[i] == '\'' || value[i] == '"')
        quote= value[i];
      else if (value[i] == '#')
      {
        value.resize(i);
        break;
      }
    }
    value= repo_trim(value);
    if (value.size() >= 2 && (value[0] == '\'' || value[0] == '"') &&
        value.back() == value[0])
      value= value.substr(1, value.size() - 2);
    if (key == "catalog_url")
      (*repos)[group].url= value;
    else if (key == "license_key_file")
      (*repos)[group].license_key= value;
    else if (key == "trusted_key_file")
      (*repos)[group].key= value;
    else if (key == "enabled")
    {
      if (value == "1" || value == "on" || value == "true" || value == "yes")
        (*repos)[group].enabled= true;
      else if (value == "0" || value == "off" || value == "false" ||
               value == "no")
        (*repos)[group].enabled= false;
      else
      {
        *error= "Invalid enabled value in [marina:" + group + "]: " + value;
        return false;
      }
    }
    else
    {
      *error= "Unknown option in [marina:" + group + "]: " + key;
      return false;
    }
  }
  if (file.bad())
  {
    *error= "Error reading repository config: " + path;
    return false;
  }
  return true;
}
// Publish verified repositories together; report failed publishers separately.
// Each loader must verify against that repository's local trust anchor, and
// returns the catalog's builds and its federation list, followed live (see
// repo_load_federation).
template <class Entry, class Loader>
static bool repo_load_entries(const std::vector<Marina_repository> &repos,
                              std::vector<Entry> *out, Loader loader,
                              std::string *error,
                              std::vector<std::string> *failures= nullptr,
                              const std::vector<Entry> *previous= nullptr)
{
  std::vector<Entry> combined;
  std::vector<std::string> ignored;
  bool loaded= false;
  for (const Marina_repository &repo : repos)
  {
    std::vector<Entry> parsed;
    std::vector<Repo_federation_member> members;
    if (!loader(repo, &parsed, &members, error))
    {
      std::string failure= "Repository '" + repo.name + "': " + *error;
      if (failures)
        failures->push_back(failure);
      continue;
    }
    loaded= true;
    for (Entry &entry : parsed)
    {
      entry.catalog= repo.name;
      combined.push_back(std::move(entry));
    }
    std::vector<std::string> path(1, repo.url);
    unsigned budget= REPO_FEDERATION_MAX_MEMBERS;
    repo_load_federation(repo.name, members, &path, loader, previous,
                         &combined, failures ? failures : &ignored, &budget,
                         0);
  }
  if (!loaded)
  {
    if (failures && !failures->empty())
      *error= (*failures)[0];
    return false;
  }
  out->swap(combined);
  return true;
}

// Compare versions with digit runs taken numerically, so 1.10 > 1.9.
static int repo_compare_versions(const std::string &a, const std::string &b)
{
  size_t i= 0, j= 0;
  while (i < a.size() && j < b.size())
  {
    if (isdigit((unsigned char) a[i]) && isdigit((unsigned char) b[j]))
    {
      while (i < a.size() && a[i] == '0')
        ++i;
      while (j < b.size() && b[j] == '0')
        ++j;
      size_t start_a= i, start_b= j;
      while (i < a.size() && isdigit((unsigned char) a[i]))
        ++i;
      while (j < b.size() && isdigit((unsigned char) b[j]))
        ++j;
      if (i - start_a != j - start_b)
        return i - start_a < j - start_b ? -1 : 1;
      int c= a.compare(start_a, i - start_a, b, start_b, j - start_b);
      if (c)
        return c < 0 ? -1 : 1;
      continue;
    }
    if (a[i] != b[j])
      return (unsigned char) a[i] < (unsigned char) b[j] ? -1 : 1;
    ++i;
    ++j;
  }
  if (i < a.size())
    return 1;
  return j < b.size() ? -1 : 0;
}

// Split a "name[@version][@label]" argument; the version is empty when none
// is given, and keeps a trust label after it ("1.2@community"). '@' is not a
// valid name character, so the split is unambiguous.
static bool repo_split_spec(const std::string &spec, std::string *name,
                            std::string *version)
{
  size_t at= spec.find('@');
  name->assign(spec, 0, at);
  version->clear();
  if (at == std::string::npos)
    return repo_name_valid(*name);
  version->assign(spec, at + 1, std::string::npos);
  size_t label= version->find('@');
  if (label == std::string::npos)
    return repo_name_valid(*name) && repo_name_valid(*version);
  const std::string trust= version->substr(label + 1);
  return repo_name_valid(*name) &&
         repo_name_valid(version->substr(0, label)) &&
         (trust == "verified" || trust == "certified" ||
          trust == "screened" || trust == "community");
}

// Return a matching compatible entry. Each catalog contributes its highest
// matching build (the first one on a tie), or the build of the requested
// version; the policy resolves cross-publisher ambiguity. Entries are expected
// in repository configuration order.
template <class Entry, class Compatible>
static const Entry *
repo_select_entry(const std::vector<Entry> &entries, const std::string &name,
                  const std::string &catalog, Compatible compatible,
                  std::string *error,
                  Repo_conflict_policy policy= REPO_CONFLICT_ERROR,
                  const std::string &version= "")
{
  std::vector<const Entry *> candidates;
  std::string available;
  std::string within;
  if (!repo_resolve_catalog(entries, catalog, &within, error))
    return nullptr;
  for (const Entry &entry : entries)
  {
    if (entry.name != name ||
        (!within.empty() && entry.catalog != within) ||
        !compatible(entry))
      continue;
    if (!version.empty() && repo_compare_versions(entry.version, version))
    {
      available+= (available.empty() ? "" : ", ") + entry.version + " (" +
                  entry.catalog + ")";
      continue;
    }
    bool seen= false;
    for (const Entry *&candidate : candidates)
      if (candidate->catalog == entry.catalog)
      {
        seen= true;
        if (repo_compare_versions(entry.version, candidate->version) > 0)
          candidate= &entry;
      }
    if (!seen)
      candidates.push_back(&entry);
  }
  std::string label=
      "'" + name + "'" + (version.empty() ? "" : " version '" + version + "'");
  if (candidates.empty())
  {
    if (version.empty())
      *error= "No compatible catalog entry named '" + name + "'";
    else
      *error= "No compatible build of " + label +
              (available.empty() ? std::string()
                                 : "; available: " + available);
    return nullptr;
  }
  if (candidates.size() > 1 && policy == REPO_CONFLICT_ERROR)
  {
    std::string names;
    for (const Entry *candidate : candidates)
      names+= (names.empty() ? "" : ", ") + candidate->catalog;
    *error= "Plugin " + label + " exists in multiple catalogs (" + names +
            "); specify a repository name";
    return nullptr;
  }
  const Entry *selected= candidates[0];
  // On equal versions the earlier configured catalog wins.
  if (policy == REPO_CONFLICT_NEWEST)
    for (const Entry *candidate : candidates)
      if (repo_compare_versions(candidate->version, selected->version) > 0)
        selected= candidate;
  return selected;
}

// One plugin a catalog entry's free-text dependencies name, with an optional
// version constraint: "profiler", "profiler>0.1.0", "profiler <= 2.1.0".
struct Repo_dependency
{
  std::string name, op, version;
};

// The comma-separated items of `dependencies` that are a plugin name with an
// optional constraint (>=, <=, >, <, =), other than the entry's own name. A
// name can appear more than once ("profiler>=1.0, profiler<2.0"); every
// constraint applies. Other text ("libcurl 7.68 or later") is only shown.
static std::vector<Repo_dependency>
repo_dependencies(const std::string &dependencies, const std::string &self)
{
  std::vector<Repo_dependency> result;
  auto name_char= [](unsigned char c) {
    return isalnum(c) || c == '_' || c == '-';
  };
  auto version_char= [&](unsigned char c) {
    return name_char(c) || c == '.' || c == '+' || c == '~';
  };
  size_t begin= 0;
  while (begin <= dependencies.size())
  {
    size_t end= dependencies.find(',', begin);
    if (end == std::string::npos)
      end= dependencies.size();
    std::string item= dependencies.substr(begin, end - begin);
    begin= end + 1;
    item.erase(0, item.find_first_not_of(" \t\r\n"));
    item.erase(item.find_last_not_of(" \t\r\n") + 1);
    size_t i= 0;
    while (i < item.size() && name_char(item[i]))
      ++i;
    Repo_dependency dependency;
    dependency.name= item.substr(0, i);
    while (i < item.size() && item[i] == ' ')
      ++i;
    for (const char *op : {">=", "<=", ">", "<", "="})
      if (item.compare(i, strlen(op), op) == 0)
      {
        dependency.op= op;
        i+= strlen(op);
        break;
      }
    while (!dependency.op.empty() && i < item.size() && item[i] == ' ')
      ++i;
    dependency.version= dependency.op.empty() ? "" : item.substr(i);
    bool valid= !dependency.name.empty() && dependency.name.size() <= 128 &&
                dependency.name != self &&
                (dependency.op.empty() ? i == item.size()
                                       : !dependency.version.empty() &&
                                             dependency.version.size() <= 128);
    for (unsigned char c : dependency.version)
      valid= valid && version_char(c);
    bool seen= false;
    for (const Repo_dependency &other : result)
      seen= seen ||
            (other.name == dependency.name && other.op == dependency.op &&
             other.version == dependency.version);
    if (valid && !seen)
      result.push_back(dependency);
  }
  return result;
}

// The first item of `dependencies` that starts as a constraint on a plugin
// but doesn't parse, such as "profiler=>2.0.0", or "" when there is none.
static inline std::string
repo_invalid_dependency(const std::string &dependencies)
{
  auto name_char= [](unsigned char c) {
    return isalnum(c) || c == '_' || c == '-';
  };
  size_t begin= 0;
  while (begin <= dependencies.size())
  {
    size_t end= dependencies.find(',', begin);
    if (end == std::string::npos)
      end= dependencies.size();
    std::string item= dependencies.substr(begin, end - begin);
    begin= end + 1;
    item.erase(0, item.find_first_not_of(" \t\r\n"));
    item.erase(item.find_last_not_of(" \t\r\n") + 1);
    size_t i= 0;
    while (i < item.size() && name_char(item[i]))
      ++i;
    size_t j= i;
    while (j < item.size() && item[j] == ' ')
      ++j;
    if (i > 0 && j < item.size() && strchr("<>=!~^", item[j]) &&
        repo_dependencies(item, "").empty())
      return item;
  }
  return "";
}

// "profiler>0.1.0", or "profiler" without a constraint.
static std::string repo_dependency_text(const Repo_dependency &dependency)
{
  return dependency.name + dependency.op + dependency.version;
}

// Whether `version` meets the constraint of `dependency`.
static bool repo_dependency_matches(const Repo_dependency &dependency,
                                    const std::string &version)
{
  if (dependency.op.empty())
    return true;
  int order= repo_compare_versions(version, dependency.version);
  if (dependency.op == ">=")
    return order >= 0;
  if (dependency.op == "<=")
    return order <= 0;
  if (dependency.op == ">")
    return order > 0;
  if (dependency.op == "<")
    return order < 0;
  return order == 0;
}
#endif

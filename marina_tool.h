/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

/*
  How the Marina modules run marina_tool, the installer that writes plugins
  on their behalf (see marina_tool.cc). Shared, identical, by
  mariadb-plugin-marina, mariadb-plugin-marina-agent, mysql-component-marina,
  and mysql-component-marina-agent (in their tool/ directory).

  A module downloads a build, decrypts it when it is encrypted, and leaves it
  with the build's signature in <plugin_dir>/marina_tool_dir, which only the
  server's user can enter. Then it runs

    marina_tool install|update FILE KEY SIGNATURE [--catalog=NAME]
                [--via=CATALOG:SIGNATURE]... [--agent]
    marina_tool restore|commit|uninstall SONAME [--agent]

  KEY is the Minisign key of the catalog that lists the build:
  MARINA_TOOL_BUILTIN_KEY for the key built into Marina, the name of a key
  in /etc/marina/trusted.d, or the absolute path of a key file. NAME is the
  catalog, recorded with the install. For a federated catalog whose key is
  not installed, KEY is the key of the catalog it is configured or assigned,
  and each --via a file holding a signed catalog, then one holding its
  Minisign signature, from that catalog down to the federated one's parent;
  the tool accepts them only when KEY's .trust file says "federated
  community". --agent keeps the agents' installs
  apart from those of marina and component_marina. The tool prints a summary
  line, then one line per warning, and exits with 0 when it succeeded.

  SIGNATURE is a file holding the build_signature of the catalog entry: a
  statement line, then the Minisign signature of that line, made with the
  catalog's key:

    marina-build-1 name=N version=V soname=S sha256=H [plain_sha256=H]
                   [member=M] trust=T

  on one line. sha256 is the checksum of the download, plain_sha256 that of
  the decrypted file for an encrypted build, member the library inside a
  tar.gz that does not have Marina's layout (see marina_tool.cc), and trust
  the trust the publisher suggests.
*/

#ifndef MARINA_TOOL_H
#define MARINA_TOOL_H

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#define MARINA_TOOL_DIR "marina_tool_dir"
#define MARINA_TOOL_NAME "marina_tool"
/* The KEY of a catalog signed with the built-in key. */
#define MARINA_TOOL_BUILTIN_KEY "builtin:"
#define MARINA_TOOL_STATEMENT "marina-build-1"

static inline std::string marina_tool_path(const std::string &plugin_dir,
                                           const char *name= MARINA_TOOL_NAME)
{
  std::string path= plugin_dir;
  if (!path.empty() && path.back() != '/')
    path+= '/';
  return path + MARINA_TOOL_DIR "/" + name;
}

/*
  Runs marina_tool with `args` and returns what it printed in `message`, or
  in `error` when it failed. It is started with posix_spawn(), an empty
  environment, standard input from /dev/null, and its output on a pipe.
*/
static inline bool marina_tool_run(const std::string &plugin_dir,
                                   const std::vector<std::string> &args,
                                   std::string *message, std::string *error)
{
  const std::string path= marina_tool_path(plugin_dir);
  if (access(path.c_str(), X_OK))
  {
    *error= "The Marina installer " + path + " cannot be run (" +
            strerror(errno) + "); see the README to install it";
    return false;
  }
  int output[2];
  if (pipe(output) || fcntl(output[0], F_SETFD, FD_CLOEXEC) ||
      fcntl(output[1], F_SETFD, FD_CLOEXEC))
  {
    *error=
        std::string("Cannot start the Marina installer: ") + strerror(errno);
    return false;
  }
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_adddup2(&actions, output[1], 1);
  posix_spawn_file_actions_adddup2(&actions, output[1], 2);
#ifdef HAVE_POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP
  posix_spawn_file_actions_addclosefrom_np(&actions, 3);
#endif
  std::vector<char *> argv;
  argv.push_back(const_cast<char *>(path.c_str()));
  for (const std::string &arg : args)
    argv.push_back(const_cast<char *>(arg.c_str()));
  argv.push_back(NULL);
  char *envp[]= {NULL};
  pid_t pid;
  int rc= posix_spawn(&pid, path.c_str(), &actions, NULL, argv.data(), envp);
  posix_spawn_file_actions_destroy(&actions);
  close(output[1]);
  if (rc)
  {
    close(output[0]);
    *error= std::string("Cannot start the Marina installer: ") + strerror(rc);
    return false;
  }
  std::string text;
  const auto deadline=
      std::chrono::steady_clock::now() + std::chrono::seconds(300);
  bool timed_out= false;
  for (;;)
  {
    long left= (long) std::chrono::duration_cast<std::chrono::milliseconds>(
                   deadline - std::chrono::steady_clock::now())
                   .count();
    struct pollfd pfd= {output[0], POLLIN, 0};
    int ready= left > 0 ? poll(&pfd, 1, (int) left) : 0;
    if (ready < 0 && errno == EINTR)
      continue;
    if (ready <= 0)
    {
      timed_out= ready == 0;
      break;
    }
    char buffer[4096];
    ssize_t n= read(output[0], buffer, sizeof(buffer));
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    if (text.size() < 64 * 1024)
      text.append(buffer, (size_t) n);
  }
  close(output[0]);
  if (timed_out)
    kill(pid, SIGKILL);
  int status= 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
  {
  }
  while (!text.empty() && (text.back() == '\n' || text.back() == ' '))
    text.pop_back();
  if (timed_out || !WIFEXITED(status) || WEXITSTATUS(status))
  {
    *error= timed_out      ? "The Marina installer did not answer in time"
            : text.empty() ? "The Marina installer failed without a message"
                           : "Marina installer: " + text;
    return false;
  }
  *message= text;
  return true;
}

/*
  Writes `data` to a new file in <plugin_dir>/marina_tool_dir, for
  marina_tool to read: returns its path, or "" with `error` set.
*/
static inline std::string marina_tool_stage(const std::string &plugin_dir,
                                            const std::string &data,
                                            std::string *error)
{
  std::string path= marina_tool_path(plugin_dir, ".stage-XXXXXX");
  int fd= mkstemp(&path[0]);
  if (fd < 0)
  {
    *error= "Cannot write in " + marina_tool_path(plugin_dir, "") + ": " +
            strerror(errno);
    return "";
  }
  bool ok= true;
  for (size_t done= 0; ok && done < data.size();)
  {
    ssize_t n= write(fd, data.data() + done, data.size() - done);
    if (n < 0 && errno == EINTR)
      continue;
    ok= n > 0;
    done+= ok ? (size_t) n : 0;
  }
  if (close(fd))
    ok= false;
  if (!ok)
  {
    *error= "Cannot write " + path + ": " + strerror(errno);
    unlink(path.c_str());
    return "";
  }
  return path;
}

/*
  What runs marina_tool with its arguments: marina_tool_run() unless a test
  puts a stand-in for it.
*/
typedef std::function<bool(const std::vector<std::string> &, std::string *,
                           std::string *)>
    Marina_tool_runner;

static inline bool marina_tool_call(const std::string &plugin_dir,
                                    const Marina_tool_runner &runner,
                                    const std::vector<std::string> &args,
                                    std::string *message, std::string *error)
{
  return runner ? runner(args, message, error)
                : marina_tool_run(plugin_dir, args, message, error);
}

/* What marina_tool needs to install a build, besides the file itself. */
struct Marina_tool_build
{
  /* The catalog listing the build, and its key (see KEY above). */
  std::string catalog, key;
  /* The entry's build_signature. */
  std::string signature;
  /*
    For a federated catalog whose key is not installed: the body and
    signature of each catalog from the one `key` belongs to down to its
    parent (see --via).
  */
  std::vector<std::pair<std::string, std::string>> via;
  bool agent= false;
};

/*
  Runs "install" or "update" for `payload`, the download of `build`,
  decrypted when it was encrypted.
*/
static inline bool
marina_tool_write(const std::string &plugin_dir, const char *action,
                  const Marina_tool_build &build, const std::string &payload,
                  std::string *message, std::string *error,
                  const Marina_tool_runner &runner= Marina_tool_runner())
{
  const std::string file= marina_tool_stage(plugin_dir, payload, error);
  if (file.empty())
    return false;
  std::vector<std::string> staged= {file};
  const std::string signature=
      marina_tool_stage(plugin_dir, build.signature, error);
  bool ok= !signature.empty();
  staged.push_back(signature);
  std::vector<std::string> args= {action, file, build.key, signature,
                                   "--catalog=" + build.catalog};
  for (const auto &catalog : build.via)
  {
    const std::string body= ok ? marina_tool_stage(plugin_dir, catalog.first,
                                                   error)
                               : "";
    staged.push_back(body);
    const std::string sig=
        !body.empty() ? marina_tool_stage(plugin_dir, catalog.second, error)
                      : "";
    staged.push_back(sig);
    ok= !sig.empty();
    args.push_back("--via=" + body + ":" + sig);
  }
  if (build.agent)
    args.push_back("--agent");
  if (ok)
    ok= marina_tool_call(plugin_dir, runner, args, message, error);
  for (const std::string &path : staged)
    if (!path.empty())
      unlink(path.c_str());
  return ok;
}

/* Runs "restore", "commit", or "uninstall" for the plugin `soname`. */
static inline bool marina_tool_file_action(
    const std::string &plugin_dir, const char *action,
    const std::string &soname, bool agent, std::string *message,
    std::string *error, const Marina_tool_runner &runner= Marina_tool_runner())
{
  std::vector<std::string> args= {action, soname};
  if (agent)
    args.push_back("--agent");
  return marina_tool_call(plugin_dir, runner, args, message, error);
}

/* The warnings in a message of marina_tool: the lines after the first. */
static inline std::string marina_tool_warnings(const std::string &message)
{
  const size_t newline= message.find('\n');
  if (newline == std::string::npos)
    return "";
  std::string warnings= message.substr(newline + 1);
  for (char &c : warnings)
    if (c == '\n')
      c= ' ';
  return warnings;
}

#endif

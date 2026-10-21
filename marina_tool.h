/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

/*
  The protocol between the Marina modules and marina_tool, the installer that
  writes into the plugin directory on their behalf (see marina_tool.cc), and
  the code that runs it. Shared, identical, by mariadb-plugin-marina,
  mariadb-plugin-marina-agent, mysql-component-marina, and
  mysql-component-marina-agent (in their tool/ directory).

  A module starts <plugin_dir>/marina_tool_dir/marina_tool with no arguments,
  its standard input and output connected to one socket, sends a request,
  closes its side for writing, and reads the reply. Both are lists of fields,
  each "<decimal length>\n<bytes>".

  Request:
    MARINA_TOOL_MAGIC, action, soname, metadata suffix (".marina.meta", or
    ".marina-agent.meta" for the agents), then for "install" and "update":
    catalog, name, version, sha256, the catalog's key file (agents) or ""
    (catalogs configured in [marina:NAME] sections), defaults_file,
    defaults_extra_file, the number of catalogs in the chain, each catalog's
    body and Minisign signature (the configured or assigned catalog first,
    then each federated catalog down to the one listing the build), and the
    library to write. "restore", "commit", and "uninstall" stop after the
    metadata suffix.

  Reply: "ok" or "error", then a message.
*/

#ifndef MARINA_TOOL_H
#define MARINA_TOOL_H

#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#define MARINA_TOOL_DIR "marina_tool_dir"
#define MARINA_TOOL_NAME "marina_tool"
#define MARINA_TOOL_MAGIC "marina-tool-2"

static inline void marina_tool_field(std::string *out,
                                     const std::string &value)
{
  *out+= std::to_string(value.size());
  *out+= '\n';
  *out+= value;
}

/*
  Reads one field from `in` at `*pos`, of at most `limit` bytes. Returns false
  on a malformed or oversized field.
*/
static inline bool marina_tool_next_field(const std::string &in, size_t *pos,
                                          size_t limit, std::string *value)
{
  size_t newline= in.find('\n', *pos);
  if (newline == std::string::npos || newline == *pos || newline - *pos > 10)
    return false;
  size_t length= 0;
  for (size_t i= *pos; i < newline; ++i)
  {
    if (in[i] < '0' || in[i] > '9')
      return false;
    length= length * 10 + (size_t) (in[i] - '0');
  }
  if (length > limit || length > in.size() - newline - 1)
    return false;
  value->assign(in, newline + 1, length);
  *pos= newline + 1 + length;
  return true;
}

/* What an "install" or "update" request says about the build to write. */
struct Marina_tool_build
{
  std::string soname, metadata_suffix, catalog, name, version, sha256;
  /* An agent's catalog key file; empty for configured catalogs. */
  std::string key_file;
  std::string defaults_file, defaults_extra_file;
  /* Body and signature of each catalog, configured or assigned one first. */
  std::vector<std::pair<std::string, std::string>> chain;
};

static inline std::string
marina_tool_write_request(const char *action, const Marina_tool_build &build,
                          const std::string &library)
{
  std::string request;
  for (const std::string &value :
       {std::string(MARINA_TOOL_MAGIC), std::string(action), build.soname,
        build.metadata_suffix, build.catalog, build.name, build.version,
        build.sha256, build.key_file, build.defaults_file,
        build.defaults_extra_file, std::to_string(build.chain.size())})
    marina_tool_field(&request, value);
  for (const auto &catalog : build.chain)
  {
    marina_tool_field(&request, catalog.first);
    marina_tool_field(&request, catalog.second);
  }
  marina_tool_field(&request, library);
  return request;
}

/* A "restore", "commit", or "uninstall" request. */
static inline std::string
marina_tool_file_request(const char *action, const std::string &soname,
                         const std::string &metadata_suffix)
{
  std::string request;
  marina_tool_field(&request, MARINA_TOOL_MAGIC);
  marina_tool_field(&request, action);
  marina_tool_field(&request, soname);
  marina_tool_field(&request, metadata_suffix);
  return request;
}

/*
  Runs <plugin_dir>/marina_tool_dir/marina_tool with `request` and returns
  its message. It is started with posix_spawn(), an empty environment, and
  only its standard input and output open, both connected to one socket.
*/
static inline bool marina_tool_run(const std::string &plugin_dir,
                                   const std::string &request,
                                   std::string *message, std::string *error)
{
  std::string path= plugin_dir;
  if (!path.empty() && path.back() != '/')
    path+= '/';
  path+= MARINA_TOOL_DIR "/" MARINA_TOOL_NAME;
  if (access(path.c_str(), X_OK))
  {
    *error= "The Marina installer " + path + " cannot be run (" +
            strerror(errno) + "); see the README to install it";
    return false;
  }
  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets))
  {
    *error=
        std::string("Cannot start the Marina installer: ") + strerror(errno);
    return false;
  }
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, sockets[1], 0);
  posix_spawn_file_actions_adddup2(&actions, sockets[1], 1);
#ifdef HAVE_POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP
  posix_spawn_file_actions_addclosefrom_np(&actions, 3);
#endif
  char *argv[]= {const_cast<char *>(path.c_str()), NULL};
  char *envp[]= {NULL};
  pid_t pid;
  int rc= posix_spawn(&pid, path.c_str(), &actions, NULL, argv, envp);
  posix_spawn_file_actions_destroy(&actions);
  close(sockets[1]);
  if (rc)
  {
    close(sockets[0]);
    *error= std::string("Cannot start the Marina installer: ") + strerror(rc);
    return false;
  }
  /* The tool reads the whole request before it replies. */
  bool sent= true;
  for (size_t done= 0; sent && done < request.size();)
  {
    ssize_t n= send(sockets[0], request.data() + done, request.size() - done,
                    MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR)
      continue;
    sent= n > 0;
    done+= sent ? (size_t) n : 0;
  }
  shutdown(sockets[0], SHUT_WR);
  std::string reply;
  const auto deadline=
      std::chrono::steady_clock::now() + std::chrono::seconds(300);
  bool timed_out= false;
  for (;;)
  {
    long left= (long) std::chrono::duration_cast<std::chrono::milliseconds>(
                   deadline - std::chrono::steady_clock::now())
                   .count();
    struct pollfd pfd= {sockets[0], POLLIN, 0};
    int ready= left > 0 ? poll(&pfd, 1, (int) left) : 0;
    if (ready < 0 && errno == EINTR)
      continue;
    if (ready <= 0)
    {
      timed_out= ready == 0;
      break;
    }
    char buffer[4096];
    ssize_t n= read(sockets[0], buffer, sizeof(buffer));
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0 || reply.size() > 64 * 1024)
      break;
    reply.append(buffer, (size_t) n);
  }
  close(sockets[0]);
  if (timed_out)
    kill(pid, SIGKILL);
  int status= 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
  {
  }
  size_t pos= 0;
  std::string verdict, text;
  if (!marina_tool_next_field(reply, &pos, 16, &verdict) ||
      !marina_tool_next_field(reply, &pos, 64 * 1024, &text))
  {
    *error= timed_out ? "The Marina installer did not answer in time"
            : !sent ? "The Marina installer stopped before reading the request"
                    : "The Marina installer failed without a reply";
    return false;
  }
  if (verdict != "ok" || !WIFEXITED(status) || WEXITSTATUS(status))
  {
    *error= "Marina installer: " + text;
    return false;
  }
  *message= text;
  return true;
}

#endif

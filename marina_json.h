/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

/*
  A small, strict JSON parser for marina_tool, which runs outside the server
  and cannot use its JSON library. It only ever reads catalogs whose Minisign
  signature has already been verified. Duplicate object keys are refused, so
  a field has one meaning.
*/

#ifndef MARINA_JSON_H
#define MARINA_JSON_H

#include <cstring>
#include <string>
#include <utility>
#include <vector>

struct Marina_json
{
  enum Type
  {
    JSON_NULL,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
  };
  Type type= JSON_NULL;
  /* A string's value; the literal text of a number or boolean. */
  std::string text;
  std::vector<Marina_json> items;
  std::vector<std::pair<std::string, Marina_json>> members;

  const Marina_json *get(const std::string &key) const
  {
    for (const auto &member : members)
      if (member.first == key)
        return &member.second;
    return nullptr;
  }

  /* An object's string member, or "" when it is absent or not a string. */
  std::string string(const std::string &key) const
  {
    const Marina_json *value= get(key);
    return value && value->type == JSON_STRING ? value->text : std::string();
  }
};

class Marina_json_parser
{
  const char *p, *end;
  unsigned depth= 0;

  void skip_space()
  {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
      ++p;
  }

  static void append_utf8(std::string *out, unsigned long c)
  {
    if (c < 0x80)
      *out+= (char) c;
    else if (c < 0x800)
    {
      *out+= (char) (0xC0 | (c >> 6));
      *out+= (char) (0x80 | (c & 0x3F));
    }
    else if (c < 0x10000)
    {
      *out+= (char) (0xE0 | (c >> 12));
      *out+= (char) (0x80 | ((c >> 6) & 0x3F));
      *out+= (char) (0x80 | (c & 0x3F));
    }
    else
    {
      *out+= (char) (0xF0 | (c >> 18));
      *out+= (char) (0x80 | ((c >> 12) & 0x3F));
      *out+= (char) (0x80 | ((c >> 6) & 0x3F));
      *out+= (char) (0x80 | (c & 0x3F));
    }
  }

  bool hex4(unsigned long *c)
  {
    if (end - p < 4)
      return false;
    *c= 0;
    for (int i= 0; i < 4; ++i, ++p)
    {
      char h= *p;
      int v= h >= '0' && h <= '9'   ? h - '0'
             : h >= 'a' && h <= 'f' ? h - 'a' + 10
             : h >= 'A' && h <= 'F' ? h - 'A' + 10
                                    : -1;
      if (v < 0)
        return false;
      *c= *c * 16 + (unsigned long) v;
    }
    return true;
  }

  bool parse_string(std::string *out)
  {
    if (p >= end || *p != '"')
      return false;
    ++p;
    out->clear();
    while (p < end && *p != '"')
    {
      unsigned char c= (unsigned char) *p;
      if (c < 0x20)
        return false;
      if (c != '\\')
      {
        *out+= (char) c;
        ++p;
        continue;
      }
      if (++p >= end)
        return false;
      char escape= *p++;
      switch (escape)
      {
      case '"':
        *out+= '"';
        break;
      case '\\':
        *out+= '\\';
        break;
      case '/':
        *out+= '/';
        break;
      case 'b':
        *out+= '\b';
        break;
      case 'f':
        *out+= '\f';
        break;
      case 'n':
        *out+= '\n';
        break;
      case 'r':
        *out+= '\r';
        break;
      case 't':
        *out+= '\t';
        break;
      case 'u': {
        unsigned long code;
        if (!hex4(&code))
          return false;
        if (code >= 0xD800 && code < 0xDC00)
        {
          unsigned long low;
          if (end - p < 2 || p[0] != '\\' || p[1] != 'u')
            return false;
          p+= 2;
          if (!hex4(&low) || low < 0xDC00 || low >= 0xE000)
            return false;
          code= 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
        }
        else if (code >= 0xDC00 && code < 0xE000)
          return false;
        append_utf8(out, code);
        break;
      }
      default:
        return false;
      }
    }
    if (p >= end)
      return false;
    ++p;
    return true;
  }

  bool parse_number(Marina_json *out)
  {
    const char *start= p;
    if (p < end && *p == '-')
      ++p;
    if (p >= end || *p < '0' || *p > '9')
      return false;
    if (*p == '0')
      ++p;
    else
      while (p < end && *p >= '0' && *p <= '9')
        ++p;
    if (p < end && *p == '.')
    {
      ++p;
      if (p >= end || *p < '0' || *p > '9')
        return false;
      while (p < end && *p >= '0' && *p <= '9')
        ++p;
    }
    if (p < end && (*p == 'e' || *p == 'E'))
    {
      ++p;
      if (p < end && (*p == '+' || *p == '-'))
        ++p;
      if (p >= end || *p < '0' || *p > '9')
        return false;
      while (p < end && *p >= '0' && *p <= '9')
        ++p;
    }
    out->type= Marina_json::JSON_NUMBER;
    out->text.assign(start, (size_t) (p - start));
    return true;
  }

  bool literal(const char *word)
  {
    size_t length= strlen(word);
    if ((size_t) (end - p) < length || std::string(p, length) != word)
      return false;
    p+= length;
    return true;
  }

  bool parse_value(Marina_json *out)
  {
    skip_space();
    if (p >= end)
      return false;
    switch (*p)
    {
    case '{': {
      if (++depth > 64)
        return false;
      ++p;
      out->type= Marina_json::JSON_OBJECT;
      skip_space();
      if (p < end && *p == '}')
        ++p;
      else
        for (;;)
        {
          std::string key;
          skip_space();
          if (!parse_string(&key) || out->get(key))
            return false;
          skip_space();
          if (p >= end || *p++ != ':')
            return false;
          out->members.emplace_back(key, Marina_json());
          if (!parse_value(&out->members.back().second))
            return false;
          skip_space();
          if (p < end && *p == ',')
          {
            ++p;
            continue;
          }
          if (p >= end || *p++ != '}')
            return false;
          break;
        }
      --depth;
      return true;
    }
    case '[': {
      if (++depth > 64)
        return false;
      ++p;
      out->type= Marina_json::JSON_ARRAY;
      skip_space();
      if (p < end && *p == ']')
        ++p;
      else
        for (;;)
        {
          out->items.emplace_back();
          if (!parse_value(&out->items.back()))
            return false;
          skip_space();
          if (p < end && *p == ',')
          {
            ++p;
            continue;
          }
          if (p >= end || *p++ != ']')
            return false;
          break;
        }
      --depth;
      return true;
    }
    case '"':
      out->type= Marina_json::JSON_STRING;
      return parse_string(&out->text);
    case 't':
    case 'f':
      out->type= Marina_json::JSON_BOOL;
      out->text= *p == 't' ? "true" : "false";
      return literal(out->text.c_str());
    case 'n':
      out->type= Marina_json::JSON_NULL;
      return literal("null");
    default:
      return parse_number(out);
    }
  }

public:
  explicit Marina_json_parser(const std::string &text)
      : p(text.data()), end(text.data() + text.size())
  {
  }

  bool parse(Marina_json *out)
  {
    if (!parse_value(out))
      return false;
    skip_space();
    return p == end;
  }
};

static inline bool marina_json_parse(const std::string &text, Marina_json *out)
{
  return Marina_json_parser(text).parse(out);
}

#endif

/*
  Copyright (c) 2026 MariaDB Foundation
  Copyright (c) 2026 Frederic Descamps
  SPDX-License-Identifier: GPL-2.0-only
*/

#ifndef MARINA_CRYPTO_H
#define MARINA_CRYPTO_H

#include <string>
#include <vector>

std::vector<std::string> marina_text_lines(const std::string &text);

bool marina_decode_base64(const std::string &input, size_t expected,
                          std::vector<unsigned char> *output);

bool marina_verify_minisign(const std::string &message,
                            const std::string &signature_text,
                            const std::string &public_key_text,
                            std::string *error);

/* The SHA-256 of `data`, as 64 lowercase hexadecimal digits. */
std::string marina_sha256_hex(const std::string &data);

#endif

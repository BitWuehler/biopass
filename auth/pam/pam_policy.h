#pragma once

#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace biopass {

// Exit codes of `biopass-helper check-password`. Only kPasswordMismatchExit
// signals a confirmed local shadow password mismatch; every other exit code
// (0, 1, signal, timeout) fails safe by passing the typed password to pam_unix.
inline constexpr int kPasswordPassToPamExit = 0;
inline constexpr int kPasswordMismatchExit = 10;

struct PamPolicy {
  bool skip = false;
  bool prompt_first = false;
  bool prompt_first_after_failure = false;
  bool fallback_on_wrong_password = false;
};

inline bool serviceMatchesList(const std::vector<std::string>& services,
                               const std::string& service) {
  for (const auto& entry : services) {
    if (entry == "*") {
      return true;
    }
    if (!service.empty() && entry == service) {
      return true;
    }
  }
  return false;
}

// Matches "<key>" (all services), "<key>=*" (all services), or
// "<key>=svc1,svc2" (only listed services).
inline bool pamArgMatchesService(int argc, const char** argv, const char* key,
                                 const char* service) {
  const size_t key_len = std::strlen(key);
  for (int i = 0; i < argc; ++i) {
    if (argv[i] == nullptr) {
      continue;
    }
    if (std::strcmp(argv[i], key) == 0) {
      return true;
    }
    if (std::strncmp(argv[i], key, key_len) == 0 && argv[i][key_len] == '=') {
      const char* p = argv[i] + key_len + 1;
      const size_t svc_len = service != nullptr ? std::strlen(service) : 0;
      while (*p != '\0') {
        const char* comma = std::strchr(p, ',');
        const size_t tok_len = comma != nullptr ? static_cast<size_t>(comma - p) : std::strlen(p);
        if ((tok_len == 1 && p[0] == '*') ||
            (svc_len > 0 && tok_len == svc_len && std::strncmp(p, service, svc_len) == 0)) {
          return true;
        }
        if (comma == nullptr) {
          break;
        }
        p = comma + 1;
      }
    }
  }
  return false;
}

inline PamPolicy parsePamPolicyOutput(const std::string& output) {
  PamPolicy policy;
  std::istringstream in(output);
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line == "SKIP=1") {
      policy.skip = true;
    } else if (line == "PROMPT_FIRST=1") {
      policy.prompt_first = true;
    } else if (line == "PROMPT_FIRST_AFTER_FAILURE=1") {
      policy.prompt_first_after_failure = true;
    } else if (line == "FALLBACK_ON_WRONG_PASSWORD=1") {
      policy.fallback_on_wrong_password = true;
    }
  }
  return policy;
}

// Sanitizes a PAM service name for safe use inside a single filename component.
inline std::string sanitizeServiceToken(const char* service) {
  if (service == nullptr || service[0] == '\0') {
    return "default";
  }
  std::string out;
  for (size_t i = 0; service[i] != '\0' && out.size() < 64; ++i) {
    const unsigned char c = static_cast<unsigned char>(service[i]);
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '-' || c == '_';
    out.push_back(ok ? static_cast<char>(c) : '_');
  }
  return out.empty() ? "default" : out;
}

}  // namespace biopass

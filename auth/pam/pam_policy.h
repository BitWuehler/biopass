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

// Display managers and graphical screen lockers covered by the "@login" group.
inline bool isLoginService(const std::string& service) {
  static constexpr const char* kLoginServices[] = {
      "sddm",
      "sddm-autologin",
      "kde",
      "kscreenlocker",
      "gdm-password",
      "gdm-smartcard",
      "lightdm",
      "greetd",
      "ly",
      "swaylock",
      "hyprlock",
      "xscreensaver",
      "cinnamon-screensaver",
      "mate-screensaver",
      "xfce4-screensaver",
      "lxqt-lock",
  };
  for (const char* name : kLoginServices) {
    if (service == name) {
      return true;
    }
  }
  return false;
}

// Terminal / CLI authentication services covered by the "@console" group.
inline bool isConsoleService(const std::string& service) {
  static constexpr const char* kConsoleServices[] = {
      "sudo", "sudo-i", "su", "su-l", "login", "run0", "doas",
  };
  for (const char* name : kConsoleServices) {
    if (service == name) {
      return true;
    }
  }
  return false;
}

// Polkit / GUI privilege-escalation services covered by the "@polkit" group.
inline bool isPolkitService(const std::string& service) {
  return service == "polkit-1" || service == "pkexec";
}

// Services where showing the "(press Enter for Biopass)" hint directly inside
// PAM_PROMPT_ECHO_OFF is helpful (console prompts and non-TTY sudo askpass).
// Polkit agents (e.g. KDE's polkit agent) ignore custom Password prompt text
// and display PAM_TEXT_INFO instead.
inline bool showEnterHintForService(const std::string& service) {
  return isConsoleService(service);
}

inline bool serviceTokenMatches(const std::string& token, const std::string& service) {
  if (token == "*") {
    return true;
  }
  if (service.empty()) {
    return false;
  }
  if (token == "@login") {
    return isLoginService(service);
  }
  if (token == "@console") {
    return isConsoleService(service);
  }
  if (token == "@polkit") {
    return isPolkitService(service);
  }
  return token == service;
}

inline bool serviceMatchesList(const std::vector<std::string>& services,
                               const std::string& service) {
  for (const auto& entry : services) {
    if (serviceTokenMatches(entry, service)) {
      return true;
    }
  }
  return false;
}

// Matches "<key>" (all services), "<key>=*" (all services), or
// "<key>=svc1,@login,@console" (only matching services/groups).
inline bool pamArgMatchesService(int argc, const char** argv, const char* key,
                                 const char* service) {
  const size_t key_len = std::strlen(key);
  const std::string svc = service != nullptr ? service : "";
  for (int i = 0; i < argc; ++i) {
    if (argv[i] == nullptr) {
      continue;
    }
    if (std::strcmp(argv[i], key) == 0) {
      return true;
    }
    if (std::strncmp(argv[i], key, key_len) == 0 && argv[i][key_len] == '=') {
      const char* p = argv[i] + key_len + 1;
      while (*p != '\0') {
        const char* comma = std::strchr(p, ',');
        const size_t tok_len = comma != nullptr ? static_cast<size_t>(comma - p) : std::strlen(p);
        if (tok_len > 0 && serviceTokenMatches(std::string(p, tok_len), svc)) {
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

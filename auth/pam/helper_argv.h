#pragma once

#include <string>
#include <vector>

namespace biopass {

// Each value is joined to its option (`--username=<name>`) so no value can be
// parsed as an option of its own.
inline std::vector<std::string> buildHelperArgv(const char* username, const char* service,
                                                int status_fd, int authtok_fd = -1) {
  std::vector<std::string> args{"biopass-helper", "auth", std::string("--username=") + username};
  if (service != nullptr && service[0] != '\0') {
    args.push_back(std::string("--service=") + service);
  }
  if (status_fd >= 0) {
    args.push_back("--status-fd=" + std::to_string(status_fd));
  }
  if (authtok_fd >= 0) {
    args.push_back("--authtok-fd=" + std::to_string(authtok_fd));
  }
  return args;
}

inline std::vector<std::string> buildPolicyArgv(const char* username, const char* service) {
  std::vector<std::string> args{"biopass-helper", "pam-policy",
                                std::string("--username=") + username};
  if (service != nullptr && service[0] != '\0') {
    args.push_back(std::string("--service=") + service);
  }
  return args;
}

inline std::vector<std::string> buildCheckPasswordArgv(const char* username) {
  return {"biopass-helper", "check-password", std::string("--username=") + username};
}

}  // namespace biopass

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <ctime>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "authtok_channel.h"
#include "helper_argv.h"
#include "helper_status.h"
#include "helper_wait.h"
#include "pam_policy.h"
#include "remote_host.h"

namespace {

// The whole environment of the programs this module starts.
constexpr char kChildPath[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
constexpr const char* kAlreadyRanDataKey = "biopass_already_ran";
constexpr std::chrono::seconds kPolicyTimeout{3};
constexpr std::chrono::seconds kCheckPasswordTimeout{5};
constexpr time_t kFailureRetryWindowSeconds = 60;

// Whether the module was given this option in the PAM config line.
bool hasArg(int argc, const char** argv, const char* name) {
  for (int i = 0; i < argc; ++i) {
    if (argv[i] != nullptr && strcmp(argv[i], name) == 0) {
      return true;
    }
  }
  return false;
}

void noopPamDataCleanup(pam_handle_t*, void*, int) {}

bool biopassAlreadyRan(pam_handle_t* pamh) {
  const void* marker = nullptr;
  return pam_get_data(pamh, kAlreadyRanDataKey, &marker) == PAM_SUCCESS && marker != nullptr;
}

void markBiopassRan(pam_handle_t* pamh) {
  static int kRanMarker = 1;
  pam_set_data(pamh, kAlreadyRanDataKey, &kRanMarker, noopPamDataCleanup);
}

// Status text must never change the authentication result.
void sendMessage(pam_handle_t* pamh, int style, const std::string& text) {
  const void* item = nullptr;
  if (pam_get_item(pamh, PAM_CONV, &item) != PAM_SUCCESS || item == nullptr) {
    return;
  }
  const struct pam_conv* conv = static_cast<const struct pam_conv*>(item);
  if (conv->conv == nullptr) {
    return;
  }

  struct pam_message msg;
  msg.msg_style = style;
  msg.msg = text.c_str();
  const struct pam_message* msgp = &msg;
  struct pam_response* resp = nullptr;
  if (conv->conv(1, &msgp, &resp, conv->appdata_ptr) == PAM_SUCCESS && resp != nullptr) {
    free(resp->resp);
    free(resp);
  }
}

void relayStatusLine(pam_handle_t* pamh, const std::string& line) {
  static constexpr char kInfo[] = "INFO ";
  static constexpr char kError[] = "ERROR ";
  if (line.compare(0, sizeof(kInfo) - 1, kInfo) == 0) {
    sendMessage(pamh, PAM_TEXT_INFO, line.substr(sizeof(kInfo) - 1));
  } else if (line.compare(0, sizeof(kError) - 1, kError) == 0) {
    sendMessage(pamh, PAM_ERROR_MSG, line.substr(sizeof(kError) - 1));
  }
}

// Does not override a PAM_AUTHTOK another module set. Cannot change the result.
void takeAuthtok(pam_handle_t* pamh, int fd) {
  char buf[biopass::kMaxAuthtokLen + 2];
  if (biopass::readAuthtok(fd, buf, sizeof(buf)) > 0) {
    const void* existing = nullptr;
    if (pam_get_item(pamh, PAM_AUTHTOK, &existing) == PAM_SUCCESS && existing == nullptr) {
      pam_set_item(pamh, PAM_AUTHTOK, buf);  // libpam keeps its own copy
    }
  }
  explicit_bzero(buf, sizeof(buf));
}

struct ScopedWipeString {
  std::string& value;
  ~ScopedWipeString() {
    if (!value.empty()) {
      explicit_bzero(value.data(), value.size());
      value.clear();
    }
  }
};

// Reaps `pid` with a bounded deadline, reading optional output from `read_fd`
// into `output` (up to `max_bytes`). Returns true when the child exited cleanly
// with its raw wait status stored in `*wait_status`.
bool waitRawHelper(pid_t pid, int read_fd, std::chrono::milliseconds timeout, std::string* output,
                   size_t max_bytes, int* wait_status) noexcept {
  const biopass::detail::HelperRef helper(pid);
  const auto deadline = biopass::detail::Clock::now() + timeout;
  bool fd_open = read_fd >= 0;
  bool exited = false;
  try {
    for (;;) {
      const int left = biopass::detail::msUntil(deadline, 100);
      if (left <= 0) {
        break;
      }
      if (fd_open) {
        struct pollfd pfd{read_fd, POLLIN, 0};
        const int ready = poll(&pfd, 1, left);
        if (ready > 0) {
          char buf[256];
          const ssize_t n = read(read_fd, buf, sizeof(buf));
          if (n > 0) {
            if (output != nullptr && output->size() < max_bytes) {
              const size_t take =
                  std::min<size_t>(static_cast<size_t>(n), max_bytes - output->size());
              output->append(buf, take);
            }
            continue;
          }
          if (n == 0 || errno != EINTR) {
            fd_open = false;
          }
        } else if (ready < 0 && errno != EINTR) {
          fd_open = false;
        }
      } else {
        poll(nullptr, 0, std::min(left, 20));
      }
      int status = 0;
      const pid_t r = waitpid(pid, &status, WNOHANG);
      if (r == pid) {
        if (fd_open && output != nullptr && output->size() < max_bytes) {
          char buf[256];
          ssize_t n;
          while ((n = read(read_fd, buf, sizeof(buf))) > 0 && output->size() < max_bytes) {
            const size_t take =
                std::min<size_t>(static_cast<size_t>(n), max_bytes - output->size());
            output->append(buf, take);
          }
        }
        *wait_status = status;
        exited = true;
        break;
      }
      if (r < 0 && errno != EINTR) {
        break;
      }
    }
  } catch (...) {
    exited = false;
  }
  if (read_fd >= 0) {
    close(read_fd);
  }
  if (!exited) {
    biopass::detail::killAndReap(helper);
  }
  return exited;
}

biopass::PamPolicy queryPamPolicy(const char* username, const char* service) {
  int out_pipe[2] = {-1, -1};
  if (pipe2(out_pipe, O_CLOEXEC) != 0) {
    return {};
  }
  const int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
  if (devnull < 0) {
    close(out_pipe[0]);
    close(out_pipe[1]);
    return {};
  }

  std::vector<std::string> arg_strings;
  std::vector<char*> args;
  try {
    arg_strings = biopass::buildPolicyArgv(username, service);
    for (std::string& arg : arg_strings) {
      args.push_back(arg.data());
    }
    args.push_back(nullptr);
  } catch (...) {
    args.clear();
  }

  const pid_t pid = args.empty() ? -1 : fork();
  if (pid < 0) {
    close(out_pipe[0]);
    close(out_pipe[1]);
    close(devnull);
    return {};
  }
  if (pid == 0) {
    if (dup2(devnull, STDIN_FILENO) < 0 || dup2(out_pipe[1], STDOUT_FILENO) < 0 ||
        dup2(devnull, STDERR_FILENO) < 0) {
      _exit(1);
    }
    char* const helper_env[] = {const_cast<char*>(kChildPath), nullptr};
    execve("/usr/bin/biopass-helper", args.data(), helper_env);
    _exit(1);
  }

  close(out_pipe[1]);
  close(devnull);
  std::string output;
  int status = 0;
  if (!waitRawHelper(pid, out_pipe[0], kPolicyTimeout, &output, 512, &status) ||
      !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return {};
  }
  return biopass::parsePamPolicyOutput(output);
}

// Returns true ONLY when the privileged helper confirms a local shadow mismatch.
// Every other outcome (match, non-root, LDAP/SSSD, error, timeout) returns false
// so PAM passes the password cleanly to pam_unix / the rest of the stack.
bool isConfirmedLocalPasswordMismatch(const char* username, const std::string& password) {
  if (geteuid() != 0 || !biopass::isValidAuthtok(password.c_str(), password.size())) {
    return false;
  }
  int stdin_pipe[2] = {-1, -1};
  if (pipe2(stdin_pipe, O_CLOEXEC) != 0) {
    return false;
  }
  const bool written = biopass::writeAuthtok(stdin_pipe[1], password.c_str(), password.size());
  close(stdin_pipe[1]);
  const int devnull = written ? open("/dev/null", O_RDWR | O_CLOEXEC) : -1;
  if (devnull < 0) {
    close(stdin_pipe[0]);
    return false;
  }

  std::vector<std::string> arg_strings;
  std::vector<char*> args;
  try {
    arg_strings = biopass::buildCheckPasswordArgv(username);
    for (std::string& arg : arg_strings) {
      args.push_back(arg.data());
    }
    args.push_back(nullptr);
  } catch (...) {
    args.clear();
  }

  const pid_t pid = args.empty() ? -1 : fork();
  if (pid < 0) {
    close(stdin_pipe[0]);
    close(devnull);
    return false;
  }
  if (pid == 0) {
    if (dup2(stdin_pipe[0], STDIN_FILENO) < 0 || dup2(devnull, STDOUT_FILENO) < 0 ||
        dup2(devnull, STDERR_FILENO) < 0) {
      _exit(1);
    }
    char* const helper_env[] = {const_cast<char*>(kChildPath), nullptr};
    execve("/usr/bin/biopass-helper", args.data(), helper_env);
    _exit(1);
  }

  close(stdin_pipe[0]);
  close(devnull);
  int status = 0;
  if (!waitRawHelper(pid, -1, kCheckPasswordTimeout, nullptr, 0, &status)) {
    return false;
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == biopass::kPasswordMismatchExit;
}

// Tracks recent biometric failures (in-process + safe per-uid runtime stamp)
// solely to switch the next retry to password-first when
// `prompt_first_after_failure` is enabled. Can never grant authentication.
std::mutex& failureMutex() {
  static std::mutex m;
  return m;
}

std::map<std::pair<std::string, std::string>, std::chrono::steady_clock::time_point>&
inProcessFailures() {
  static std::map<std::pair<std::string, std::string>, std::chrono::steady_clock::time_point> map;
  return map;
}

std::string failureStampPath(const char* username, const char* service, bool create_dir) {
  const std::string svc = biopass::sanitizeServiceToken(service);
  if (geteuid() == 0) {
    struct passwd pwd{};
    struct passwd* res = nullptr;
    std::vector<char> buf(4096);
    if (username == nullptr || getpwnam_r(username, &pwd, buf.data(), buf.size(), &res) != 0 ||
        res == nullptr) {
      return {};
    }
    constexpr const char* kRunDir = "/run/biopass";
    if (create_dir) {
      mkdir(kRunDir, 0700);
    }
    struct stat st{};
    if (lstat(kRunDir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0) {
      return {};
    }
    return std::string(kRunDir) + "/fail-" + std::to_string(pwd.pw_uid) + "-" + svc;
  }
  const uid_t uid = geteuid();
  const std::string run_dir = "/run/user/" + std::to_string(uid);
  struct stat st{};
  if (lstat(run_dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid) {
    return {};
  }
  return run_dir + "/biopass-fail-" + svc;
}

bool hasRecentBiometricFailure(const char* username, const char* service) {
  const std::string user_key = username != nullptr ? username : "";
  const std::string svc_key = service != nullptr ? service : "";
  {
    std::lock_guard<std::mutex> lock(failureMutex());
    const auto it = inProcessFailures().find({user_key, svc_key});
    if (it != inProcessFailures().end()) {
      const auto age = std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now() - it->second);
      if (age.count() >= 0 && age.count() < kFailureRetryWindowSeconds) {
        return true;
      }
      inProcessFailures().erase(it);
    }
  }
  const std::string stamp = failureStampPath(username, service, /*create_dir=*/false);
  if (stamp.empty()) {
    return false;
  }
  struct stat st{};
  if (lstat(stamp.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
    return false;
  }
  const time_t now = std::time(nullptr);
  if (st.st_mtime <= now && (now - st.st_mtime) < kFailureRetryWindowSeconds) {
    return true;
  }
  unlink(stamp.c_str());
  return false;
}

void recordBiometricFailure(const char* username, const char* service) {
  const std::string user_key = username != nullptr ? username : "";
  const std::string svc_key = service != nullptr ? service : "";
  {
    std::lock_guard<std::mutex> lock(failureMutex());
    inProcessFailures()[{user_key, svc_key}] = std::chrono::steady_clock::now();
  }
  const std::string stamp = failureStampPath(username, service, /*create_dir=*/true);
  if (stamp.empty()) {
    return;
  }
  const int fd = open(stamp.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd >= 0) {
    struct stat st{};
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid()) {
      futimens(fd, nullptr);
    }
    close(fd);
  }
}

void clearBiometricFailure(const char* username, const char* service) {
  const std::string user_key = username != nullptr ? username : "";
  const std::string svc_key = service != nullptr ? service : "";
  {
    std::lock_guard<std::mutex> lock(failureMutex());
    inProcessFailures().erase({user_key, svc_key});
  }
  const std::string stamp = failureStampPath(username, service, /*create_dir=*/false);
  if (!stamp.empty()) {
    unlink(stamp.c_str());
  }
}

enum class PromptFirstOutcome {
  RunBiopass,
  PasswordEntered,
  ConvError,
};

// Queries PAM_PROMPT_ECHO_OFF before starting biometric auth (unless PAM_AUTHTOK
// is already populated). Non-empty input is returned in `typed_out` without
// committing it to PAM_AUTHTOK yet, so the caller can decide whether to check
// for wrong-password biometric fallback first.
PromptFirstOutcome queryPromptFirst(pam_handle_t* pamh, const char* service, bool quiet,
                                    std::string& typed_out, bool& already_in_pam) {
  already_in_pam = false;
  const void* existing = nullptr;
  if (pam_get_item(pamh, PAM_AUTHTOK, &existing) == PAM_SUCCESS && existing != nullptr &&
      static_cast<const char*>(existing)[0] != '\0') {
    typed_out.assign(static_cast<const char*>(existing));
    already_in_pam = true;
    return PromptFirstOutcome::PasswordEntered;
  }

  const void* item = nullptr;
  if (pam_get_item(pamh, PAM_CONV, &item) != PAM_SUCCESS || item == nullptr) {
    return PromptFirstOutcome::RunBiopass;
  }
  const struct pam_conv* conv = static_cast<const struct pam_conv*>(item);
  if (conv->conv == nullptr) {
    return PromptFirstOutcome::RunBiopass;
  }

  if (!quiet && service != nullptr && biopass::isPolkitService(service)) {
    sendMessage(pamh, PAM_TEXT_INFO, "Press Enter with an empty password for Biopass.");
  }

  const bool show_enter_hint = service != nullptr && biopass::showEnterHintForService(service);
  struct pam_message msg;
  msg.msg_style = PAM_PROMPT_ECHO_OFF;
  msg.msg = show_enter_hint ? "Password (press Enter for Biopass): " : "Password: ";
  const struct pam_message* msgp = &msg;
  struct pam_response* resp = nullptr;
  const int rc = conv->conv(1, &msgp, &resp, conv->appdata_ptr);
  if (rc != PAM_SUCCESS || resp == nullptr) {
    if (resp != nullptr) {
      if (resp->resp != nullptr) {
        explicit_bzero(resp->resp, strlen(resp->resp));
        free(resp->resp);
      }
      free(resp);
    }
    return PromptFirstOutcome::ConvError;
  }

  char* typed = resp->resp;
  const size_t len = typed != nullptr ? strlen(typed) : 0;
  PromptFirstOutcome outcome = PromptFirstOutcome::RunBiopass;
  if (len > 0) {
    typed_out.assign(typed, len);
    outcome = PromptFirstOutcome::PasswordEntered;
  }
  if (typed != nullptr) {
    explicit_bzero(typed, len);
    free(typed);
  }
  free(resp);
  return outcome;
}

int runHelperWithDeadline(pam_handle_t* pamh, const char* username, const char* service, bool quiet,
                          bool want_authtok, bool clear_authtok_on_success = false) {
  int status_pipe[2] = {-1, -1};
  if (!quiet && pipe2(status_pipe, O_CLOEXEC) != 0) {
    status_pipe[0] = -1;
    status_pipe[1] = -1;
  }
  int authtok_pipe[2] = {-1, -1};
  if (want_authtok && pipe2(authtok_pipe, O_CLOEXEC) != 0) {
    authtok_pipe[0] = -1;
    authtok_pipe[1] = -1;
  }
  auto close_pipes = [&]() {
    for (int fd : {status_pipe[0], status_pipe[1], authtok_pipe[0], authtok_pipe[1]}) {
      if (fd >= 0) {
        close(fd);
      }
    }
  };

  // Built before fork(): allocation isn't async-signal-safe and the PAM
  // caller may be multithreaded. The relay callback too, so nothing between
  // fork() and the wait can throw and leave the helper unwatched.
  std::vector<std::string> arg_strings;
  std::vector<char*> args;
  biopass::StatusLineFn on_line;
  try {
    arg_strings = biopass::buildHelperArgv(username, service, status_pipe[1], authtok_pipe[1]);
    for (std::string& arg : arg_strings) {
      args.push_back(arg.data());
    }
    args.push_back(nullptr);
    on_line = [pamh](const std::string& line) { relayStatusLine(pamh, line); };
  } catch (...) {
    args.clear();
  }

  pid_t pid = args.empty() ? -1 : fork();
  if (pid < 0) {
    close_pipes();
    return PAM_AUTH_ERR;
  }
  if (pid == 0) {
    if (status_pipe[1] >= 0) {
      close(status_pipe[0]);
      fcntl(status_pipe[1], F_SETFD, 0);
    }
    if (authtok_pipe[1] >= 0) {
      close(authtok_pipe[0]);
      fcntl(authtok_pipe[1], F_SETFD, 0);
    }

    // The helper runs with the caller's privileges (often root), so it gets a
    // fixed environment. LD_*, LIBCAMERA_IPA_*, HOME and XDG_CONFIG_HOME would
    // let the invoking user pick code or config it loads.
    char* const helper_env[] = {const_cast<char*>(kChildPath), nullptr};

    execve("/usr/bin/biopass-helper", args.data(), helper_env);

    // execve failed. No perror(): the caller may parse inherited stdio as a
    // strict line protocol (GNOME Shell's polkit agent).
    _exit(biopass::exitCode(biopass::HelperExit::AuthErr));
  }

  if (status_pipe[1] >= 0) {
    close(status_pipe[1]);
  }
  if (authtok_pipe[1] >= 0) {
    close(authtok_pipe[1]);
  }
  // noexcept: kills the helper and fails closed if relaying throws.
  const int result = biopass::waitForHelper(pid, status_pipe[0], biopass::kHelperTimeout, on_line);
  if (result == PAM_SUCCESS && clear_authtok_on_success) {
    pam_set_item(pamh, PAM_AUTHTOK, nullptr);
  }
  if (authtok_pipe[0] >= 0) {
    if (result == PAM_SUCCESS) {
      takeAuthtok(pamh, authtok_pipe[0]);
    }
    close(authtok_pipe[0]);
  }
  return result;
}

constexpr std::chrono::seconds kKeyringUpdateTimeout{30};

bool updateSavedPassword(const char* username, const char* password) {
  const size_t len = strlen(password);
  if (!biopass::isValidAuthtok(password, len)) {
    return false;
  }

  // Written before fork(). It fits in the pipe buffer, and no write can raise
  // SIGPIPE in the caller if the child exits early.
  int stdin_pipe[2] = {-1, -1};
  if (pipe2(stdin_pipe, O_CLOEXEC) != 0) {
    return false;
  }
  const bool written = biopass::writeAuthtok(stdin_pipe[1], password, len);
  close(stdin_pipe[1]);
  const int devnull = written ? open("/dev/null", O_RDWR | O_CLOEXEC) : -1;
  if (devnull < 0) {
    close(stdin_pipe[0]);
    return false;
  }

  char* const args[] = {const_cast<char*>("biopass-keyring"), const_cast<char*>("update"),
                        const_cast<char*>(username), nullptr};
  const pid_t pid = fork();
  if (pid == 0) {
    // stdout/stderr go nowhere because the caller's terminal may be parsed
    // (GNOME Settings drives passwd through a pty). Full root, as pkexec
    // gives it: passwd is setuid, so only the effective ids are 0 here.
    if (dup2(stdin_pipe[0], STDIN_FILENO) < 0 || dup2(devnull, STDOUT_FILENO) < 0 ||
        dup2(devnull, STDERR_FILENO) < 0 || setgroups(0, nullptr) != 0 || setresgid(0, 0, 0) != 0 ||
        setresuid(0, 0, 0) != 0) {
      _exit(1);
    }
    char* const env[] = {const_cast<char*>(kChildPath), nullptr};
    execve("/usr/libexec/biopass/biopass-keyring", args, env);
    _exit(1);
  }
  close(stdin_pipe[0]);
  close(devnull);
  if (pid < 0) {
    return false;
  }
  return biopass::waitForHelper(pid, -1, kKeyringUpdateTimeout, nullptr) == PAM_SUCCESS;
}

}  // namespace

PAM_EXTERN int pam_sm_authenticate(pam_handle_t* pamh, int flags, int argc, const char** argv) {
  const bool quiet = (flags & PAM_SILENT) != 0 || hasArg(argc, argv, "quiet");
  // "authtok": after a match, hand the saved password to the modules below
  // (pam_gnome_keyring, pam_kwallet). Opt-in, because pam_unix with
  // try_first_pass after this module would take it as a typed password.
  const bool want_authtok = hasArg(argc, argv, "authtok") && geteuid() == 0;
  // "on_password_fail": optional second PAM line placed after pam_unix.so to
  // catch wrong-password biometric fallback in non-root lockers (kscreenlocker)
  // and non-shadow backends (LDAP/SSSD).
  const bool on_password_fail = hasArg(argc, argv, "on_password_fail");

  const char* service = nullptr;
  if (pam_get_item(pamh, PAM_SERVICE, (const void**)&service) != PAM_SUCCESS) {
    service = nullptr;
  }

  const char* username = nullptr;
  int retval = pam_get_user(pamh, &username, NULL);
  if (retval != PAM_SUCCESS) {
    return retval;
  }

  // Login from another machine: the camera here proves nothing. Ignore, so the
  // next module (password) decides.
  const char* rhost = nullptr;
  if (pam_get_item(pamh, PAM_RHOST, (const void**)&rhost) != PAM_SUCCESS) {
    rhost = nullptr;
  }
  char hostname[HOST_NAME_MAX + 1] = {};
  if (gethostname(hostname, sizeof(hostname) - 1) != 0) {
    hostname[0] = '\0';
  }

  // C caller: no exception may cross this boundary.
  try {
    if (biopass::isRemoteHost(rhost, hostname)) {
      return PAM_IGNORE;
    }

    const biopass::PamPolicy policy = queryPamPolicy(username, service);
    if (policy.skip) {
      return PAM_IGNORE;
    }

    const bool fallback_on_wrong_pw =
        policy.fallback_on_wrong_password ||
        biopass::pamArgMatchesService(argc, argv, "fallback_on_wrong_password", service);

    if (on_password_fail) {
      if (biopassAlreadyRan(pamh) || !fallback_on_wrong_pw) {
        return PAM_IGNORE;
      }
      const void* existing = nullptr;
      if (pam_get_item(pamh, PAM_AUTHTOK, &existing) != PAM_SUCCESS || existing == nullptr ||
          static_cast<const char*>(existing)[0] == '\0') {
        return PAM_IGNORE;
      }
      if (!quiet) {
        sendMessage(pamh, PAM_TEXT_INFO, "Password incorrect, trying biometric login...");
      }
      markBiopassRan(pamh);
      const int result = runHelperWithDeadline(pamh, username, service, quiet, want_authtok,
                                               /*clear_authtok_on_success=*/true);
      if (result == PAM_SUCCESS) {
        clearBiometricFailure(username, service);
      } else if (result == PAM_AUTH_ERR) {
        recordBiometricFailure(username, service);
      }
      return result;
    }

    const bool prompt_first_configured =
        policy.prompt_first || biopass::pamArgMatchesService(argc, argv, "prompt_first", service);
    const bool prompt_first_after_failure =
        policy.prompt_first_after_failure ||
        biopass::pamArgMatchesService(argc, argv, "prompt_first_after_failure", service);
    const bool prompt_first =
        prompt_first_configured ||
        (prompt_first_after_failure && hasRecentBiometricFailure(username, service));

    if (prompt_first) {
      std::string typed;
      ScopedWipeString wipe_typed{typed};
      bool already_in_pam = false;
      switch (queryPromptFirst(pamh, service, quiet, typed, already_in_pam)) {
        case PromptFirstOutcome::ConvError:
          return PAM_CONV_ERR;
        case PromptFirstOutcome::RunBiopass:
          break;
        case PromptFirstOutcome::PasswordEntered:
          if (fallback_on_wrong_pw && isConfirmedLocalPasswordMismatch(username, typed)) {
            if (!quiet) {
              sendMessage(pamh, PAM_TEXT_INFO, "Password incorrect, trying biometric login...");
            }
            markBiopassRan(pamh);
            const int result = runHelperWithDeadline(pamh, username, service, quiet, want_authtok,
                                                     /*clear_authtok_on_success=*/already_in_pam);
            if (result == PAM_SUCCESS) {
              clearBiometricFailure(username, service);
              return PAM_SUCCESS;
            }
            if (result == PAM_AUTH_ERR) {
              recordBiometricFailure(username, service);
            }
            // Hand the wrong typed password to pam_unix so pam_faillock still
            // records the failed password attempt.
            if (!already_in_pam) {
              pam_set_item(pamh, PAM_AUTHTOK, typed.c_str());
            }
            return result;
          }
          if (!already_in_pam && pam_set_item(pamh, PAM_AUTHTOK, typed.c_str()) != PAM_SUCCESS) {
            return PAM_CONV_ERR;
          }
          return PAM_IGNORE;
      }
    }

    markBiopassRan(pamh);
    const int result = runHelperWithDeadline(pamh, username, service, quiet, want_authtok);
    if (result == PAM_SUCCESS) {
      clearBiometricFailure(username, service);
    } else if (result == PAM_AUTH_ERR) {
      recordBiometricFailure(username, service);
    }
    return result;
  } catch (...) {
    return PAM_AUTH_ERR;
  }
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t* pamh, int, int, const char**) {
  try {
    const void* username = nullptr;
    const void* service = nullptr;
    if (pam_get_item(pamh, PAM_USER, &username) == PAM_SUCCESS && username != nullptr) {
      pam_get_item(pamh, PAM_SERVICE, &service);
      clearBiometricFailure(static_cast<const char*>(username), static_cast<const char*>(service));
    }
  } catch (...) {
  }
  return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t*, int, int, const char**) { return PAM_IGNORE; }

PAM_EXTERN int pam_sm_close_session(pam_handle_t*, int, int, const char**) { return PAM_IGNORE; }

// Must run after the rule that changes the password and only when it
// succeeded (the Debian/Ubuntu "Additional" block). Always PAM_IGNORE.
PAM_EXTERN int pam_sm_chauthtok(pam_handle_t* pamh, int flags, int argc, const char** argv) {
  // PAM_PRELIM_CHECK runs before anything changed. Only root can replace a
  // saved password.
  if ((flags & PAM_UPDATE_AUTHTOK) == 0 || geteuid() != 0) {
    return PAM_IGNORE;
  }
  const bool quiet = (flags & PAM_SILENT) != 0 || hasArg(argc, argv, "quiet");

  const void* username = nullptr;
  const void* password = nullptr;
  if (pam_get_item(pamh, PAM_USER, &username) != PAM_SUCCESS || username == nullptr ||
      pam_get_item(pamh, PAM_AUTHTOK, &password) != PAM_SUCCESS || password == nullptr) {
    return PAM_IGNORE;
  }

  // C caller: no exception may cross this boundary.
  try {
    if (!updateSavedPassword(static_cast<const char*>(username),
                             static_cast<const char*>(password)) &&
        !quiet) {
      sendMessage(pamh, PAM_ERROR_MSG,
                  "Biopass could not update the password saved for keyring unlock. "
                  "Save it again in the Biopass app.");
    }
  } catch (...) {
  }
  return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t*, int, int, const char**) { return PAM_IGNORE; }

#include <cstdio>
#include <string>
#include <vector>

#include "helper_argv.h"
#include "pam_policy.h"

namespace {

using Args = std::vector<std::string>;

int g_failures = 0;

void expect(bool cond, const std::string& what) {
  std::printf("[%s] %s\n", cond ? "PASS" : "FAIL", what.c_str());
  if (!cond) {
    g_failures++;
  }
}

}  // namespace

int main() {
  expect(biopass::buildHelperArgv("alice", "sudo", 7) ==
             Args{"biopass-helper", "auth", "--username=alice", "--service=sudo", "--status-fd=7"},
         "full argv");
  expect(biopass::buildHelperArgv("alice", "gdm-password", 7, 9) ==
             Args{"biopass-helper", "auth", "--username=alice", "--service=gdm-password",
                  "--status-fd=7", "--authtok-fd=9"},
         "authtok fd");
  expect(biopass::buildHelperArgv("alice", "sudo", -1, -1) ==
             Args{"biopass-helper", "auth", "--username=alice", "--service=sudo"},
         "no authtok fd");
  expect(biopass::buildHelperArgv("alice", nullptr, -1) ==
             Args{"biopass-helper", "auth", "--username=alice"},
         "no service, no status fd");
  expect(biopass::buildHelperArgv("alice", "", -1) ==
             Args{"biopass-helper", "auth", "--username=alice"},
         "empty service is left out");

  for (const char* name : {"--help", "-h", "--version", "-v", "--username", "", "a=b", "x y"}) {
    const Args args = biopass::buildHelperArgv(name, "--help", -1);
    expect(args == Args{"biopass-helper", "auth", std::string("--username=") + name,
                        "--service=--help"},
           std::string("hostile name '") + name + "' stays one argument");
  }

  expect(biopass::buildPolicyArgv("alice", "sddm") ==
             Args{"biopass-helper", "pam-policy", "--username=alice", "--service=sddm"},
         "pam-policy argv");
  expect(biopass::buildCheckPasswordArgv("alice") ==
             Args{"biopass-helper", "check-password", "--username=alice"},
         "check-password argv");

  const biopass::PamPolicy parsed = biopass::parsePamPolicyOutput(
      "SKIP=0\nPROMPT_FIRST=1\nPROMPT_FIRST_AFTER_FAILURE=1\nFALLBACK_ON_WRONG_PASSWORD=1\n");
  expect(!parsed.skip && parsed.prompt_first && parsed.prompt_first_after_failure &&
             parsed.fallback_on_wrong_password,
         "parsePamPolicyOutput parses enabled flags");
  expect(biopass::parsePamPolicyOutput("SKIP=1\n").skip, "parsePamPolicyOutput parses SKIP=1");

  expect(biopass::serviceMatchesList({"sddm", "kde"}, "kde"), "serviceMatchesList exact match");
  expect(!biopass::serviceMatchesList({"sddm", "kde"}, "sudo"), "serviceMatchesList rejects other");
  expect(biopass::serviceMatchesList({"*"}, "sudo"), "serviceMatchesList wildcard matches any");
  expect(biopass::serviceMatchesList({"@login"}, "sddm") &&
             biopass::serviceMatchesList({"@login"}, "kde") &&
             !biopass::serviceMatchesList({"@login"}, "sudo"),
         "serviceMatchesList expands @login group");
  expect(biopass::serviceMatchesList({"@console"}, "sudo") &&
             biopass::serviceMatchesList({"@console"}, "su") &&
             !biopass::serviceMatchesList({"@console"}, "sddm"),
         "serviceMatchesList expands @console group");
  expect(biopass::serviceMatchesList({"@polkit"}, "polkit-1") &&
             biopass::serviceMatchesList({"@polkit"}, "pkexec") &&
             !biopass::serviceMatchesList({"@polkit"}, "sudo"),
         "serviceMatchesList expands @polkit group");
  expect(biopass::showEnterHintForService("sudo") &&
             !biopass::showEnterHintForService("polkit-1") &&
             !biopass::showEnterHintForService("sddm"),
         "showEnterHintForService covers console services");

  const char* argv_list[] = {"authtok", "prompt_first=@login,sudo", "fallback_on_wrong_password"};
  expect(biopass::pamArgMatchesService(3, argv_list, "prompt_first", "kde"),
         "pamArgMatchesService matches @login group");
  expect(biopass::pamArgMatchesService(3, argv_list, "prompt_first", "sudo"),
         "pamArgMatchesService matches listed service");
  expect(!biopass::pamArgMatchesService(3, argv_list, "prompt_first", "su"),
         "pamArgMatchesService skips unlisted service");
  expect(biopass::pamArgMatchesService(3, argv_list, "fallback_on_wrong_password", "sudo"),
         "pamArgMatchesService matches bare flag");
  expect(biopass::sanitizeServiceToken("../evil/svc") == "___evil_svc",
         "sanitizeServiceToken strips path separators");

  if (g_failures != 0) {
    std::printf("%d FAILED\n", g_failures);
    return 1;
  }
  std::printf("ALL PASS\n");
  return 0;
}

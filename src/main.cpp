#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "panel_server.hpp"
#include "policy.hpp"
#include "policy_store.hpp"
#include "process.hpp"
#include "resolver_activation.hpp"
#include "resolver_config.hpp"
#include "resolver_manager.hpp"
#include "rpz_render.hpp"
#include "server.hpp"
#include "service_config.hpp"
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace {

std::string read_file(const std::string& path, bool& readable) {
  std::ifstream in(path, std::ios::binary);
  readable = static_cast<bool>(in);
  if (!readable) {
    return "";
  }
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::string argument_value(const std::vector<std::string>& arguments, const std::string& flag,
                           bool& present) {
  present = false;
  for (std::size_t i = 0; i + 1 < arguments.size(); ++i) {
    if (arguments[i] == flag) {
      present = true;
      return arguments[i + 1];
    }
  }
  return "";
}

std::shared_ptr<const gatekeeper::Policy> load_policy(const std::string& path) {
  bool readable = false;
  const std::string json = read_file(path, readable);
  if (!readable) {
    std::fprintf(stderr, "cannot read policy file: %s\n", path.c_str());
    return nullptr;
  }
  std::string error;
  auto policy = gatekeeper::Policy::from_json(json, error);
  if (policy == nullptr) {
    std::fprintf(stderr, "policy invalid: %s\n", error.c_str());
  }
  return policy;
}

int policy_check(const std::vector<std::string>& args) {
  gatekeeper::PolicyStore store(args[2]);
  std::string error;
  if (store.load(error)) {
    std::printf("policy OK\n");
    return 0;
  }
  std::fprintf(stderr, "policy invalid: %s\n", error.c_str());
  return 1;
}

int rpz_render(const std::vector<std::string>& args) {
  bool present = false;
  const std::string policy_path = argument_value(args, "--policy", present);
  if (!present) {
    std::fprintf(stderr, "rpz render needs --policy\n");
    return 2;
  }
  const std::string exceptions_out = argument_value(args, "--exceptions", present);
  if (!present) {
    std::fprintf(stderr, "rpz render needs --exceptions\n");
    return 2;
  }
  const std::string blocks_out = argument_value(args, "--blocks", present);
  if (!present) {
    std::fprintf(stderr, "rpz render needs --blocks\n");
    return 2;
  }
  const auto policy = load_policy(policy_path);
  if (policy == nullptr) {
    return 1;
  }
  gatekeeper::RpzOptions options;
  const std::string serial_text = argument_value(args, "--serial", present);
  if (present) {
    options.serial = static_cast<std::uint32_t>(std::strtoul(serial_text.c_str(), nullptr, 10));
  }
  const gatekeeper::RpzFiles files{exceptions_out, blocks_out};
  std::string error;
  if (gatekeeper::write_rpz_files(*policy, files, options, error)) {
    std::printf("rpz files written\n");
    return 0;
  }
  std::fprintf(stderr, "cannot write the RPZ files: %s\n", error.c_str());
  return 1;
}

// One manager per invocation: the CLI is stateless between calls, so the
// serial restarts at 1 each time and the resolver is recovered if it is gone.
gatekeeper::ResolverManager make_manager(const gatekeeper::ResolverConfig& config) {
  static gatekeeper::ProcessCommander commander;
  static gatekeeper::SubprocessLauncher launcher;
  static gatekeeper::UdpTcpProbe probe;
  return {config.options, commander, launcher, probe};
}

std::shared_ptr<gatekeeper::ResolverConfig> load_resolver_config(const std::string& path) {
  bool readable = false;
  const std::string json = read_file(path, readable);
  if (!readable) {
    std::fprintf(stderr, "cannot read resolver config: %s\n", path.c_str());
    return nullptr;
  }
  std::string error;
  auto config = gatekeeper::ResolverConfig::from_json(json, error);
  if (config == nullptr) {
    std::fprintf(stderr, "resolver config invalid: %s\n", error.c_str());
  }
  return config;
}

int resolver_start(const gatekeeper::ResolverConfig& config) {
  gatekeeper::ResolverManager manager = make_manager(config);
  if (manager.start()) {
    std::printf("resolver running\n");
    return 0;
  }
  std::fprintf(stderr, "resolver start failed: %s\n", manager.last_error().c_str());
  return 1;
}

int resolver_stop(const gatekeeper::ResolverConfig& config) {
  gatekeeper::ResolverManager manager = make_manager(config);
  if (manager.stop()) {
    std::printf("resolver stopped\n");
    return 0;
  }
  std::fprintf(stderr, "resolver stop failed\n");
  return 1;
}

int resolver_status(const gatekeeper::ResolverConfig& config) {
  gatekeeper::ProcessCommander commander;
  const gatekeeper::CommandResult done =
      commander.run({config.options.control, "-c", config.options.resolver_conf, "status"},
                    config.options.command_timeout);
  std::fputs(done.output.c_str(), stderr);
  return done.exit_code == 0 ? 0 : 1;
}

int run_resolver_command(const std::vector<std::string>& args) {
  const std::string& command = args[1];
  bool present = false;
  const std::string config_path = argument_value(args, "--config", present);
  if (!present) {
    std::fprintf(stderr, "resolver %s needs --config\n", command.c_str());
    return 2;
  }
  const auto config = load_resolver_config(config_path);
  if (config == nullptr) {
    return 1;
  }
  if (command == "start") {
    return resolver_start(*config);
  }
  if (command == "stop") {
    return resolver_stop(*config);
  }
  if (command == "status") {
    return resolver_status(*config);
  }
  // activate
  const std::string policy_path = argument_value(args, "--policy", present);
  if (!present) {
    std::fprintf(stderr, "resolver activate needs --policy\n");
    return 2;
  }
  const auto policy = load_policy(policy_path);
  if (policy == nullptr) {
    return 1;
  }
  gatekeeper::ResolverManager manager = make_manager(*config);
  const gatekeeper::ActivationOutcome done = manager.activate(policy);
  std::fprintf(done.accepted ? stdout : stderr, "activation %s: %s\n",
               done.accepted ? "accepted" : "rejected", done.detail.c_str());
  return done.accepted ? 0 : 1;
}

std::atomic<bool> g_stop{false};

#ifdef _WIN32
BOOL WINAPI console_ctrl(DWORD /*type*/) {
  g_stop = true;
  return TRUE;
}
#else
void console_ctrl(int /*signal*/) { g_stop = true; }
#endif

// The daemon loop: start once, poll on an interval, shut down on the first
// Ctrl-C or termination request. The resolver keeps serving whatever a stop
// leaves in place; see GatekeeperServer.
int serve(const std::string& config_path) {
  bool readable = false;
  const std::string json = read_file(config_path, readable);
  if (!readable) {
    std::fprintf(stderr, "cannot read service config: %s\n", config_path.c_str());
    return 1;
  }
  std::string error;
  const auto config = gatekeeper::ServiceConfig::from_json(json, error);
  if (config == nullptr) {
    std::fprintf(stderr, "service config invalid: %s\n", error.c_str());
    return 1;
  }
  gatekeeper::ProcessCommander commander;
  gatekeeper::SubprocessLauncher launcher;
  gatekeeper::UdpTcpProbe probe;
  gatekeeper::ServiceOptions service_options;
  service_options.database_path = config->database_path;
  service_options.policy_source_path = config->policy_source_path;
  service_options.peers_source_path = config->peers_source_path;
  service_options.audit_path = config->audit_path;
  service_options.counter_retention_days = config->counter_retention_days;
  service_options.resolver = config->resolver;
  gatekeeper::GatekeeperServer server(service_options, commander, launcher, probe);
  if (!server.start(error)) {
    std::fprintf(stderr, "the service cannot start: %s\n", error.c_str());
    return 1;
  }
  std::fputs(error.c_str(), stderr);
  std::fputs("\nservice running\n", stdout);
  std::fflush(stdout);

  // The panel (ADR 0007) shares the service's poll loop: its connections
  // advance on the same ticks, one step at a time, so the daemon stays
  // single-threaded. An operator edit applies through server.poll().
  std::unique_ptr<gatekeeper::PanelServer> panel;
  if (!config->panel.bind_address.empty()) {
    gatekeeper::PanelCallbacks panel_callbacks;
    panel_callbacks.on_policy_change = [&server](std::string& poll_error) {
      return server.poll(poll_error);
    };
    // One poll applies the policy and the peers together, so both panel
    // edits take the same validated activation path.
    panel_callbacks.on_peers_change = panel_callbacks.on_policy_change;
    panel_callbacks.on_provisioned_password = [](const std::string& password) {
      std::fprintf(stderr, "panel: the initial operator password is %s\n", password.c_str());
    };
    panel = std::make_unique<gatekeeper::PanelServer>(config->panel, panel_callbacks);
    if (!panel->start(error)) {
      std::fprintf(stderr, "the panel cannot start: %s\n", error.c_str());
      std::string shutdown_error;
      (void)server.shutdown(shutdown_error);
      return 1;
    }
    std::fputs(("panel running on " + panel->bound() + "\n").c_str(), stdout);
    std::fflush(stdout);
  }
#ifdef _WIN32
  SetConsoleCtrlHandler(console_ctrl, TRUE);
#else
  std::signal(SIGINT, console_ctrl);
  std::signal(SIGTERM, console_ctrl);
#endif
  while (!g_stop) {
    std::this_thread::sleep_for(std::chrono::seconds(config->poll_seconds));
    if (panel != nullptr) {
      // A few panel ticks between service ticks keep the panel responsive
      // without threads.
      for (int tick = 0; tick < 10 && !g_stop; ++tick) {
        std::string panel_error;
        if (!panel->poll(panel_error)) {
          std::fprintf(stderr, "panel: %s\n", panel_error.c_str());
        }
      }
    }
    if (server.poll(error)) {
      continue;
    }
    std::fprintf(stderr, "poll: %s\n", error.c_str());
  }
  if (panel != nullptr) {
    std::string panel_error;
    if (!panel->shutdown(panel_error)) {
      std::fprintf(stderr, "panel shutdown: %s\n", panel_error.c_str());
    }
  }
  if (!server.shutdown(error)) {
    std::fprintf(stderr, "shutdown: %s\n", error.c_str());
    return 1;
  }
  std::fputs("service stopped\n", stdout);
  return 0;
}

void print_usage() {
  std::fprintf(stderr,
               "usage:\n"
               "  gatekeeper policy check <policy.json>\n"
               "  gatekeeper rpz render --policy P.json --exceptions OUT.rpz --blocks OUT.rpz "
               "[--serial N]\n"
               "  gatekeeper resolver start --config RESOLVER.json\n"
               "  gatekeeper resolver stop --config RESOLVER.json\n"
               "  gatekeeper resolver status --config RESOLVER.json\n"
               "  gatekeeper resolver activate --config RESOLVER.json --policy P.json\n"
               "  gatekeeper serve --config SERVICE.json\n");
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const std::vector<std::string> args(argv + (argc > 0 ? 1 : 0), argv + argc);
    if (args.size() == 3 && args[0] == "policy" && args[1] == "check") {
      return policy_check(args);
    }
    if (args.size() >= 2 && args[0] == "rpz" && args[1] == "render") {
      return rpz_render(args);
    }
    if (args.size() == 3 && args[0] == "serve" && args[1] == "--config") {
      return serve(args[2]);
    }
    if (args.size() >= 3 && args[0] == "resolver") {
      const std::string& command = args[1];
      if (command == "activate" || command == "start" || command == "stop" || command == "status") {
        return run_resolver_command(args);
      }
    }
  } catch (const std::exception& exc) {
    std::fprintf(stderr, "unexpected error: %s\n", exc.what());
    return 2;
  }
  print_usage();
  return 2;
}

#include "panel_server.hpp"

#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <regex>
#include <thread>

#ifndef _WIN32
#include <csignal>
#endif

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
namespace {
using TestSocketFd = SOCKET;
constexpr TestSocketFd kInvalidTestFd = INVALID_SOCKET;
void test_close_fd(TestSocketFd fd) { closesocket(fd); }
struct TestWinsock {
  TestWinsock() {
    WSADATA data{};
    ok_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }
  ~TestWinsock() {
    if (ok_) {
      WSACleanup();
    }
  }
  bool ok_ = false;
};
}  // namespace
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
namespace {
using TestSocketFd = int;
constexpr TestSocketFd kInvalidTestFd = -1;
void test_close_fd(TestSocketFd fd) { close(fd); }
}  // namespace
#endif

namespace fs = std::filesystem;

// The test client writes to sockets the panel may have dropped already;
// SIGPIPE would end the whole test run instead of failing one assertion.
class IgnoreSigPipeEnvironment : public ::testing::Environment {
 public:
  void SetUp() override {
#ifdef _WIN32
    static TestWinsock winsock;  // initializes the library for the test run
#else
    ::signal(SIGPIPE, SIG_IGN);
#endif
  }
};

[[maybe_unused]] const auto* const kIgnoreSigPipe =
    ::testing::AddGlobalTestEnvironment(new IgnoreSigPipeEnvironment);

using gatekeeper::PanelCallbacks;
using gatekeeper::PanelOptions;
using gatekeeper::PanelServer;
using gatekeeper::PanelState;

namespace {

std::string unique_dir(const char* tag) {
  return (fs::temp_directory_path() /
          ("gatekeeper-panel-" + std::string(tag) + "-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())))
      .string();
}

std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// The panel options for a loopback run: its own state directory, database,
// policy source, peers source and audit trail.
struct PanelFixture {
  std::string dir = unique_dir("srv");
  PanelOptions options;
  std::string provisioned_password;
  int policy_changes = 0;
  std::string policy_change_error;
  int peers_changes = 0;
  std::string peers_change_error;

  PanelFixture() {
    fs::create_directories(dir);
    options.bind_address = "127.0.0.1";
    options.port = 0;
    options.state_dir = dir + "/state";
    fs::create_directories(options.state_dir);
    options.database_path = dir + "/gatekeeper.sqlite";
    options.policy_source_path = dir + "/policy.json";
    options.peers_source_path = dir + "/peers.json";
    options.audit_path = dir + "/audit.jsonl";
  }

  PanelCallbacks make_callbacks() {
    PanelCallbacks callbacks;
    callbacks.on_policy_change = [this](std::string& error) {
      ++policy_changes;
      error = policy_change_error;
      return policy_change_error.empty();
    };
    callbacks.on_peers_change = [this](std::string& error) {
      ++peers_changes;
      error = peers_change_error;
      return peers_change_error.empty();
    };
    callbacks.on_provisioned_password = [this](const std::string& password) {
      provisioned_password = password;
    };
    return callbacks;
  }
};

int bound_port(const PanelServer& server) {
  const std::string endpoint = server.bound();
  return std::stoi(endpoint.substr(endpoint.find(':') + 1));
}

// Drives the panel's poll loop from a helper thread while the test's client
// works. The panel itself stays thread-free; the driver stops before the
// test shuts the panel down.
class PanelDriver {
 public:
  explicit PanelDriver(PanelServer& server) : thread_([this, &server] { run(server); }) {}
  ~PanelDriver() {
    stop_ = true;
    thread_.join();
  }
  PanelDriver(const PanelDriver&) = delete;
  PanelDriver& operator=(const PanelDriver&) = delete;

 private:
  void run(PanelServer& server) {
    while (!stop_.load()) {
      std::string ignored;
      if (!server.poll(ignored)) {
        // Not running yet (or anymore): wait instead of spinning.
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      }
    }
  }
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

// A minimal TLS client for the loopback: connects, handshakes (self-signed
// peer, no verification - the panel's identity test lives elsewhere), sends
// one request and reads one response.
class PanelClient {
 public:
  PanelClient() {
    context_.reset(SSL_CTX_new(TLS_client_method()));
    SSL_CTX_set_min_proto_version(context_.get(), TLS1_2_VERSION);
  }
  ~PanelClient() { close(); }

  // Returns false when the TLS handshake does not complete.
  bool connect(int port) {
    port_ = port;
    return connect_once();
  }

  bool connect_once() {
    fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd_ == kInvalidTestFd) {
      return false;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port_));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
      test_close_fd(fd_);
      fd_ = kInvalidTestFd;
      return false;
    }
    ssl_.reset(SSL_new(context_.get()));
    SSL_set_fd(ssl_.get(), static_cast<int>(fd_));
    if (SSL_connect(ssl_.get()) != 1) {
      ssl_.reset();
      test_close_fd(fd_);
      fd_ = kInvalidTestFd;
      return false;
    }
    return true;
  }

  // Sends raw bytes and reads one response over a fresh connection: the
  // panel speaks keep-alive off, so every exchange is its own handshake.
  // An empty result means the server closed the connection without an
  // answer.
  std::string exchange(const std::string& request) {
    close();
    if (!connect_once()) {
      return {};
    }
    SSL_write(ssl_.get(), request.data(), static_cast<int>(request.size()));
    std::string response;
    char buffer[4096];
    while (response.size() < 256 * 1024) {
      const int got = SSL_read(ssl_.get(), buffer, sizeof(buffer));
      if (got <= 0) {
        break;
      }
      response.append(buffer, static_cast<std::size_t>(got));
      // One response: stop once the headers declare their full length.
      const auto header_end = response.find("\r\n\r\n");
      if (header_end != std::string::npos) {
        static const std::regex kLength(R"(Content-Length: (\d+))");
        std::smatch match;
        if (std::regex_search(response, match, kLength) &&
            response.size() >= header_end + 4 + static_cast<std::size_t>(std::stoul(match[1]))) {
          break;
        }
      }
    }
    return response;
  }

  void close() {
    if (ssl_ != nullptr) {
      ssl_.reset();
    }
    if (fd_ != kInvalidTestFd) {
      test_close_fd(fd_);
      fd_ = kInvalidTestFd;
    }
  }

 private:
  struct SslCtxDeleter {
    void operator()(SSL_CTX* context) const { SSL_CTX_free(context); }
  };
  struct SslDeleter {
    void operator()(SSL* ssl) const { SSL_free(ssl); }
  };

  std::unique_ptr<SSL_CTX, SslCtxDeleter> context_;
  std::unique_ptr<SSL, SslDeleter> ssl_;
  TestSocketFd fd_ = kInvalidTestFd;
  int port_ = 0;
};

// A raw socket that never handshakes, for the plain-HTTP refusal test.
class PlainClient {
 public:
  bool connect(int port) {
    fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return fd_ != kInvalidTestFd &&
           ::connect(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
  }

  // Writes plain bytes and reports whether the server sent anything back.
  bool server_replies(const std::string& bytes) {
    (void)::send(fd_, bytes.data(), static_cast<int>(bytes.size()), 0);
    char buffer[256];
    const int got = ::recv(fd_, buffer, static_cast<int>(sizeof(buffer)), 0);
    return got > 0;
  }

  ~PlainClient() {
    if (fd_ != kInvalidTestFd) {
      test_close_fd(fd_);
    }
  }

 private:
  TestSocketFd fd_ = kInvalidTestFd;
};

std::string cookie_value(const std::string& response, const std::string& name) {
  const std::string want = name + "=";
  std::size_t position = 0;
  while ((position = response.find(want, position)) != std::string::npos) {
    const std::size_t end = response.find_first_of(";\r\n", position);
    if (end != std::string::npos) {
      return response.substr(position + want.size(), end - position - want.size());
    }
    position += want.size();
  }
  return {};
}

// One login round trip: opens the login page, submits the operator password
// with its pre-session token and returns the session cookie. The client
// stays open for further requests.
std::string login(PanelClient& client, const std::string& password) {
  const std::string page = client.exchange("GET /login HTTP/1.1\r\nHost: panel\r\n\r\n");
  EXPECT_NE(page.find(" 200 "), std::string::npos) << page;
  const std::string login_cookie = cookie_value(page, "gk_login");
  EXPECT_FALSE(login_cookie.empty()) << page;
  const std::string marker = "name=\"token\" value=\"";
  const auto token_start = page.find(marker);
  EXPECT_NE(token_start, std::string::npos) << page;
  const std::string token = page.substr(token_start + marker.size(), 64);
  const std::string body = "token=" + token + "&password=" + password;
  const std::string accepted =
      client.exchange("POST /login HTTP/1.1\r\nHost: panel\r\nCookie: gk_login=" + login_cookie +
                      "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
  EXPECT_NE(accepted.find(" 303 "), std::string::npos) << accepted;
  return cookie_value(accepted, "gk_session");
}

// One login round trip that may be refused: returns the response, so the
// caller reads the status. Use login() for a login that must succeed.
std::string try_login(PanelClient& client, const std::string& password) {
  const std::string page = client.exchange("GET /login HTTP/1.1\r\nHost: panel\r\n\r\n");
  const std::string login_cookie = cookie_value(page, "gk_login");
  EXPECT_FALSE(login_cookie.empty()) << page;
  const std::string marker = "name=\"token\" value=\"";
  EXPECT_NE(page.find(marker), std::string::npos) << page;
  const std::string token = page.substr(page.find(marker) + marker.size(), 64);
  const std::string body = "token=" + token + "&password=" + password;
  return client.exchange("POST /login HTTP/1.1\r\nHost: panel\r\nCookie: gk_login=" + login_cookie +
                         "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
}

std::string csrf_from(const std::string& policy_page) {
  const std::string marker = "name=\"csrf\" value=\"";
  const auto start = policy_page.find(marker);
  EXPECT_NE(start, std::string::npos) << policy_page;
  return policy_page.substr(start + marker.size(), 64);
}

}  // namespace

TEST(PanelServerTest, RefusesToBindAnAbsentInterface) {
  PanelFixture fixture;
  fixture.options.bind_address = "203.0.113.7";  // TEST-NET-3, never local
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  EXPECT_FALSE(server.start(error));
  EXPECT_NE(error.find("bind"), std::string::npos) << error;
  EXPECT_NE(error.find("203.0.113.7"), std::string::npos) << error;
  EXPECT_EQ(server.state(), PanelState::kFailed);
}

TEST(PanelServerTest, ServesTlsAndAnswersUnknownPathsWith404) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  ASSERT_EQ(server.state(), PanelState::kRunning);
  ASSERT_EQ(server.bound().find("127.0.0.1:"), 0U);
  ASSERT_GT(bound_port(server), 0);
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string response = client.exchange("GET /nope HTTP/1.1\r\nHost: panel\r\n\r\n");
    EXPECT_EQ(response.substr(0, 9), "HTTP/1.1 ");
    EXPECT_NE(response.find(" 404 "), std::string::npos) << response;
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
  EXPECT_EQ(server.state(), PanelState::kStopped);
}

TEST(PanelServerTest, PlainHttpOnTheTlsPortIsDropped) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PlainClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    // No TLS handshake, just bytes: the panel closes without an answer.
    EXPECT_FALSE(client.server_replies("GET / HTTP/1.1\r\n\r\n"));
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, UnauthenticatedReadsAreRejected) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    for (const std::string& target : {"/status", "/policy", "/counters", "/audit"}) {
      PanelClient client;
      ASSERT_TRUE(client.connect(bound_port(server)));
      const std::string response =
          client.exchange("GET " + target + " HTTP/1.1\r\nHost: panel\r\n\r\n");
      EXPECT_NE(response.find(" 401 "), std::string::npos) << target << ": " << response;
      client.close();
    }
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, TheLoginFlowIssuesAndUsesASession) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  ASSERT_FALSE(fixture.provisioned_password.empty());
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    ASSERT_FALSE(session.empty());
    const std::string status = client.exchange(
        "GET /status HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(status.find(" 200 "), std::string::npos) << status;
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, PolicyEditingNeedsTheSessionAndTheCsrfToken) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    ASSERT_FALSE(session.empty());

    // The policy page carries the CSRF token in its form.
    const std::string policy_page = client.exchange(
        "GET /policy HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(policy_page.find(" 200 "), std::string::npos) << policy_page;
    const std::string csrf = csrf_from(policy_page);

    // Without the token the edit is refused, audited and not applied.
    const std::string no_csrf_body = "policy=" + std::string(R"({"version":1,"rules":[]})");
    const std::string refused = client.exchange(
        "POST /policy HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(no_csrf_body.size()) + "\r\n\r\n" + no_csrf_body);
    EXPECT_NE(refused.find(" 403 "), std::string::npos) << refused;
    EXPECT_EQ(fixture.policy_changes, 0);
    EXPECT_TRUE(read_file(fixture.options.policy_source_path).empty());
    EXPECT_NE(read_file(fixture.options.audit_path).find("panel.csrf_rejected"), std::string::npos);

    // With the token the edit goes through the validated activation path.
    const std::string policy = R"({"version":1,"rules":[]})";
    const std::string body = "csrf=" + csrf + "&policy=" + policy;
    const std::string applied =
        client.exchange("POST /policy HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
                        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(applied.find(" 200 "), std::string::npos) << applied;
    EXPECT_EQ(fixture.policy_changes, 1);
    EXPECT_EQ(read_file(fixture.options.policy_source_path), policy);
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, AnInvalidPolicyIsRefusedBeforeTheSourceChanges) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string policy_page = client.exchange(
        "GET /policy HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(policy_page);
    const std::string body = "csrf=" + csrf + "&policy=not-json";
    const std::string refused =
        client.exchange("POST /policy HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
                        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(refused.find(" 400 "), std::string::npos) << refused;
    EXPECT_EQ(fixture.policy_changes, 0);
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, TheSessionExpiresOnTheInjectedClock) {
  PanelFixture fixture;
  auto now = std::chrono::steady_clock::now();
  PanelCallbacks callbacks = fixture.make_callbacks();
  callbacks.now = [&now] { return now; };
  PanelServer server(fixture.options, callbacks);
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    client.close();

    now += std::chrono::seconds(1900);  // past the half-hour lifetime
    PanelClient expired;
    ASSERT_TRUE(expired.connect(bound_port(server)));
    const std::string response = expired.exchange(
        "GET /status HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(response.find(" 401 "), std::string::npos) << response;
    expired.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, ARestartEndsTheSessionButKeepsThePolicy) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  std::string session;
  {
    PanelDriver driver(server);
    ASSERT_TRUE(server.start(error)) << error;
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    session = login(client, fixture.provisioned_password);
    const std::string policy_page = client.exchange(
        "GET /policy HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(policy_page);
    const std::string policy = R"({"version":1,"rules":[]})";
    const std::string body = "csrf=" + csrf + "&policy=" + policy;
    const std::string applied =
        client.exchange("POST /policy HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
                        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(applied.find(" 200 "), std::string::npos) << applied;
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));

  // The restart keeps the policy in the store and ends every session.
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient after;
    ASSERT_TRUE(after.connect(bound_port(server)));
    const std::string stale = after.exchange(
        "GET /status HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(stale.find(" 401 "), std::string::npos) << stale;
    after.close();
  }
  std::string shutdown_error2;
  ASSERT_TRUE(server.shutdown(shutdown_error2));
}

TEST(PanelServerTest, MalformedAndOversizedRequestsAreAnswered) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string malformed = client.exchange("NOT A REQUEST AT ALL\r\n\r\n");
    EXPECT_NE(malformed.find(" 400 "), std::string::npos) << malformed;
    client.close();

    PanelClient oversized;
    ASSERT_TRUE(oversized.connect(bound_port(server)));
    // The head alone announces more than the panel accepts; the refusal
    // comes before any body byte is buffered.
    const std::string oversized_response = oversized.exchange(
        "POST /policy HTTP/1.1\r\nHost: panel\r\nContent-Length: 307200\r\n\r\nshort");
    EXPECT_NE(oversized_response.find(" 413 "), std::string::npos)
        << oversized_response.substr(0, 60);
    oversized.close();

    PanelClient wrong_method;
    ASSERT_TRUE(wrong_method.connect(bound_port(server)));
    // The HTTP subset knows GET, HEAD, POST and PUT; anything else is a
    // malformed request before routing happens.
    const std::string wrong =
        wrong_method.exchange("DELETE /policy HTTP/1.1\r\nHost: panel\r\n\r\n");
    EXPECT_NE(wrong.find(" 400 "), std::string::npos) << wrong;
    wrong_method.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, CountersAndAuditTailAreReadableWithASession) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string counters = client.exchange(
        "GET /counters HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(counters.find(" 200 "), std::string::npos) << counters;
    EXPECT_NE(counters.find("application/json"), std::string::npos) << counters;

    const std::string audit = client.exchange(
        "GET /audit HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(audit.find(" 200 "), std::string::npos) << audit;
    EXPECT_NE(audit.find("panel.started"), std::string::npos) << audit;
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, RepeatedLoginFailuresLockTheSourceEvenForTheRightPassword) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    // Five wrong passwords, each round through a fresh login token.
    for (int i = 0; i < 5; ++i) {
      const std::string page = client.exchange("GET /login HTTP/1.1\r\nHost: panel\r\n\r\n");
      const std::string login_cookie = cookie_value(page, "gk_login");
      ASSERT_FALSE(login_cookie.empty()) << page;
      const std::string marker = "name=\"token\" value=\"";
      ASSERT_NE(page.find(marker), std::string::npos) << page;
      const std::string token = page.substr(page.find(marker) + marker.size(), 64);
      const std::string body = "token=" + token + "&password=definitely-not-the-password";
      const std::string refused = client.exchange(
          "POST /login HTTP/1.1\r\nHost: panel\r\nCookie: gk_login=" + login_cookie +
          "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
      EXPECT_NE(refused.find(" 401 "), std::string::npos) << refused;
    }
    // The sixth attempt carries the correct password and is still refused,
    // before any password work happens.
    const std::string page = client.exchange("GET /login HTTP/1.1\r\nHost: panel\r\n\r\n");
    const std::string login_cookie = cookie_value(page, "gk_login");
    ASSERT_FALSE(login_cookie.empty()) << page;
    const std::string marker = "name=\"token\" value=\"";
    ASSERT_NE(page.find(marker), std::string::npos) << page;
    const std::string form_token = page.substr(page.find(marker) + marker.size(), 64);
    const std::string body = "token=" + form_token + "&password=" + fixture.provisioned_password;
    const std::string locked =
        client.exchange("POST /login HTTP/1.1\r\nHost: panel\r\nCookie: gk_login=" + login_cookie +
                        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(locked.find(" 429 "), std::string::npos) << locked;
    EXPECT_NE(locked.find("Retry-After:"), std::string::npos) << locked;
    EXPECT_NE(read_file(fixture.options.audit_path).find("panel.throttled"), std::string::npos);
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, ThePasswordChangeNeedsTheCurrentPasswordAndEndsTheSession) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  const std::string new_password = "a-much-longer-replacement";
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    ASSERT_FALSE(session.empty());

    // The form answers to a session.
    const std::string form = client.exchange(
        "GET /password HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(form.find(" 200 "), std::string::npos) << form;
    const std::string csrf = csrf_from(form);

    // Without the CSRF token the change is refused before anything else.
    const std::string no_csrf = "current_password=x&new_password=y";
    const std::string csrf_refused = client.exchange(
        "POST /password HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(no_csrf.size()) + "\r\n\r\n" + no_csrf);
    EXPECT_NE(csrf_refused.find(" 403 "), std::string::npos) << csrf_refused;

    // The wrong current password is refused.
    const std::string wrong_current =
        "csrf=" + csrf + "&current_password=not-it&new_password=" + new_password;
    const std::string refused = client.exchange(
        "POST /password HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(wrong_current.size()) + "\r\n\r\n" + wrong_current);
    EXPECT_NE(refused.find(" 401 "), std::string::npos) << refused;

    // A replacement that is too short is refused.
    const std::string too_short = "csrf=" + csrf +
                                  "&current_password=" + fixture.provisioned_password +
                                  "&new_password=short";
    const std::string weak = client.exchange(
        "POST /password HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(too_short.size()) + "\r\n\r\n" + too_short);
    EXPECT_NE(weak.find(" 400 "), std::string::npos) << weak;

    // The accepted change ends the session and answers a redirect to /login.
    const std::string good = "csrf=" + csrf + "&current_password=" + fixture.provisioned_password +
                             "&new_password=" + new_password;
    const std::string accepted =
        client.exchange("POST /password HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
                        "\r\nContent-Length: " + std::to_string(good.size()) + "\r\n\r\n" + good);
    EXPECT_NE(accepted.find(" 303 "), std::string::npos) << accepted;
    EXPECT_NE(accepted.find("Location: /login"), std::string::npos) << accepted;

    // The old session is gone.
    const std::string after = client.exchange(
        "GET /status HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(after.find(" 401 "), std::string::npos) << after;

    // The new password opens a session; the old one is refused.
    const std::string with_new = login(client, new_password);
    EXPECT_FALSE(with_new.empty());
    const std::string with_old = try_login(client, fixture.provisioned_password);
    EXPECT_NE(with_old.find(" 401 "), std::string::npos) << with_old;
    EXPECT_NE(read_file(fixture.options.audit_path).find("panel.password_changed"),
              std::string::npos);
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, RefusesAWildcardBindAddress) {
  PanelFixture fixture;
  fixture.options.bind_address = "0.0.0.0";
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  EXPECT_FALSE(server.start(error));
  EXPECT_NE(error.find("wildcard"), std::string::npos) << error;
  EXPECT_EQ(server.state(), PanelState::kFailed);
}

TEST(PanelServerTest, AnAbsurdContentLengthIsRefusedNotFatal) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    // The length exceeds uint64: the answer is a refusal, never a crash of
    // the daemon that also serves DNS.
    const std::string absurd = client.exchange(
        "POST /policy HTTP/1.1\r\nHost: panel\r\nContent-Length: "
        "99999999999999999999999999\r\n\r\nx");
    EXPECT_NE(absurd.find(" 413 "), std::string::npos) << absurd;
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
  EXPECT_EQ(server.state(), PanelState::kStopped);
}

TEST(PanelServerTest, ASilentClientIsDroppedAtItsDeadline) {
  PanelFixture fixture;
  auto now = std::chrono::steady_clock::now();
  PanelCallbacks callbacks = fixture.make_callbacks();
  callbacks.now = [&now] { return now; };
  PanelServer server(fixture.options, callbacks);
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    // Eight clients open sockets and send nothing; the ninth is shed while
    // the silent ones live.
    std::vector<std::unique_ptr<PlainClient>> silent;
    for (int i = 0; i < 8; ++i) {
      auto client = std::make_unique<PlainClient>();
      ASSERT_TRUE(client->connect(bound_port(server)));
      silent.push_back(std::move(client));
    }
    PlainClient ninth;
    EXPECT_TRUE(ninth.connect(bound_port(server)));  // TCP connect succeeds, the panel sheds it

    // Past the connection budget every silent client is gone and a new one
    // is accepted again.
    now += std::chrono::seconds(11);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    PlainClient after;
    EXPECT_TRUE(after.connect(bound_port(server)));
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

// The peers panel (ADR 0007, point 5, as amended by ADR 0008): the operator
// manages the peers source through the panel, and every change goes to the
// service's validated activation path exactly like a policy edit. The store
// holds the accepted state, so the page reads it; the source file is what
// the service applies.
namespace {

using gatekeeper::PeerRow;
using gatekeeper::PolicyDatabase;

// Stores one peer with the given policy version (0: rides the active policy).
void store_peer(const std::string& database_path, const std::string& address,
                std::int64_t policy_version) {
  std::string error;
  const auto database = PolicyDatabase::open(database_path, error);
  EXPECT_NE(database, nullptr) << error;
  EXPECT_TRUE(database->migrate(error)) << error;
  PeerRow peer;
  peer.address = address;
  peer.policy_version = policy_version;
  EXPECT_TRUE(database->set_peer(peer, error)) << error;
}

// Stores a policy document as a version nobody runs and returns its number.
std::int64_t store_policy_version(const std::string& database_path, const std::string& document) {
  std::string error;
  const auto database = PolicyDatabase::open(database_path, error);
  EXPECT_NE(database, nullptr) << error;
  EXPECT_TRUE(database->migrate(error)) << error;
  std::int64_t version = 0;
  if (!database->add_policy_version(document, version, error)) {
    ADD_FAILURE() << error;
    return 0;
  }
  return version;
}

}  // namespace

TEST(PanelServerTest, ThePeersPageListsTheEnrolledPeers) {
  PanelFixture fixture;
  const std::int64_t version =
      store_policy_version(fixture.options.database_path,
                           R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})");
  store_peer(fixture.options.database_path, "192.168.137.2", version);
  store_peer(fixture.options.database_path, "192.168.137.3", 0);  // rides the active policy
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string page = client.exchange("GET /peers HTTP/1.1\r\nHost: panel\r\n\r\n");
    EXPECT_NE(page.find(" 401 "), std::string::npos) << page;  // before the session
    const std::string session = login(client, fixture.provisioned_password);
    const std::string listed = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(listed.find(" 200 "), std::string::npos) << listed;
    EXPECT_NE(listed.find("192.168.137.2"), std::string::npos) << listed;
    EXPECT_NE(listed.find("192.168.137.3"), std::string::npos) << listed;
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, EnrollingAPeerWritesThePeersSourceAndAppliesIt) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    const std::string body = "csrf=" + csrf + "&address=192.168.137.2&policy=active";
    const std::string applied = client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(applied.find(" 200 "), std::string::npos) << applied;
    EXPECT_EQ(fixture.peers_changes, 1);
    EXPECT_EQ(read_file(fixture.options.peers_source_path),
              R"([{"address":"192.168.137.2","policy":"active"}])");
    EXPECT_NE(read_file(fixture.options.audit_path).find("panel.peers_update"), std::string::npos);
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, EnrollingAPeerWithAStoredPolicyEmbedsTheDocument) {
  PanelFixture fixture;
  const std::int64_t version =
      store_policy_version(fixture.options.database_path,
                           R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})");
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    const std::string body =
        "csrf=" + csrf + "&address=192.168.137.2&policy=version%3A" + std::to_string(version);
    const std::string applied = client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(applied.find(" 200 "), std::string::npos) << applied;
    // The stored document travels inside the source, normalized by the JSON
    // writer (keys sorted), exactly what the service parses back.
    EXPECT_EQ(
        read_file(fixture.options.peers_source_path),
        R"([{"address":"192.168.137.2","policy":{"rules":[{"action":"block","domain":"example.test"}],"version":1}}])");
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, EnrollingTwiceReplacesThePeersPolicy) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    const std::string first = "csrf=" + csrf + "&address=192.168.137.2&policy=active";
    (void)client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(first.size()) + "\r\n\r\n" + first);
    const std::string second = "csrf=" + csrf + "&address=192.168.137.2&policy=active";
    (void)client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(second.size()) + "\r\n\r\n" + second);
    EXPECT_EQ(fixture.peers_changes, 2);
    // One entry, not two: the address is enrolled once and the peer layout
    // refuses an address twice.
    EXPECT_EQ(read_file(fixture.options.peers_source_path),
              R"([{"address":"192.168.137.2","policy":"active"}])");
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, EnrollingRefusesAnAddressThatIsNotAnIPv4Peer) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    for (const std::string& address : {"not-an-ip", "192.168.137.999", "0.0.0.0", "::1"}) {
      const std::string body = "csrf=" + csrf + "&address=" + address + "&policy=active";
      const std::string refused = client.exchange(
          "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
          "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
      EXPECT_NE(refused.find(" 400 "), std::string::npos) << address << ": " << refused;
    }
    EXPECT_EQ(fixture.peers_changes, 0);
    EXPECT_TRUE(read_file(fixture.options.peers_source_path).empty());
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, EnrollingRefusesAPolicyVersionTheStoreDoesNotHold) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    const std::string body = "csrf=" + csrf + "&address=192.168.137.2&policy=version%3A99";
    const std::string refused = client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(refused.find(" 400 "), std::string::npos) << refused;
    EXPECT_EQ(fixture.peers_changes, 0);
    EXPECT_TRUE(read_file(fixture.options.peers_source_path).empty());
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, ThePeersRoutesNeedTheCsrfToken) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string body = "address=192.168.137.2&policy=active";
    const std::string refused = client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(refused.find(" 403 "), std::string::npos) << refused;
    const std::string withdrawn = client.exchange(
        "POST /peers/withdraw HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(withdrawn.find(" 403 "), std::string::npos) << withdrawn;
    EXPECT_EQ(fixture.peers_changes, 0);
    EXPECT_NE(read_file(fixture.options.audit_path).find("panel.csrf_rejected"), std::string::npos);
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, WithdrawingAPeerRewritesThePeersSource) {
  PanelFixture fixture;
  store_peer(fixture.options.database_path, "192.168.137.2", 0);
  store_peer(fixture.options.database_path, "192.168.137.3", 0);
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    const std::string body = "csrf=" + csrf + "&address=192.168.137.2";
    const std::string applied = client.exchange(
        "POST /peers/withdraw HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(applied.find(" 200 "), std::string::npos) << applied;
    EXPECT_EQ(fixture.peers_changes, 1);
    EXPECT_EQ(read_file(fixture.options.peers_source_path),
              R"([{"address":"192.168.137.3","policy":"active"}])");
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, WithdrawingAnUnknownPeerIsRefused) {
  PanelFixture fixture;
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    const std::string body = "csrf=" + csrf + "&address=192.168.137.9";
    const std::string refused = client.exchange(
        "POST /peers/withdraw HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(refused.find(" 400 "), std::string::npos) << refused;
    EXPECT_EQ(fixture.peers_changes, 0);
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, ARefusedPeersChangeAnswersWithTheServiceDetail) {
  PanelFixture fixture;
  fixture.peers_change_error = "the resolver refused the change";
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string peers_page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    const std::string csrf = csrf_from(peers_page);
    const std::string body = "csrf=" + csrf + "&address=192.168.137.2&policy=active";
    const std::string deferred = client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(deferred.find(" 409 "), std::string::npos) << deferred;
    EXPECT_NE(deferred.find("the resolver refused the change"), std::string::npos) << deferred;
    // The peers source holds the new text; the next successful tick applies it.
    EXPECT_EQ(read_file(fixture.options.peers_source_path),
              R"([{"address":"192.168.137.2","policy":"active"}])");
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}

TEST(PanelServerTest, ThePeersRoutesStayUnknownWithoutAPeersSource) {
  PanelFixture fixture;
  fixture.options.peers_source_path.clear();
  PanelServer server(fixture.options, fixture.make_callbacks());
  std::string error;
  ASSERT_TRUE(server.start(error)) << error;
  {
    PanelDriver driver(server);
    PanelClient client;
    ASSERT_TRUE(client.connect(bound_port(server)));
    const std::string session = login(client, fixture.provisioned_password);
    const std::string page = client.exchange(
        "GET /peers HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session + "\r\n\r\n");
    EXPECT_NE(page.find(" 404 "), std::string::npos) << page;
    const std::string body = "address=192.168.137.2&policy=active";
    const std::string enrolled = client.exchange(
        "POST /peers/enroll HTTP/1.1\r\nHost: panel\r\nCookie: gk_session=" + session +
        "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    EXPECT_NE(enrolled.find(" 404 "), std::string::npos) << enrolled;
    client.close();
  }
  std::string shutdown_error;
  ASSERT_TRUE(server.shutdown(shutdown_error));
}
